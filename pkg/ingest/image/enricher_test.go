package image

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/vijay-fourcore/cti-extractor/pkg/ingest/content"
	"github.com/vijay-fourcore/cti-extractor/pkg/llm"
)

// fakeLLM echoes the analyzed image URL back as the transcribed content so the test can
// prove which result landed at which index. URLs containing "skip" are reported irrelevant.
type fakeLLM struct{}

func (fakeLLM) Generate(_ context.Context, _ string, _ []llm.Part) (string, error) {
	return "", nil
}

func (fakeLLM) GenerateJSON(_ context.Context, _ string, parts []llm.Part, _ json.RawMessage) (string, error) {
	url := ""
	for _, p := range parts {
		if i := strings.Index(p.Text, "Image URL: "); i >= 0 {
			url = strings.SplitN(p.Text[i+len("Image URL: "):], "\n", 2)[0]
			break
		}
	}
	res := imageResult{Relevant: !strings.Contains(url, "skip"), Content: url, Relevance: "test", Context: "test"}
	b, _ := json.Marshal(res)
	return string(b), nil
}

// Run with -race to catch index races in the parallel Enrich loop.
func TestEnrichParallelIndexing(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "image/png")
		_, _ = w.Write([]byte("fakeimage"))
	}))
	defer srv.Close()

	const n = 8
	images := make([]content.Image, n)
	for i := range images {
		path := fmt.Sprintf("/img/%d", i)
		if i == 0 {
			path = "/skip/0"
		}
		images[i] = content.Image{URL: srv.URL + path, Relevant: true}
	}

	e := NewImageEnricher(fakeLLM{}, srv.Client(), 3)
	out, err := e.Enrich(context.Background(), "https://example.com", images)
	if err != nil {
		t.Fatalf("Enrich: %v", err)
	}
	if len(out) != n {
		t.Fatalf("got %d images, want %d", len(out), n)
	}

	relevant := 0
	for i := range out {
		// index correctness: result at i must carry input images[i]'s URL
		if !strings.Contains(out[i].Enrichment, images[i].URL) {
			t.Fatalf("index %d: enrichment %q missing its url %q", i, out[i].Enrichment, images[i].URL)
		}
		if out[i].Relevant {
			relevant++
		}
	}
	if out[0].Relevant {
		t.Fatalf("image 0 (skip) should be irrelevant")
	}
	// content (IOCs) must survive even on the not-relevant image
	if out[0].Enrichment == "" {
		t.Fatalf("image 0 should keep transcribed content despite being irrelevant")
	}
	if relevant != n-1 {
		t.Fatalf("relevant=%d, want %d", relevant, n-1)
	}
}
