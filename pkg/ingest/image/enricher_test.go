package image

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/FourCoreLabs/cti-extractor/pkg/ingest/content"
	"github.com/FourCoreLabs/cti-extractor/pkg/llm"
)

// fakeLLM echoes the analyzed image URL back so the test can prove which result
// landed at which index. URLs containing "skip" are reported irrelevant.
type fakeLLM struct{}

func (fakeLLM) Generate(_ context.Context, _ string, parts []llm.Part) (string, error) {
	url := ""
	for _, p := range parts {
		if i := strings.Index(p.Text, "Image URL: "); i >= 0 {
			url = strings.SplitN(p.Text[i+len("Image URL: "):], "\n", 2)[0]
			break
		}
	}
	if strings.Contains(url, "skip") {
		return "relevant: false\nrelevance: not relevant\ncontent: " + url, nil
	}
	return "relevant: true\ncontent: " + url, nil
}

func (fakeLLM) GenerateJSON(_ context.Context, _ string, _ []llm.Part, _ json.RawMessage) (string, error) {
	return "", nil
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
	if relevant != n-1 {
		t.Fatalf("relevant=%d, want %d", relevant, n-1)
	}
}
