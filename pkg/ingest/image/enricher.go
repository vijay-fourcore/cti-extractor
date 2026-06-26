package image

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"go.uber.org/zap"

	"github.com/vijay-fourcore/cti-extractor/pkg/ingest/acquire"
	"github.com/vijay-fourcore/cti-extractor/pkg/ingest/content"
	"github.com/vijay-fourcore/cti-extractor/pkg/llm"
)

type Enricher interface {
	Enrich(ctx context.Context, sourceURL string, images []content.Image) ([]content.Image, error)
}

type NoopEnricher struct{}

func (NoopEnricher) Enrich(_ context.Context, _ string, images []content.Image) ([]content.Image, error) {
	return images, nil
}

const imagePrompt = `You are an OCR and threat-intelligence transcription engine. The input is one image from a threat intelligence report. Transcribe every security-relevant detail you can read.

Return ONLY a JSON object with these fields:
- relevant (boolean): true if the image shows threat-intelligence or security-research evidence from THIS report (screenshots, terminals, code, network/process diagrams, malware UI, indicator tables, charts, timelines, configs). false ONLY for pure decoration/navigation: logos, author/profile photos, social/share widgets, ads, newsletter or webinar/event promos, "read more"/related-article cards, or previews of other posts.
- content (string): Transcribe ALL visible security-relevant text VERBATIM — hashes (MD5/SHA1/SHA256), IPs, domains, URLs, email addresses, file names and paths, registry keys, mutexes, commands and full command lines, process trees, ports, CVE ids, malware/actor names. Reproduce tables row by row and keep exact indicators, including any defanged form as shown (e.g. hxxp, [.]). Empty string if nothing security-relevant is visible.
- relevance (string): one short sentence on why it is or isn't useful for IOC/TTP extraction.
- context (string): how the image relates to this report.

Even when relevant is false, still transcribe any indicators you can read into content.`

var imageSchema = json.RawMessage(`{
	"type": "object",
	"properties": {
		"relevant":  {"type": "boolean"},
		"content":   {"type": "string"},
		"relevance": {"type": "string"},
		"context":   {"type": "string"}
	},
	"required": ["relevant", "content", "relevance", "context"]
}`)

type imageResult struct {
	Relevant  bool   `json:"relevant"`
	Content   string `json:"content"`
	Relevance string `json:"relevance"`
	Context   string `json:"context"`
}

type ImageEnricher struct {
	llm         llm.Client
	httpClient  *http.Client
	concurrency int
}

func NewImageEnricher(llmClient llm.Client, httpClient *http.Client, concurrency int) *ImageEnricher {
	if concurrency <= 0 {
		concurrency = 4 // ponytail: fixed default, env-tunable via IMAGE_ENRICH_CONCURRENCY
	}
	return &ImageEnricher{llm: llmClient, httpClient: httpClient, concurrency: concurrency}
}

func (e *ImageEnricher) Enrich(ctx context.Context, sourceURL string, images []content.Image) ([]content.Image, error) {
	if e == nil || e.llm == nil || len(images) == 0 {
		return images, nil
	}

	zap.L().Debug("enriching images", zap.Int("count", len(images)), zap.String("source", sourceURL))
	out := make([]content.Image, len(images))
	copy(out, images)

	sem := make(chan struct{}, e.concurrency)
	var wg sync.WaitGroup
	var relevant atomic.Int64
	for i := range out {
		wg.Add(1)
		sem <- struct{}{}
		go func(i int) {
			defer wg.Done()
			defer func() { <-sem }()
			if e.enrichOne(ctx, sourceURL, &out[i]) {
				relevant.Add(1)
			}
		}(i)
	}
	wg.Wait()

	zap.L().Info("image enrichment complete", zap.Int("total", len(images)), zap.Int64("relevant", relevant.Load()))
	return out, nil
}

// enrichOne analyzes a single image in place and reports whether it is relevant.
func (e *ImageEnricher) enrichOne(ctx context.Context, sourceURL string, img *content.Image) bool {
	zap.L().Debug("analyzing image", zap.String("url", img.URL))
	data, mimeType, err := e.download(ctx, img.URL)
	if err != nil {
		zap.L().Debug("image download failed", zap.String("url", img.URL), zap.Error(err))
		img.RelevanceReason = err.Error()
		return false
	}
	res, err := e.classify(ctx, sourceURL, *img, data, mimeType)
	if err != nil {
		zap.L().Warn("image analysis failed; check that VISION_MODEL supports image input",
			zap.String("url", img.URL), zap.Error(err))
		img.RelevanceReason = err.Error()
		return false
	}
	img.Enrichment = strings.TrimSpace(res.Content)
	img.Relevant = res.Relevant
	img.RelevanceReason = strings.TrimSpace(res.Relevance)
	zap.L().Debug("image enriched", zap.String("url", img.URL), zap.Bool("relevant", res.Relevant))
	return res.Relevant
}

func (e *ImageEnricher) classify(ctx context.Context, sourceURL string, img content.Image, data []byte, mimeType string) (imageResult, error) {
	userText := fmt.Sprintf(
		"Page URL: %s\nImage URL: %s\nAlt text: %s\nTitle: %s\nCaption: %s\nSection: %s\nContext: %s\n\nTranscribe the image into the required JSON fields.",
		sourceURL, img.URL, img.Alt, img.Title, img.Caption, img.SectionHeading, img.SurroundingText,
	)
	raw, err := e.llm.GenerateJSON(ctx, imagePrompt, []llm.Part{
		{Text: userText},
		{Data: data, MIMEType: mimeType},
	}, imageSchema)
	if err != nil {
		return imageResult{}, err
	}
	var res imageResult
	if err := json.Unmarshal([]byte(raw), &res); err != nil {
		return imageResult{}, fmt.Errorf("parse image enrichment: %w", err)
	}
	return res, nil
}

func (e *ImageEnricher) download(ctx context.Context, rawURL string) ([]byte, string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, "", fmt.Errorf("create image request: %w", err)
	}
	req.Header.Set("User-Agent", acquire.BrowserUserAgent)
	req.Header.Set("Accept", "image/avif,image/webp,image/apng,image/svg+xml,image/*,*/*;q=0.8")

	client := e.httpClient
	if client == nil {
		client = &http.Client{Timeout: 15 * time.Second}
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, "", fmt.Errorf("download image: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return nil, "", fmt.Errorf("download image status: %s", resp.Status)
	}

	data, err := io.ReadAll(io.LimitReader(resp.Body, 20*1024*1024))
	if err != nil {
		return nil, "", fmt.Errorf("read image: %w", err)
	}
	if len(data) == 0 {
		return nil, "", fmt.Errorf("downloaded image is empty")
	}

	mimeType := strings.ToLower(strings.TrimSpace(resp.Header.Get("Content-Type")))
	if mediaType, _, parseErr := mime.ParseMediaType(mimeType); parseErr == nil {
		mimeType = mediaType
	}
	if !strings.HasPrefix(mimeType, "image/") {
		if inferred := mime.TypeByExtension(strings.ToLower(filepath.Ext(rawURL))); strings.HasPrefix(inferred, "image/") {
			mimeType = inferred
		} else {
			mimeType = http.DetectContentType(data)
		}
	}
	if !strings.HasPrefix(mimeType, "image/") {
		return nil, "", fmt.Errorf("unexpected image content type: %s", mimeType)
	}
	return data, mimeType, nil
}
