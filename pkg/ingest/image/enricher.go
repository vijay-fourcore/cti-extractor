package image

import (
	"context"
	"fmt"
	"io"
	"mime"
	"net/http"
	"path/filepath"
	"strings"
	"time"

	"go.uber.org/zap"

	"github.com/FourCoreLabs/cti-extractor/pkg/ingest/acquire"
	"github.com/FourCoreLabs/cti-extractor/pkg/ingest/content"
	"github.com/FourCoreLabs/cti-extractor/pkg/llm"
)

type Enricher interface {
	Enrich(ctx context.Context, sourceURL string, images []content.Image) ([]content.Image, error)
}

type NoopEnricher struct{}

func (NoopEnricher) Enrich(_ context.Context, _ string, images []content.Image) ([]content.Image, error) {
	return images, nil
}

const imagePrompt = `Analyze this image only as evidence from the main body of a threat intelligence blog or security research report.

Do not extract or summarize promotional material, product marketing, webinar/event banners, subscription prompts, newsletter CTAs, author/profile images, social/share widgets, logos, stock art, decorative hero art, "read more" cards, related/recommended article cards, or previews of other blog posts.

If the image appears to promote another article, link to another blog post, advertise a product/service/event, or provide general site navigation rather than evidence for the current report, mark it irrelevant.

Return concise plain text in exactly these fields:
relevant: true only if the image contains useful threat-intelligence or security-research evidence from the current article; false otherwise.
content: Describe only visible security-relevant information, including text in the image, commands, URLs, domains, IPs, hashes, filenames, malware names, actor names, process trees, tables, charts, diagrams, screenshots, or timelines. Preserve exact indicators and commands when visible. If the image is irrelevant, write "not relevant".
relevance: Explain briefly why the image is or is not useful for IOC/threat-intel extraction. Promotional, related-post, navigation, and marketing images are not relevant.
context: Explain how the image relates to the current article context. If it appears unrelated or belongs to another blog/article/promotion, say so.`

type ImageEnricher struct {
	llm        llm.Client
	httpClient *http.Client
}

func NewImageEnricher(llmClient llm.Client, httpClient *http.Client) *ImageEnricher {
	return &ImageEnricher{llm: llmClient, httpClient: httpClient}
}

func (e *ImageEnricher) Enrich(ctx context.Context, sourceURL string, images []content.Image) ([]content.Image, error) {
	if e == nil || e.llm == nil || len(images) == 0 {
		return images, nil
	}

	zap.L().Debug("enriching images", zap.Int("count", len(images)), zap.String("source", sourceURL))
	out := make([]content.Image, len(images))
	copy(out, images)
	relevant := 0
	for i := range out {
		zap.L().Debug("analyzing image", zap.String("url", out[i].URL))
		enrichment, err := e.analyze(ctx, sourceURL, out[i])
		if err != nil {
			zap.L().Debug("image analysis failed", zap.String("url", out[i].URL), zap.Error(err))
			out[i].RelevanceReason = err.Error()
			continue
		}
		out[i].Enrichment = strings.TrimSpace(enrichment)
		if !isRelevant(enrichment) {
			out[i].Relevant = false
			out[i].RelevanceReason = "marked image irrelevant"
			zap.L().Debug("image marked irrelevant", zap.String("url", out[i].URL))
		} else {
			relevant++
			zap.L().Debug("image marked relevant", zap.String("url", out[i].URL))
		}
	}
	zap.L().Info("image enrichment complete", zap.Int("total", len(images)), zap.Int("relevant", relevant))
	return out, nil
}

func (e *ImageEnricher) analyze(ctx context.Context, sourceURL string, img content.Image) (string, error) {
	data, mimeType, err := e.download(ctx, img.URL)
	if err != nil {
		return "", err
	}

	userText := fmt.Sprintf(
		"Page URL: %s\nImage URL: %s\nAlt text: %s\nTitle: %s\nCaption: %s\nSection: %s\nContext: %s\n\nAnalyze the image using the required fields.",
		sourceURL, img.URL, img.Alt, img.Title, img.Caption, img.SectionHeading, img.SurroundingText,
	)
	return e.llm.Generate(ctx, imagePrompt, []llm.Part{
		{Text: userText},
		{Data: data, MIMEType: mimeType},
	})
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

func isRelevant(text string) bool {
	lower := strings.ToLower(strings.TrimSpace(text))
	if lower == "" || strings.Contains(lower, "relevant: false") {
		return false
	}
	if strings.Contains(lower, "relevance:") &&
		(strings.Contains(lower, "decorative") || strings.Contains(lower, "not relevant") || strings.Contains(lower, "irrelevant") || strings.Contains(lower, "not useful")) {
		return false
	}
	return true
}
