package ingest

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/FourCoreLabs/cti-extractor/pkg/ingest/acquire"
	"github.com/FourCoreLabs/cti-extractor/pkg/ingest/content"
	imageenrich "github.com/FourCoreLabs/cti-extractor/pkg/ingest/image"
	md "github.com/FourCoreLabs/cti-extractor/pkg/ingest/markdown"
	"github.com/FourCoreLabs/cti-extractor/pkg/ingest/sanitize"
)

var providerLinkSignalRegex = regexp.MustCompile(`(?i)(\bcve-\d{4}-\d+\b|\bioc(s)?\b|\bindicator(s)?\b|\byara\b|\bstix\b|\bmalware\b|\bpayload\b|\bexploit\b|\bsample\b|\bhash(es)?\b|\bsha256\b|\bmd5\b|\bttp(s)?\b|\battack\b)`)

type Config struct {
	HTTPClient            *http.Client
	CloudflareAPIKey      string
	CloudflareAccountID   string
	FirecrawlAPIKey       string
	ImageEnricher         imageenrich.Enricher
	MaxResponseBytes      int64
	EnableImageEnrichment bool
}

type Loader struct {
	detector      *acquire.Detector
	fetcher       *acquire.Fetcher
	cloudflare    *acquire.CloudflareClient
	firecrawl     *acquire.FirecrawlClient
	sanitizer     *sanitize.Sanitizer
	renderer      *md.Renderer
	imageEnricher imageenrich.Enricher
	enrichImages  bool
	hasCloudflare bool
	hasFirecrawl  bool
}

func New(cfg Config) (*Loader, error) {
	fetcher := acquire.NewFetcher(acquire.Config{HTTPClient: cfg.HTTPClient, MaxResponseBytes: cfg.MaxResponseBytes})
	loader := &Loader{
		detector:      acquire.NewDetector(cfg.HTTPClient),
		fetcher:       fetcher,
		sanitizer:     sanitize.New(),
		renderer:      md.New(),
		imageEnricher: cfg.ImageEnricher,
		enrichImages:  cfg.EnableImageEnrichment,
	}
	if cfg.CloudflareAPIKey != "" && cfg.CloudflareAccountID != "" {
		loader.cloudflare = acquire.NewCloudflareClient(cfg.CloudflareAPIKey, cfg.CloudflareAccountID, cfg.HTTPClient)
		loader.hasCloudflare = true
	}
	if cfg.FirecrawlAPIKey != "" {
		loader.firecrawl = acquire.NewFirecrawlClient(cfg.FirecrawlAPIKey, cfg.HTTPClient)
		loader.hasFirecrawl = true
	}
	if loader.enrichImages && loader.imageEnricher == nil {
		return nil, errors.New("image enrichment enabled without image enricher")
	}
	return loader, nil
}

func (l *Loader) LoadURL(ctx context.Context, rawURL string) (*Document, error) {
	fileType, err := l.detector.Detect(ctx, rawURL)
	if err != nil {
		return nil, err
	}

	switch fileType {
	case acquire.FileTypeHTML:
		rawHTML, err := l.fetcher.FetchHTML(ctx, rawURL)
		if err != nil {
			return l.loadProviderMarkdownFallback(ctx, rawURL, err)
		}
		doc, err := l.sanitizer.Sanitize(rawHTML, rawURL)
		if err != nil {
			return nil, err
		}
		ingestDoc := (*Document)(doc)
		l.applyProviderMarkdown(ctx, rawURL, ingestDoc)
		l.enrichDocument(ctx, rawURL, doc)
		doc.Markdown = l.renderer.Render(doc)
		return ingestDoc, nil
	case acquire.FileTypeText:
		text, err := l.fetcher.FetchText(ctx, rawURL)
		if err != nil {
			return nil, err
		}
		doc := &Document{SourceURL: rawURL, Sections: []Section{{Blocks: []Block{{Type: BlockParagraph, Text: text}}}}}
		doc.Markdown = l.renderer.Render((*content.Document)(doc))
		return doc, nil
	case acquire.FileTypePDF:
		return nil, fmt.Errorf("%w: PDF/OCR pipeline is not implemented", acquire.ErrUnsupportedType)
	default:
		return nil, fmt.Errorf("%w: %s", acquire.ErrUnsupportedType, fileType)
	}
}

func (l *Loader) loadProviderMarkdownFallback(ctx context.Context, rawURL string, fetchErr error) (*Document, error) {
	markdownText, links, images := l.scrapeProviderMarkdown(ctx, rawURL)
	if markdownText == "" {
		return nil, fetchErr
	}
	doc := &Document{
		SourceURL: rawURL,
		Metadata:  map[string]string{"html_fetch_error": fetchErr.Error(), "provider_markdown": markdownText},
		Sections: []Section{
			{
				Blocks: []Block{{Type: BlockParagraph, Text: markdownText}},
			},
		},
	}
	addProviderLinks(doc, links)
	addProviderImages(doc, images)
	l.enrichDocument(ctx, rawURL, (*content.Document)(doc))
	doc.Markdown = l.renderer.Render((*content.Document)(doc))
	return doc, nil
}

func (l *Loader) LoadHTML(ctx context.Context, sourceURL string, rawHTML []byte) (*Document, error) {
	return l.loadHTMLBytes(ctx, sourceURL, rawHTML)
}

func (l *Loader) Markdown(_ context.Context, doc *Document) (string, error) {
	if doc == nil {
		return "", errors.New("document is nil")
	}
	return l.renderer.Render((*content.Document)(doc)), nil
}

func (l *Loader) FetchPDF(ctx context.Context, rawURL string) ([]byte, error) {
	return l.fetcher.FetchPDF(ctx, rawURL)
}

func (l *Loader) FetchScreenshot(ctx context.Context, rawURL string) ([]byte, error) {
	if !l.hasFirecrawl {
		return nil, errors.New("firecrawl is not configured")
	}
	resp, err := l.firecrawl.ScrapeWithScreenshot(ctx, rawURL)
	if err != nil {
		return nil, err
	}
	if resp.Data.Screenshot == "" {
		return nil, errors.New("firecrawl did not return a screenshot URL")
	}
	return l.fetcher.FetchBytes(ctx, resp.Data.Screenshot)
}

func (l *Loader) loadHTMLBytes(ctx context.Context, sourceURL string, rawHTML []byte) (*Document, error) {
	doc, err := l.sanitizer.Sanitize(rawHTML, sourceURL)
	if err != nil {
		return nil, err
	}
	l.enrichDocument(ctx, sourceURL, doc)
	doc.Markdown = l.renderer.Render(doc)
	return (*Document)(doc), nil
}

func (l *Loader) enrichDocument(ctx context.Context, sourceURL string, doc *content.Document) {
	if !l.enrichImages || l.imageEnricher == nil || len(doc.Images) == 0 {
		return
	}
	enriched, err := l.imageEnricher.Enrich(ctx, sourceURL, doc.Images)
	if err == nil {
		doc.Images = enriched
	}
}

func (l *Loader) applyProviderMarkdown(ctx context.Context, rawURL string, doc *Document) {
	markdownText, links, images := l.scrapeProviderMarkdown(ctx, rawURL)
	if markdownText != "" {
		doc.Metadata["provider_markdown"] = markdownText
	}
	addProviderLinks(doc, links)
	addProviderImages(doc, images)
}

func (l *Loader) scrapeProviderMarkdown(ctx context.Context, rawURL string) (string, []string, []string) {
	if l.hasCloudflare {
		if resp, err := l.cloudflare.ScrapeMarkdown(ctx, rawURL); err == nil && resp.Result != "" {
			return resp.Result, nil, nil
		}
	}
	if l.hasFirecrawl {
		if resp, err := l.firecrawl.ScrapeMarkdown(ctx, rawURL); err == nil {
			return resp.Data.Markdown, resp.Data.Links, resp.Data.Images
		}
	}
	return "", nil, nil
}

func addProviderLinks(doc *Document, links []string) {
	seen := map[string]struct{}{}
	for _, existing := range doc.Links {
		seen[existing] = struct{}{}
	}
	for _, link := range links {
		link = strings.TrimSpace(link)
		parsed, err := url.Parse(link)
		if link == "" || err != nil || parsed.Scheme == "" || parsed.Host == "" {
			continue
		}
		if _, exists := seen[link]; exists {
			continue
		}
		if !isRelevantProviderLink(parsed) {
			continue
		}
		seen[link] = struct{}{}
		doc.Links = append(doc.Links, link)
	}
}

func addProviderImages(doc *Document, images []string) {
	seen := map[string]struct{}{}
	for _, existing := range doc.Images {
		seen[existing.URL] = struct{}{}
	}
	for _, imageURL := range images {
		imageURL = strings.TrimSpace(imageURL)
		parsed, err := url.Parse(imageURL)
		if imageURL == "" || err != nil || parsed.Scheme == "" || parsed.Host == "" {
			continue
		}
		if _, exists := seen[imageURL]; exists {
			continue
		}
		if sanitize.IsDecorativeImage(imageURL, "", "") {
			continue
		}
		seen[imageURL] = struct{}{}
		doc.Images = append(doc.Images, Image{
			URL:             imageURL,
			Relevant:        true,
			RelevanceReason: "provider discovered image",
		})
	}
}

func isRelevantProviderLink(parsed *url.URL) bool {
	path := strings.ToLower(parsed.EscapedPath())
	query := strings.ToLower(parsed.RawQuery)
	combined := strings.ToLower(parsed.Host + " " + path + " " + query)

	if isLikelyBlogOrPromoPath(path) {
		return false
	}
	if providerLinkSignalRegex.MatchString(combined) {
		return true
	}

	switch strings.ToLower(filepath.Ext(path)) {
	case ".txt", ".csv", ".json", ".xml", ".yar", ".yara", ".ioc", ".stix", ".zip", ".7z", ".gz":
		return true
	default:
		return false
	}
}

func isLikelyBlogOrPromoPath(path string) bool {
	signals := []string{
		"/blog/", "/blogs/", "/post/", "/posts/", "/article/", "/articles/",
		"/news/", "/press/", "/category/", "/categories/", "/tag/", "/tags/",
		"/author/", "/about", "/contact", "/privacy", "/terms", "/subscribe",
		"/newsletter", "/webinar", "/event", "/events", "/case-stud", "/customer",
		"/product", "/products", "/pricing", "/demo",
	}
	for _, signal := range signals {
		if strings.Contains(path, signal) {
			return true
		}
	}
	return false
}
