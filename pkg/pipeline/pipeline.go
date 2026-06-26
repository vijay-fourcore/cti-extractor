package pipeline

import (
	"context"
	"net/http"
	"sync"
	"time"

	"github.com/vijay-fourcore/cti-extractor/pkg/extractors/executable"
	"github.com/vijay-fourcore/cti-extractor/pkg/extractors/infrastructure"
	"github.com/vijay-fourcore/cti-extractor/pkg/extractors/playbook"
	"github.com/vijay-fourcore/cti-extractor/pkg/graph"
	"github.com/vijay-fourcore/cti-extractor/pkg/ingest"
	ingestimage "github.com/vijay-fourcore/cti-extractor/pkg/ingest/image"
	"github.com/vijay-fourcore/cti-extractor/pkg/llm"
	"go.uber.org/zap"
)

type Config struct {
	HTTPClient            *http.Client
	ExtractionLLM         llm.Client
	VisionLLM             llm.Client
	CloudflareAPIKey      string
	CloudflareAccountID   string
	FirecrawlAPIKey       string
	MaxResponseBytes      int64
	ImageEnrichConcurrent int
	ExtractionProvider    string
	ExtractionModel       string
	VisionProvider        string
	VisionModel           string
}

type Result struct {
	Infrastructure []infrastructure.Infrastructure
	Executables    []executable.Hash
	Actors         []playbook.ThreatActor
	Graph          graph.Graph
}

func Run(ctx context.Context, url string, cfg Config) (Result, error) {
	loader, err := ingest.New(ingest.Config{
		HTTPClient:            cfg.HTTPClient,
		CloudflareAPIKey:      cfg.CloudflareAPIKey,
		CloudflareAccountID:   cfg.CloudflareAccountID,
		FirecrawlAPIKey:       cfg.FirecrawlAPIKey,
		MaxResponseBytes:      cfg.MaxResponseBytes,
		EnableImageEnrichment: true,
		ImageEnricher:         ingestimage.NewImageEnricher(cfg.VisionLLM, cfg.HTTPClient, cfg.ImageEnrichConcurrent),
	})
	if err != nil {
		return Result{}, err
	}

	doc, err := loader.LoadURL(ctx, url)
	if err != nil {
		return Result{}, err
	}
	zap.L().Info("ingest complete", zap.String("title", doc.Title), zap.Int("markdown_len", len(doc.Markdown)))

	infraExtractor := infrastructure.New(cfg.ExtractionLLM)
	execExtractor := executable.New(cfg.ExtractionLLM)

	var (
		infra []infrastructure.Infrastructure
		execs []executable.Hash
		mu    sync.Mutex
		wg    sync.WaitGroup
	)

	wg.Add(2)
	go func() {
		defer wg.Done()
		result, err := infraExtractor.Extract(ctx, doc.Markdown)
		mu.Lock()
		defer mu.Unlock()
		if err != nil {
			zap.L().Error("infrastructure extraction failed", zap.Error(err))
			return
		}
		infra = result
	}()
	go func() {
		defer wg.Done()
		result, err := execExtractor.Extract(ctx, doc.Markdown)
		mu.Lock()
		defer mu.Unlock()
		if err != nil {
			zap.L().Error("executable extraction failed", zap.Error(err))
			return
		}
		execs = result
	}()
	wg.Wait()

	actors, err := playbook.New(cfg.ExtractionLLM).Extract(ctx, doc.Markdown, infra, execs)
	if err != nil {
		zap.L().Error("playbook extraction failed", zap.Error(err))
	}

	infra, execs, actors = Normalize(infra, execs, actors)
	meta := graph.ReportMeta{
		URL:                doc.SourceURL,
		Title:              doc.Title,
		ExtractedAt:        time.Now().UTC(),
		ExtractionProvider: cfg.ExtractionProvider,
		ExtractionModel:    cfg.ExtractionModel,
		VisionProvider:     cfg.VisionProvider,
		VisionModel:        cfg.VisionModel,
	}
	return Result{
		Infrastructure: infra,
		Executables:    execs,
		Actors:         actors,
		Graph:          graph.Build(meta, infra, execs, actors),
	}, nil
}
