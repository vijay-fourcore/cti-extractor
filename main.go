package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/FourCoreLabs/cti-extractor/pkg/extractors/executable"
	"github.com/FourCoreLabs/cti-extractor/pkg/extractors/infrastructure"
	"github.com/FourCoreLabs/cti-extractor/pkg/ingest"
	ingestimage "github.com/FourCoreLabs/cti-extractor/pkg/ingest/image"
	"github.com/FourCoreLabs/cti-extractor/pkg/llm"
	"github.com/joho/godotenv"
	"go.uber.org/zap"
	"google.golang.org/genai"
)

const defaultGeminiModel = "gemini-2.5-flash"
const defaultOpenRouterModel = "google/gemma-4-31b-it"

func main() {
	log.SetFlags(0)
	_ = godotenv.Load()

	logger := buildLogger()
	zap.ReplaceGlobals(logger)
	defer logger.Sync() //nolint:errcheck

	timeout := flag.Duration("timeout", envDuration("INGEST_TIMEOUT", 10*time.Minute), "overall ingest timeout")
	flag.Parse()

	if flag.NArg() != 1 {
		fmt.Fprintf(os.Stderr, "usage: %s [flags] <blog-url>\n", os.Args[0])
		flag.PrintDefaults()
		os.Exit(2)
	}

	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()

	provider := envString("LLM_PROVIDER", "gemini")
	zap.L().Info("starting cti-extractor",
		zap.String("url", flag.Arg(0)),
		zap.String("provider", provider),
		zap.Duration("timeout", *timeout),
	)

	httpClient := &http.Client{Timeout: envDuration("HTTP_TIMEOUT", 60*time.Second)}

	extractionLLM, err := newLLMClient(ctx)
	if err != nil {
		log.Fatalf("LLM setup failed: %v", err)
	}

	loader, err := ingest.New(ingest.Config{
		HTTPClient:            httpClient,
		CloudflareAPIKey:      os.Getenv("CLOUDFLARE_API_KEY"),
		CloudflareAccountID:   os.Getenv("CLOUDFLARE_ACCOUNT_ID"),
		FirecrawlAPIKey:       os.Getenv("FIRECRAWL_API_KEY"),
		MaxResponseBytes:      envInt64("INGEST_MAX_RESPONSE_BYTES", 20*1024*1024),
		EnableImageEnrichment: true,
		ImageEnricher:         ingestimage.NewImageEnricher(extractionLLM, httpClient),
	})
	if err != nil {
		log.Fatalf("loader setup failed: %v", err)
	}

	zap.L().Info("ingesting url", zap.String("url", flag.Arg(0)))
	doc, err := loader.LoadURL(ctx, flag.Arg(0))
	if err != nil {
		log.Fatalf("ingest failed: %v", err)
	}
	zap.L().Info("ingest complete", zap.String("title", doc.Title), zap.Int("markdown_len", len(doc.Markdown)))

	infraExtractor := infrastructure.New(extractionLLM)
	execExtractor := executable.New(extractionLLM)

	type result struct {
		Infrastructure []infrastructure.Infrastructure `json:"infrastructure"`
		Executables    []executable.Hash               `json:"executables"`
	}

	var (
		res  result
		mu   sync.Mutex
		wg   sync.WaitGroup
		errs []string
	)

	wg.Add(2)
	go func() {
		defer wg.Done()
		infra, err := infraExtractor.Extract(ctx, doc.Markdown)
		mu.Lock()
		defer mu.Unlock()
		if err != nil {
			errs = append(errs, "infrastructure: "+err.Error())
			return
		}
		res.Infrastructure = infra
	}()
	go func() {
		defer wg.Done()
		execs, err := execExtractor.Extract(ctx, doc.Markdown)
		mu.Lock()
		defer mu.Unlock()
		if err != nil {
			errs = append(errs, "executable: "+err.Error())
			return
		}
		res.Executables = execs
	}()
	wg.Wait()

	for _, e := range errs {
		zap.L().Error("extraction error", zap.String("detail", e))
	}
	zap.L().Info("extraction complete",
		zap.Int("infrastructure", len(res.Infrastructure)),
		zap.Int("executables", len(res.Executables)),
	)

	out, err := json.MarshalIndent(res, "", "  ")
	if err != nil {
		log.Fatalf("marshal result: %v", err)
	}
	fmt.Println(string(out))
}

func buildLogger() *zap.Logger {
	cfg := zap.NewDevelopmentConfig()
	if !strings.EqualFold(os.Getenv("LOG_LEVEL"), "debug") {
		cfg.Level.SetLevel(zap.InfoLevel)
	}
	l, _ := cfg.Build()
	return l
}

// newLLMClient selects the extraction LLM based on LLM_PROVIDER env var.
func newLLMClient(ctx context.Context) (llm.Client, error) {
	switch envString("LLM_PROVIDER", "gemini") {
	case "openrouter":
		key := os.Getenv("OPENROUTER_API_KEY")
		if key == "" {
			return nil, fmt.Errorf("set OPENROUTER_API_KEY for openrouter provider")
		}
		model := envString("OPENROUTER_MODEL", defaultOpenRouterModel)
		return llm.NewOpenRouter(key, model, &http.Client{Timeout: envDuration("LLM_TIMEOUT", 5*time.Minute)}), nil
	default: // gemini
		gc, err := newGeminiClient(ctx)
		if err != nil {
			return nil, err
		}
		return llm.NewGemini(gc, envString("GEMINI_MODEL", defaultGeminiModel)), nil
	}
}

func newGeminiClient(ctx context.Context) (*genai.Client, error) {
	apiKey := envString("GOOGLE_API_KEY", os.Getenv("GEMINI_API_KEY"))
	if apiKey == "" {
		return nil, fmt.Errorf("set GEMINI_API_KEY or GOOGLE_API_KEY")
	}
	return genai.NewClient(ctx, &genai.ClientConfig{
		APIKey:     apiKey,
		HTTPClient: &http.Client{Timeout: envDuration("LLM_TIMEOUT", 5*time.Minute)},
	})
}

func envString(key, fallback string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return fallback
}

func envDuration(key string, fallback time.Duration) time.Duration {
	value := os.Getenv(key)
	if value == "" {
		return fallback
	}
	parsed, err := time.ParseDuration(value)
	if err != nil {
		log.Printf("ignoring invalid %s=%q: %v", key, value, err)
		return fallback
	}
	return parsed
}

func envInt64(key string, fallback int64) int64 {
	value := os.Getenv(key)
	if value == "" {
		return fallback
	}
	parsed, err := strconv.ParseInt(value, 10, 64)
	if err != nil || parsed <= 0 {
		log.Printf("ignoring invalid %s=%q", key, value)
		return fallback
	}
	return parsed
}
