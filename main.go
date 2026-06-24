package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"strconv"
	"time"

	"github.com/FourCoreLabs/cti-extractor/pkg/ingest"
	ingestimage "github.com/FourCoreLabs/cti-extractor/pkg/ingest/image"
	"github.com/FourCoreLabs/cti-extractor/pkg/llm"
	"github.com/joho/godotenv"
	"google.golang.org/genai"
)

const defaultGeminiModel = "gemini-2.5-flash"

func main() {
	log.SetFlags(0)
	_ = godotenv.Load()

	timeout := flag.Duration("timeout", envDuration("INGEST_TIMEOUT", 2*time.Minute), "overall ingest timeout")
	flag.Parse()

	if flag.NArg() != 1 {
		fmt.Fprintf(os.Stderr, "usage: %s [flags] <blog-url>\n", os.Args[0])
		flag.PrintDefaults()
		os.Exit(2)
	}

	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()

	httpClient := &http.Client{Timeout: envDuration("HTTP_TIMEOUT", 60*time.Second)}
	geminiClient, err := newGeminiClient(ctx, httpClient)
	if err != nil {
		log.Fatalf("gemini setup failed: %v", err)
	}

	modelName := envString("GEMINI_MODEL", defaultGeminiModel)
	loader, err := ingest.New(ingest.Config{
		HTTPClient:            httpClient,
		CloudflareAPIKey:      os.Getenv("CLOUDFLARE_API_KEY"),
		CloudflareAccountID:   os.Getenv("CLOUDFLARE_ACCOUNT_ID"),
		FirecrawlAPIKey:       os.Getenv("FIRECRAWL_API_KEY"),
		MaxResponseBytes:      envInt64("INGEST_MAX_RESPONSE_BYTES", 20*1024*1024),
		EnableImageEnrichment: true,
		ImageEnricher:         ingestimage.NewImageEnricher(llm.NewGemini(geminiClient, modelName), httpClient),
	})
	if err != nil {
		log.Fatalf("loader setup failed: %v", err)
	}

	doc, err := loader.LoadURL(ctx, flag.Arg(0))
	if err != nil {
		log.Fatalf("ingest failed: %v", err)
	}

	fmt.Println(doc.Markdown)
}

func newGeminiClient(ctx context.Context, httpClient *http.Client) (*genai.Client, error) {
	apiKey := envString("GOOGLE_API_KEY", os.Getenv("GEMINI_API_KEY"))
	if apiKey == "" {
		return nil, fmt.Errorf("set GEMINI_API_KEY or GOOGLE_API_KEY for image enrichment")
	}
	return genai.NewClient(ctx, &genai.ClientConfig{
		APIKey:     apiKey,
		HTTPClient: httpClient,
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
