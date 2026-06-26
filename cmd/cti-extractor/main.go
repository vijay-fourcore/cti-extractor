package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/joho/godotenv"
	"github.com/vijay-fourcore/cti-extractor/pkg/graph"
	"github.com/vijay-fourcore/cti-extractor/pkg/llm"
	"github.com/vijay-fourcore/cti-extractor/pkg/pipeline"
	"github.com/vijay-fourcore/cti-extractor/pkg/report"
	"go.uber.org/zap"
	"google.golang.org/genai"
)

const defaultGeminiModel = "gemini-2.5-flash"
const defaultOpenRouterModel = "google/gemma-4-31b-it"

type options struct {
	url                string
	timeout            time.Duration
	httpTimeout        time.Duration
	maxResponseBytes   int64
	imageConcurrency   int
	graphJSONPath      string
	summaryPath        string
	neo4j              graph.Neo4jConfig
	neo4jTimeout       time.Duration
	extractionProvider string
	extractionModel    string
	visionProvider     string
	visionModel        string
}

func main() {
	log.SetFlags(0)
	_ = godotenv.Load()

	logger := buildLogger()
	zap.ReplaceGlobals(logger)
	defer logger.Sync() //nolint:errcheck

	opts, err := parseArgs(os.Args[1:], os.Getenv, os.Stderr)
	if errors.Is(err, flag.ErrHelp) {
		return
	}
	if err != nil {
		log.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), opts.timeout)
	defer cancel()

	zap.L().Info("starting cti-extractor",
		zap.String("url", opts.url),
		zap.String("extraction_provider", opts.extractionProvider),
		zap.String("extraction_model", opts.extractionModel),
		zap.String("vision_provider", opts.visionProvider),
		zap.String("vision_model", opts.visionModel),
		zap.Duration("timeout", opts.timeout),
	)

	extractionLLM, err := buildLLMClient(ctx, "EXTRACTION")
	if err != nil {
		log.Fatalf("extraction LLM setup failed: %v", err)
	}
	visionLLM, err := buildLLMClient(ctx, "VISION")
	if err != nil {
		log.Fatalf("vision LLM setup failed: %v", err)
	}

	httpClient := &http.Client{Timeout: opts.httpTimeout}
	result, err := pipeline.Run(ctx, opts.url, pipeline.Config{
		HTTPClient:            httpClient,
		ExtractionLLM:         extractionLLM,
		VisionLLM:             visionLLM,
		CloudflareAPIKey:      os.Getenv("CLOUDFLARE_API_KEY"),
		CloudflareAccountID:   os.Getenv("CLOUDFLARE_ACCOUNT_ID"),
		FirecrawlAPIKey:       os.Getenv("FIRECRAWL_API_KEY"),
		MaxResponseBytes:      opts.maxResponseBytes,
		ImageEnrichConcurrent: opts.imageConcurrency,
		ExtractionProvider:    opts.extractionProvider,
		ExtractionModel:       opts.extractionModel,
		VisionProvider:        opts.visionProvider,
		VisionModel:           opts.visionModel,
	})
	if err != nil {
		log.Fatalf("extract: %v", err)
	}

	if opts.graphJSONPath != "" {
		if err := writeGraph(opts.graphJSONPath, result.Graph); err != nil {
			log.Fatalf("write graph json: %v", err)
		}
	}
	if opts.summaryPath != "" {
		summary := report.Summary(result.Infrastructure, result.Executables, result.Actors)
		if err := os.WriteFile(opts.summaryPath, []byte(summary), 0o644); err != nil {
			log.Fatalf("write summary: %v", err)
		}
	}

	neoCtx, neoCancel := context.WithTimeout(context.Background(), opts.neo4jTimeout)
	err = graph.PushNeo4jWithConfig(neoCtx, result.Graph, opts.neo4j)
	neoCancel()
	if err != nil {
		log.Fatalf("push neo4j: %v", err)
	}

	fmt.Printf("pushed %d nodes and %d edges to Neo4j\n", len(result.Graph.Nodes), len(result.Graph.Edges))
}

func parseArgs(args []string, getenv func(string) string, output io.Writer) (options, error) {
	var opts options
	fs := flag.NewFlagSet("cti-extractor", flag.ContinueOnError)
	fs.SetOutput(output)

	neoURI := fs.String("neo4j-uri", "", "Neo4j URI; defaults to NEO4J_URI")
	neoUser := fs.String("neo4j-user", "", "Neo4j user; defaults to NEO4J_USER or neo4j")
	neoPassword := fs.String("neo4j-password", "", "Neo4j password; defaults to NEO4J_PASSWORD")
	neoDatabase := fs.String("neo4j-database", "", "Neo4j database; defaults to NEO4J_DATABASE")

	fs.StringVar(&opts.graphJSONPath, "graph-json", "", "optional path to write graph JSON")
	fs.StringVar(&opts.summaryPath, "summary", "", "optional path to write Markdown summary")
	fs.DurationVar(&opts.timeout, "timeout", envDuration(getenv, "INGEST_TIMEOUT", 10*time.Minute), "overall extraction timeout")
	fs.DurationVar(&opts.neo4jTimeout, "neo4j-timeout", envDuration(getenv, "NEO4J_TIMEOUT", 2*time.Minute), "Neo4j push timeout")
	fs.BoolVar(&opts.neo4j.Replace, "neo4j-replace", envBool(getenv, "NEO4J_REPLACE", false), "delete existing CTI graph labels before import")

	if err := fs.Parse(args); err != nil {
		return options{}, err
	}
	if fs.NArg() != 1 {
		fs.Usage()
		return options{}, fmt.Errorf("usage: cti-extractor [flags] <blog-url>")
	}

	opts.url = fs.Arg(0)
	opts.httpTimeout = envDuration(getenv, "HTTP_TIMEOUT", 60*time.Second)
	opts.maxResponseBytes = envInt64(getenv, "INGEST_MAX_RESPONSE_BYTES", 20*1024*1024)
	opts.imageConcurrency = int(envInt64(getenv, "IMAGE_ENRICH_CONCURRENCY", 4))
	opts.extractionProvider = envString(getenv, "EXTRACTION_PROVIDER", "gemini")
	opts.extractionModel = envString(getenv, "EXTRACTION_MODEL", defaultModel(opts.extractionProvider))
	opts.visionProvider = envString(getenv, "VISION_PROVIDER", "gemini")
	opts.visionModel = envString(getenv, "VISION_MODEL", defaultModel(opts.visionProvider))
	opts.neo4j.URI = envOrFlag(getenv, *neoURI, "NEO4J_URI", "")
	opts.neo4j.User = envOrFlag(getenv, *neoUser, "NEO4J_USER", "neo4j")
	opts.neo4j.Password = rawEnvOrFlag(getenv, *neoPassword, "NEO4J_PASSWORD")
	opts.neo4j.Database = envOrFlag(getenv, *neoDatabase, "NEO4J_DATABASE", "")
	if opts.neo4j.URI == "" {
		return options{}, fmt.Errorf("set NEO4J_URI or pass --neo4j-uri")
	}

	return opts, nil
}

func defaultModel(provider string) string {
	if provider == "openrouter" {
		return defaultOpenRouterModel
	}
	return defaultGeminiModel
}

func writeGraph(path string, g graph.Graph) error {
	data, err := json.MarshalIndent(g, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, 0o644)
}

func buildLogger() *zap.Logger {
	cfg := zap.NewDevelopmentConfig()
	if !strings.EqualFold(os.Getenv("LOG_LEVEL"), "debug") {
		cfg.Level.SetLevel(zap.InfoLevel)
	}
	l, _ := cfg.Build()
	return l
}

func buildLLMClient(ctx context.Context, prefix string) (llm.Client, error) {
	apiKey := os.Getenv(prefix + "_API_KEY")
	timeout := envDuration(os.Getenv, prefix+"_TIMEOUT", 5*time.Minute)
	maxTokens := int(envInt64(os.Getenv, prefix+"_MAX_TOKENS", 32768))
	switch envString(os.Getenv, prefix+"_PROVIDER", "gemini") {
	case "openrouter":
		if apiKey == "" {
			return nil, fmt.Errorf("set %s_API_KEY for openrouter provider", prefix)
		}
		model := envString(os.Getenv, prefix+"_MODEL", defaultOpenRouterModel)
		return llm.NewOpenRouter(apiKey, model, &http.Client{Timeout: timeout}, maxTokens), nil
	default:
		if apiKey == "" {
			return nil, fmt.Errorf("set %s_API_KEY for gemini provider", prefix)
		}
		gc, err := genai.NewClient(ctx, &genai.ClientConfig{
			APIKey:     apiKey,
			HTTPClient: &http.Client{Timeout: timeout},
		})
		if err != nil {
			return nil, err
		}
		return llm.NewGemini(gc, envString(os.Getenv, prefix+"_MODEL", defaultGeminiModel), maxTokens, envString(os.Getenv, prefix+"_THINKING", "low")), nil
	}
}

func envString(getenv func(string) string, key, fallback string) string {
	if value := cleanEnv(getenv(key)); value != "" {
		return value
	}
	return fallback
}

func envOrFlag(getenv func(string) string, flagValue, key, fallback string) string {
	if value := cleanEnv(flagValue); value != "" {
		return value
	}
	return envString(getenv, key, fallback)
}

func rawEnvOrFlag(getenv func(string) string, flagValue, key string) string {
	if flagValue != "" {
		return flagValue
	}
	return getenv(key)
}

func cleanEnv(value string) string {
	value = strings.TrimSpace(value)
	if strings.HasPrefix(value, "#") {
		return ""
	}
	return value
}

func envDuration(getenv func(string) string, key string, fallback time.Duration) time.Duration {
	value := getenv(key)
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

func envInt64(getenv func(string) string, key string, fallback int64) int64 {
	value := getenv(key)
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

func envBool(getenv func(string) string, key string, fallback bool) bool {
	value := getenv(key)
	if value == "" {
		return fallback
	}
	parsed, err := strconv.ParseBool(value)
	if err != nil {
		log.Printf("ignoring invalid %s=%q", key, value)
		return fallback
	}
	return parsed
}
