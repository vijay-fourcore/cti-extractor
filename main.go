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
	"github.com/FourCoreLabs/cti-extractor/pkg/extractors/playbook"
	"github.com/FourCoreLabs/cti-extractor/pkg/graph"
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
	outPath := flag.String("out", "graph.json", "path to write the knowledge graph JSON")
	flag.Parse()

	if flag.NArg() != 1 {
		fmt.Fprintf(os.Stderr, "usage: %s [flags] <blog-url>\n", os.Args[0])
		flag.PrintDefaults()
		os.Exit(2)
	}

	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()

	zap.L().Info("starting cti-extractor",
		zap.String("url", flag.Arg(0)),
		zap.String("extraction_provider", envString("EXTRACTION_PROVIDER", "gemini")),
		zap.String("vision_provider", envString("VISION_PROVIDER", "gemini")),
		zap.Duration("timeout", *timeout),
	)

	httpClient := &http.Client{Timeout: envDuration("HTTP_TIMEOUT", 60*time.Second)}

	extractionLLM, err := buildLLMClient(ctx, "EXTRACTION")
	if err != nil {
		log.Fatalf("extraction LLM setup failed: %v", err)
	}
	visionLLM, err := buildLLMClient(ctx, "VISION")
	if err != nil {
		log.Fatalf("vision LLM setup failed: %v", err)
	}

	loader, err := ingest.New(ingest.Config{
		HTTPClient:            httpClient,
		CloudflareAPIKey:      os.Getenv("CLOUDFLARE_API_KEY"),
		CloudflareAccountID:   os.Getenv("CLOUDFLARE_ACCOUNT_ID"),
		FirecrawlAPIKey:       os.Getenv("FIRECRAWL_API_KEY"),
		MaxResponseBytes:      envInt64("INGEST_MAX_RESPONSE_BYTES", 20*1024*1024),
		EnableImageEnrichment: true,
		ImageEnricher:         ingestimage.NewImageEnricher(visionLLM, httpClient, int(envInt64("IMAGE_ENRICH_CONCURRENCY", 4))),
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

	// Stage 1: IOC extraction (parallel)
	infraExtractor := infrastructure.New(extractionLLM)
	execExtractor := executable.New(extractionLLM)

	var (
		infra []infrastructure.Infrastructure
		execs []executable.Hash
		mu    sync.Mutex
		wg    sync.WaitGroup
		errs  []string
	)

	wg.Add(2)
	go func() {
		defer wg.Done()
		result, err := infraExtractor.Extract(ctx, doc.Markdown)
		mu.Lock()
		defer mu.Unlock()
		if err != nil {
			errs = append(errs, "infrastructure: "+err.Error())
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
			errs = append(errs, "executable: "+err.Error())
			return
		}
		execs = result
	}()
	wg.Wait()

	for _, e := range errs {
		zap.L().Error("ioc extraction error", zap.String("detail", e))
	}
	zap.L().Info("ioc extraction complete",
		zap.Int("infrastructure", len(infra)),
		zap.Int("executables", len(execs)),
	)

	// Stage 2: Playbook extraction (sequential, depends on IOCs)
	playbookExtractor := playbook.New(extractionLLM)
	actors, err := playbookExtractor.Extract(ctx, doc.Markdown, infra, execs)
	if err != nil {
		zap.L().Error("playbook extraction error", zap.Error(err))
	}

	fmt.Println(buildSummary(infra, execs, actors))

	// Phase 3: assemble + persist the knowledge graph.
	g := graph.Build(infra, execs, actors)
	if err := writeGraph(*outPath, g); err != nil {
		zap.L().Error("write graph failed", zap.String("path", *outPath), zap.Error(err))
	} else {
		zap.L().Info("knowledge graph written", zap.String("path", *outPath),
			zap.Int("nodes", len(g.Nodes)), zap.Int("edges", len(g.Edges)))
	}

	// Optional: push to Neo4j for visualization (set NEO4J_URI to enable).
	if uri := cleanEnv(os.Getenv("NEO4J_URI")); uri != "" {
		neoCtx, cancel := context.WithTimeout(context.Background(), envDuration("NEO4J_TIMEOUT", 2*time.Minute))
		cfg := graph.Neo4jConfig{
			URI:      uri,
			User:     envString("NEO4J_USER", "neo4j"),
			Password: os.Getenv("NEO4J_PASSWORD"),
			Database: cleanEnv(os.Getenv("NEO4J_DATABASE")),
			Replace:  envBool("NEO4J_REPLACE", false),
		}
		err := graph.PushNeo4jWithConfig(neoCtx, g, cfg)
		cancel()
		if err != nil {
			zap.L().Error("neo4j push failed", zap.Error(err))
		} else {
			zap.L().Info("knowledge graph pushed to neo4j",
				zap.String("uri", uri),
				zap.String("database", cfg.Database),
				zap.Bool("replace", cfg.Replace),
			)
		}
	}
}

func writeGraph(path string, g graph.Graph) error {
	data, err := json.MarshalIndent(g, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, 0o644)
}

func buildSummary(
	infra []infrastructure.Infrastructure,
	execs []executable.Hash,
	actors []playbook.ThreatActor,
) string {
	var b strings.Builder

	w := func(format string, args ...any) { fmt.Fprintf(&b, format+"\n", args...) }
	line := func() {
		w("────────────────────────────────────────")
	}

	w("╔══════════════════════════════════════╗")
	w("║       CTI EXTRACTION SUMMARY         ║")
	w("╚══════════════════════════════════════╝")
	b.WriteString("\n")

	// ── Threat Actors & Playbooks ──────────────────────────────────────
	if len(actors) > 0 {
		w("## THREAT ACTORS (%d)", len(actors))
		line()
		for _, actor := range actors {
			aliases := "—"
			if len(actor.Aliases) > 0 {
				aliases = strings.Join(actor.Aliases, ", ")
			}
			w("  Actor : %s", actor.Name)
			w("  Aliases    : %s", aliases)
			w("  Country    : %s", strOrNone(actor.Country))
			w("  Motivation : %s", string(actor.Motivation))
			w("  Transfers Access: %s", string(actor.TransfersAccess))
			b.WriteString("\n")

			for _, pb := range actor.Playbooks {
				w("  ▶ Playbook: %s", pb.Name)
				w("    %s", pb.Description)
				b.WriteString("\n")
				for i, step := range pb.Steps {
					ttp := step.TTP
					sub := ""
					if ttp.SubtechniqueID != "" {
						sub = fmt.Sprintf(" › %s %s", ttp.SubtechniqueID, ttp.SubtechniqueName)
					}
					w("    Step %d [%s %s] %s %s%s",
						i+1, ttp.TacticID, ttp.TacticName, ttp.TechniqueID, ttp.TechniqueName, sub)
					w("      Procedure : %s", ttp.Procedure)
					if len(step.InfrastructureRefs) > 0 {
						w("      Infra     : %s", strings.Join(step.InfrastructureRefs, ", "))
					}
					if len(step.HashRefs) > 0 {
						w("      Hashes    : %s", strings.Join(step.HashRefs, ", "))
					}
					b.WriteString("\n")
				}
			}
		}
	}

	// ── Infrastructure IOCs ────────────────────────────────────────────
	w("## INFRASTRUCTURE IOCs (%d)", len(infra))
	line()
	if len(infra) == 0 {
		w("  (none extracted)")
	}
	for _, ioc := range infra {
		w("  %-40s  compromised:%-5s  stage:%-25s  usage:%s",
			ioc.DomainOrIP,
			string(ioc.IsCompromised),
			string(ioc.AttackStage),
			string(ioc.Usage),
		)
	}
	b.WriteString("\n")

	// ── Executable IOCs ────────────────────────────────────────────────
	w("## EXECUTABLE IOCs (%d)", len(execs))
	line()
	if len(execs) == 0 {
		w("  (none extracted)")
	}
	for _, h := range execs {
		w("  Hash : %s", h.Hash)
		w("    Execution  : %s", string(h.ExecutionForm))
		w("    Filepath   : %s", strOrNone(h.Filepath))
		w("    Cmdline    : %s", strOrNone(h.Cmdline))
		w("    Injection  : %s", string(h.Injection))
		if len(h.InjectedProcesses) > 0 {
			w("    Injects → : %s", strings.Join(h.InjectedProcesses, ", "))
		}
		for _, f := range h.Files {
			w("    File       : %s  masquerading:%s  role:%s", f.Filepath, string(f.IsMasquerading), string(f.Role))
		}
		for _, c2 := range h.C2s {
			w("    C2         : %s  behavior:%s", c2.DomainOrIP, string(c2.C2Behavior))
		}
		b.WriteString("\n")
	}

	return b.String()
}

func strOrNone(s string) string {
	if s == "" {
		return "None"
	}
	return s
}

func buildLogger() *zap.Logger {
	cfg := zap.NewDevelopmentConfig()
	if !strings.EqualFold(os.Getenv("LOG_LEVEL"), "debug") {
		cfg.Level.SetLevel(zap.InfoLevel)
	}
	l, _ := cfg.Build()
	return l
}

// buildLLMClient builds a client from <PREFIX>_PROVIDER / _API_KEY / _MODEL / _TIMEOUT
// / _MAX_TOKENS / _THINKING.
func buildLLMClient(ctx context.Context, prefix string) (llm.Client, error) {
	apiKey := os.Getenv(prefix + "_API_KEY")
	timeout := envDuration(prefix+"_TIMEOUT", 5*time.Minute)
	maxTokens := int(envInt64(prefix+"_MAX_TOKENS", 32768))
	switch envString(prefix+"_PROVIDER", "gemini") {
	case "openrouter":
		if apiKey == "" {
			return nil, fmt.Errorf("set %s_API_KEY for openrouter provider", prefix)
		}
		model := envString(prefix+"_MODEL", defaultOpenRouterModel)
		return llm.NewOpenRouter(apiKey, model, &http.Client{Timeout: timeout}, maxTokens), nil
	default: // gemini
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
		return llm.NewGemini(gc, envString(prefix+"_MODEL", defaultGeminiModel), maxTokens, envString(prefix+"_THINKING", "low")), nil
	}
}

func envString(key, fallback string) string {
	if value := cleanEnv(os.Getenv(key)); value != "" {
		return value
	}
	return fallback
}

func cleanEnv(value string) string {
	value = strings.TrimSpace(value)
	if strings.HasPrefix(value, "#") {
		return ""
	}
	return value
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

func envBool(key string, fallback bool) bool {
	value := os.Getenv(key)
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
