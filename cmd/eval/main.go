// Command eval runs the extraction pipeline over a fixture (report.md + truth.json) and
// prints quality metrics. Requires EXTRACTION_PROVIDER/_API_KEY/_MODEL in the environment.
//
// Usage: go run ./cmd/eval -dir testdata/sample
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"path/filepath"

	"github.com/joho/godotenv"
	"google.golang.org/genai"

	"github.com/vijay-fourcore/cti-extractor/pkg/eval"
	"github.com/vijay-fourcore/cti-extractor/pkg/extractors/executable"
	"github.com/vijay-fourcore/cti-extractor/pkg/extractors/infrastructure"
	"github.com/vijay-fourcore/cti-extractor/pkg/extractors/playbook"
	"github.com/vijay-fourcore/cti-extractor/pkg/graph"
	"github.com/vijay-fourcore/cti-extractor/pkg/llm"
)

type truth struct {
	InfrastructureIOCs []string `json:"infrastructure_iocs"`
	Hashes             []string `json:"hashes"`
}

func main() {
	log.SetFlags(0)
	_ = godotenv.Load()
	dir := flag.String("dir", "testdata/sample", "fixture dir with report.md + truth.json")
	flag.Parse()

	md, err := os.ReadFile(filepath.Join(*dir, "report.md"))
	if err != nil {
		log.Fatalf("read report.md: %v", err)
	}
	var want truth
	if data, err := os.ReadFile(filepath.Join(*dir, "truth.json")); err != nil {
		log.Fatalf("read truth.json: %v", err)
	} else if err := json.Unmarshal(data, &want); err != nil {
		log.Fatalf("parse truth.json: %v", err)
	}

	ctx := context.Background()
	client, err := buildClient(ctx)
	if err != nil {
		log.Fatalf("llm setup: %v", err)
	}

	infra, _ := infrastructure.New(client).Extract(ctx, string(md))
	execs, _ := executable.New(client).Extract(ctx, string(md))
	actors, _ := playbook.New(client).Extract(ctx, string(md), infra, execs)
	g := graph.Build(graph.ReportMeta{URL: filepath.Join(*dir, "report.md"), Title: *dir}, infra, execs, actors)

	var predInfra, predHash []string
	for _, in := range infra {
		predInfra = append(predInfra, in.DomainOrIP)
	}
	for _, h := range execs {
		predHash = append(predHash, h.Hash)
	}

	infraF1 := eval.SetF1(predInfra, want.InfrastructureIOCs)
	hashF1 := eval.SetF1(predHash, want.Hashes)

	fmt.Printf("\n=== eval: %s ===\n", *dir)
	fmt.Printf("infrastructure  P=%.2f R=%.2f F1=%.2f  (pred %d / truth %d)\n",
		infraF1.Precision, infraF1.Recall, infraF1.F1, len(predInfra), len(want.InfrastructureIOCs))
	fmt.Printf("hashes          P=%.2f R=%.2f F1=%.2f  (pred %d / truth %d)\n",
		hashF1.Precision, hashF1.Recall, hashF1.F1, len(predHash), len(want.Hashes))
	fmt.Printf("graph           structural_integrity=%.2f  ioc_density=%.2f  (nodes %d / edges %d)\n",
		eval.StructuralIntegrity(g), eval.IOCIntegrationDensity(g), len(g.Nodes), len(g.Edges))
	fmt.Println("note: add per-instance attribute truth to also score Accuracy/BalancedAccuracy/FDR/FNR")
}

// buildClient mirrors main.buildLLMClient for the EXTRACTION role.
// ponytail: small duplication; factor into a shared pkg if a third caller appears.
func buildClient(ctx context.Context) (llm.Client, error) {
	apiKey := os.Getenv("EXTRACTION_API_KEY")
	model := os.Getenv("EXTRACTION_MODEL")
	if apiKey == "" {
		return nil, errors.New("set EXTRACTION_API_KEY")
	}
	if os.Getenv("EXTRACTION_PROVIDER") == "openrouter" {
		return llm.NewOpenRouter(apiKey, model, nil, 32768), nil
	}
	gc, err := genai.NewClient(ctx, &genai.ClientConfig{APIKey: apiKey})
	if err != nil {
		return nil, err
	}
	if model == "" {
		model = "gemini-2.5-flash"
	}
	return llm.NewGemini(gc, model, 32768, "medium"), nil
}
