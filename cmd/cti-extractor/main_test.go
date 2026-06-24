package main

import (
	"io"
	"testing"
	"time"
)

func TestParseArgsRequiresURL(t *testing.T) {
	_, err := parseArgs(nil, testEnv(map[string]string{"NEO4J_URI": "bolt://localhost:7687"}), io.Discard)
	if err == nil {
		t.Fatal("expected missing URL error")
	}
}

func TestParseArgsRequiresNeo4jURI(t *testing.T) {
	_, err := parseArgs([]string{"https://example.com/blog"}, testEnv(nil), io.Discard)
	if err == nil {
		t.Fatal("expected missing Neo4j URI error")
	}
}

func TestParseArgsUsesOutputFlagsAndEnv(t *testing.T) {
	opts, err := parseArgs([]string{
		"--graph-json", "graph.json",
		"--summary", "summary.md",
		"--neo4j-replace",
		"https://example.com/blog",
	}, testEnv(map[string]string{
		"NEO4J_URI":       "neo4j+s://example.databases.neo4j.io",
		"NEO4J_USER":      "neo4j-user",
		"NEO4J_PASSWORD":  "secret",
		"NEO4J_DATABASE":  "neo4j",
		"NEO4J_TIMEOUT":   "3m",
		"INGEST_TIMEOUT":  "9m",
		"HTTP_TIMEOUT":    "30s",
		"VISION_PROVIDER": "openrouter",
	}), io.Discard)
	if err != nil {
		t.Fatalf("parseArgs returned error: %v", err)
	}
	if opts.url != "https://example.com/blog" {
		t.Fatalf("url = %q", opts.url)
	}
	if opts.graphJSONPath != "graph.json" || opts.summaryPath != "summary.md" {
		t.Fatalf("output paths = %q %q", opts.graphJSONPath, opts.summaryPath)
	}
	if opts.neo4j.URI != "neo4j+s://example.databases.neo4j.io" ||
		opts.neo4j.User != "neo4j-user" ||
		opts.neo4j.Password != "secret" ||
		opts.neo4j.Database != "neo4j" ||
		!opts.neo4j.Replace {
		t.Fatalf("neo4j config = %#v", opts.neo4j)
	}
	if opts.timeout != 9*time.Minute || opts.neo4jTimeout != 3*time.Minute || opts.httpTimeout != 30*time.Second {
		t.Fatalf("timeouts = %v %v %v", opts.timeout, opts.neo4jTimeout, opts.httpTimeout)
	}
	if opts.visionProvider != "openrouter" {
		t.Fatalf("vision provider = %q", opts.visionProvider)
	}
}

func TestParseArgsFlagOverridesEnv(t *testing.T) {
	opts, err := parseArgs([]string{
		"--neo4j-uri", "bolt://override:7687",
		"--neo4j-user", "override-user",
		"--neo4j-password", "override-secret",
		"--neo4j-database", "override-db",
		"https://example.com/blog",
	}, testEnv(map[string]string{
		"NEO4J_URI":      "bolt://env:7687",
		"NEO4J_USER":     "env-user",
		"NEO4J_PASSWORD": "env-secret",
		"NEO4J_DATABASE": "env-db",
	}), io.Discard)
	if err != nil {
		t.Fatalf("parseArgs returned error: %v", err)
	}
	if opts.neo4j.URI != "bolt://override:7687" ||
		opts.neo4j.User != "override-user" ||
		opts.neo4j.Password != "override-secret" ||
		opts.neo4j.Database != "override-db" {
		t.Fatalf("neo4j config = %#v", opts.neo4j)
	}
}

func testEnv(values map[string]string) func(string) string {
	return func(key string) string {
		return values[key]
	}
}
