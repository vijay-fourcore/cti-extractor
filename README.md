# CTI Extractor

Extract CTI entities from a threat report URL, build a graph, and push it to Neo4j.

## Setup

Use the Go version from `go.mod`.

```sh
go mod download
```

Create a `.env` file or export these variables:

```sh
EXTRACTION_API_KEY=...
VISION_API_KEY=...

NEO4J_URI=bolt://localhost:7687
NEO4J_USER=neo4j
NEO4J_PASSWORD=...
NEO4J_DATABASE=neo4j
```

Defaults use Gemini. To use OpenRouter:

```sh
EXTRACTION_PROVIDER=openrouter
EXTRACTION_MODEL=google/gemma-4-31b-it
VISION_PROVIDER=openrouter
VISION_MODEL=google/gemma-4-31b-it
```

Optional fetch helpers:

```sh
CLOUDFLARE_API_KEY=...
CLOUDFLARE_ACCOUNT_ID=...
FIRECRAWL_API_KEY=...
```

## Run

```sh
go run ./cmd/cti-extractor \
  -graph-json graph.json \
  -summary summary.md \
  "https://example.com/threat-report"
```

Useful flags:

```sh
-neo4j-uri        Neo4j URI, overrides NEO4J_URI
-neo4j-user       Neo4j user, overrides NEO4J_USER
-neo4j-password   Neo4j password, overrides NEO4J_PASSWORD
-neo4j-database   Neo4j database, overrides NEO4J_DATABASE
-neo4j-replace    Delete existing CTI graph labels before import
-timeout          Overall extraction timeout
-neo4j-timeout    Neo4j push timeout
```

## Evaluate

```sh
go run ./cmd/eval -dir testdata/sample
```

The fixture directory must contain `report.md` and `truth.json`.

## Test

```sh
go test ./...
```
