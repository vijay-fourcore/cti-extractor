package graph

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/neo4j/neo4j-go-driver/v5/neo4j"
)

var nodeLabels = []string{TypeThreatActor, TypePlaybook, TypeStep, TypeInfrastructure, TypeHash, TypeReport}
var relTypes = []string{RelHasPlaybook, RelHasStep, RelNext, RelInvolves, RelContacts, RelExtracted}

type Neo4jConfig struct {
	URI      string
	User     string
	Password string
	Database string
	Replace  bool
}

// PushNeo4j writes the graph to a Neo4j instance. Idempotent: id-unique constraints + MERGE,
// so re-running updates in place. Gated by the caller on NEO4J_URI being set.
func PushNeo4j(ctx context.Context, g Graph, uri, user, password string) error {
	return PushNeo4jWithConfig(ctx, g, Neo4jConfig{URI: uri, User: user, Password: password})
}

// PushNeo4jWithConfig writes the graph to Neo4j. By default it upserts nodes and
// relationships. Set Replace to remove existing CTI graph labels first, making Neo4j
// match the current graph.json output for visualization.
func PushNeo4jWithConfig(ctx context.Context, g Graph, cfg Neo4jConfig) error {
	if cfg.URI == "" {
		return fmt.Errorf("neo4j uri is required")
	}
	if cfg.User == "" {
		cfg.User = "neo4j"
	}
	nodeTypes, err := nodeTypeIndex(g)
	if err != nil {
		return err
	}

	driver, err := neo4j.NewDriverWithContext(cfg.URI, neo4j.BasicAuth(cfg.User, cfg.Password, ""))
	if err != nil {
		return fmt.Errorf("neo4j driver: %w", err)
	}
	defer driver.Close(ctx)
	if err := driver.VerifyConnectivity(ctx); err != nil {
		return fmt.Errorf("neo4j connect: %w", err)
	}

	session := driver.NewSession(ctx, neo4j.SessionConfig{
		AccessMode:   neo4j.AccessModeWrite,
		DatabaseName: cfg.Database,
	})
	defer session.Close(ctx)

	if cfg.Replace {
		q := "MATCH (n) WHERE any(label IN labels(n) WHERE label IN $labels) DETACH DELETE n"
		if err := runSession(ctx, session, q, map[string]any{"labels": nodeLabels}); err != nil {
			return fmt.Errorf("replace neo4j graph: %w", err)
		}
	}

	// Schema operations are executed as separate auto-commit statements. Consuming each
	// result forces Neo4j to return constraint errors at the failing label.
	for _, label := range nodeLabels {
		q := fmt.Sprintf("CREATE CONSTRAINT IF NOT EXISTS FOR (n:%s) REQUIRE n.id IS UNIQUE", label)
		if err := runSession(ctx, session, q, nil); err != nil {
			return fmt.Errorf("create %s id constraint: %w", label, err)
		}
	}

	// ponytail: single data transaction; batch if graphs ever get huge (CTI reports are tens–hundreds of nodes).
	_, err = session.ExecuteWrite(ctx, func(tx neo4j.ManagedTransaction) (any, error) {
		for _, n := range g.Nodes {
			if !contains(nodeLabels, n.Type) {
				return nil, fmt.Errorf("unsupported node label %q for node %q", n.Type, n.ID)
			}
			props := cypherProps(n.Props)
			props["id"] = n.ID
			q := fmt.Sprintf("MERGE (n:%s {id:$id}) SET n += $props", n.Type)
			if err := runTx(ctx, tx, q, map[string]any{"id": n.ID, "props": props}); err != nil {
				return nil, fmt.Errorf("upsert node %q (%s): %w", n.ID, n.Type, err)
			}
		}
		for _, e := range g.Edges {
			if !contains(relTypes, e.Rel) {
				return nil, fmt.Errorf("unsupported relationship %q for edge %q -> %q", e.Rel, e.From, e.To)
			}
			fromType, ok := nodeTypes[e.From]
			if !ok {
				return nil, fmt.Errorf("edge %q -> %q references missing source node", e.From, e.To)
			}
			toType, ok := nodeTypes[e.To]
			if !ok {
				return nil, fmt.Errorf("edge %q -> %q references missing target node", e.From, e.To)
			}
			q := edgeCypher(fromType, toType, e.Rel)
			props := cypherProps(e.Props)
			if err := runTx(ctx, tx, q, map[string]any{"from": e.From, "to": e.To, "props": props}); err != nil {
				return nil, fmt.Errorf("upsert edge %q -[%s]-> %q: %w", e.From, e.Rel, e.To, err)
			}
		}
		return nil, nil
	})
	if err != nil {
		return fmt.Errorf("write neo4j graph: %w", err)
	}
	return nil
}

// cypherProps coerces node props into Neo4j-valid property values: primitives and arrays of
// primitives stay as-is; objects / arrays-of-objects (Step.ttp, Hash.files) are JSON-encoded
// to a string. A JSON round-trip first strips custom string types (IsCompromised, etc.).
func cypherProps(props map[string]any) map[string]any {
	b, _ := json.Marshal(props)
	var norm map[string]any
	_ = json.Unmarshal(b, &norm)

	out := make(map[string]any, len(norm))
	for k, v := range norm {
		switch val := v.(type) {
		case nil:
			// skip null props
		case string, bool, float64:
			out[k] = val
		case []any:
			list := make([]string, 0, len(val))
			scalar := true
			for _, e := range val {
				switch e.(type) {
				case string, float64, bool:
					list = append(list, fmt.Sprint(e))
				default:
					scalar = false
				}
			}
			if scalar {
				out[k] = list
			} else {
				j, _ := json.Marshal(val)
				out[k] = string(j)
			}
		default: // object
			j, _ := json.Marshal(val)
			out[k] = string(j)
		}
	}
	return out
}

func runSession(ctx context.Context, session neo4j.SessionWithContext, q string, params map[string]any) error {
	result, err := session.Run(ctx, q, params)
	if err != nil {
		return err
	}
	_, err = result.Consume(ctx)
	return err
}

func runTx(ctx context.Context, tx neo4j.ManagedTransaction, q string, params map[string]any) error {
	result, err := tx.Run(ctx, q, params)
	if err != nil {
		return err
	}
	_, err = result.Consume(ctx)
	return err
}

func nodeTypeIndex(g Graph) (map[string]string, error) {
	out := make(map[string]string, len(g.Nodes))
	for _, n := range g.Nodes {
		if n.ID == "" {
			return nil, fmt.Errorf("node id is required for %s", n.Type)
		}
		if !contains(nodeLabels, n.Type) {
			return nil, fmt.Errorf("unsupported node label %q for node %q", n.Type, n.ID)
		}
		if previous, ok := out[n.ID]; ok && previous != n.Type {
			return nil, fmt.Errorf("node id %q has multiple labels: %s and %s", n.ID, previous, n.Type)
		}
		out[n.ID] = n.Type
	}
	return out, nil
}

func edgeCypher(fromType, toType, rel string) string {
	return fmt.Sprintf("MATCH (a:%s {id:$from}), (b:%s {id:$to}) MERGE (a)-[r:%s]->(b) SET r += $props", fromType, toType, rel)
}

func contains(xs []string, s string) bool {
	for _, x := range xs {
		if x == s {
			return true
		}
	}
	return false
}
