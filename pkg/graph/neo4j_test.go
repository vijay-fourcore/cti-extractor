package graph

import (
	"encoding/json"
	"reflect"
	"testing"
)

// enumString mimics the extractors' custom string types (e.g. infrastructure.IsCompromised).
type enumString string

func TestCypherPropsCoercesToNeo4jValues(t *testing.T) {
	props := map[string]any{
		"hash":               "abc",
		"is_compromised":     enumString("true"),         // custom string type -> plain string
		"injected_processes": []string{"explorer.exe"},   // scalar list -> list
		"ttp":                map[string]any{"id": "T1"}, // object -> JSON string
		"files": []map[string]any{ // array of objects -> JSON string
			{"filepath": "/tmp/x", "role": "component"},
		},
		"empty": nil, // dropped
	}

	got := cypherProps(props)

	if got["hash"] != "abc" {
		t.Fatalf("hash = %#v", got["hash"])
	}
	if got["is_compromised"] != "true" {
		t.Fatalf("custom string type should coerce to string, got %#v", got["is_compromised"])
	}
	if !reflect.DeepEqual(got["injected_processes"], []string{"explorer.exe"}) {
		t.Fatalf("scalar list should stay a list, got %#v", got["injected_processes"])
	}
	if _, ok := got["empty"]; ok {
		t.Fatalf("nil prop should be dropped")
	}

	// ttp and files must be JSON strings that round-trip.
	for _, k := range []string{"ttp", "files"} {
		s, ok := got[k].(string)
		if !ok {
			t.Fatalf("%s should be a JSON string, got %T", k, got[k])
		}
		if !json.Valid([]byte(s)) {
			t.Fatalf("%s is not valid JSON: %q", k, s)
		}
	}
}

func TestNodeTypeIndexValidatesGraphForNeo4j(t *testing.T) {
	g := Graph{
		Nodes: []Node{
			{ID: "actor-1", Type: TypeThreatActor},
			{ID: "step-1", Type: TypeStep},
		},
	}

	got, err := nodeTypeIndex(g)
	if err != nil {
		t.Fatalf("nodeTypeIndex returned error: %v", err)
	}
	if got["actor-1"] != TypeThreatActor || got["step-1"] != TypeStep {
		t.Fatalf("unexpected index: %#v", got)
	}
}

func TestNodeTypeIndexRejectsInvalidGraphForNeo4j(t *testing.T) {
	tests := []struct {
		name string
		g    Graph
	}{
		{
			name: "empty id",
			g:    Graph{Nodes: []Node{{Type: TypeThreatActor}}},
		},
		{
			name: "unsupported label",
			g:    Graph{Nodes: []Node{{ID: "x", Type: "Unsupported"}}},
		},
		{
			name: "duplicate id with different labels",
			g: Graph{Nodes: []Node{
				{ID: "x", Type: TypeThreatActor},
				{ID: "x", Type: TypeStep},
			}},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := nodeTypeIndex(tt.g); err == nil {
				t.Fatalf("expected error")
			}
		})
	}
}

func TestEdgeCypherUsesEndpointLabels(t *testing.T) {
	got := edgeCypher(TypeStep, TypeHash, RelInvolves)
	want := "MATCH (a:Step {id:$from}), (b:Hash {id:$to}) MERGE (a)-[r:INVOLVES]->(b) SET r += $props"
	if got != want {
		t.Fatalf("edge cypher = %q, want %q", got, want)
	}
}
