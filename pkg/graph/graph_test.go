package graph

import (
	"testing"

	"github.com/vijay-fourcore/cti-extractor/pkg/extractors/executable"
	"github.com/vijay-fourcore/cti-extractor/pkg/extractors/infrastructure"
	"github.com/vijay-fourcore/cti-extractor/pkg/extractors/playbook"
)

func TestBuildWiresGraphAndDropsDanglingRefs(t *testing.T) {
	infra := []infrastructure.Infrastructure{{DomainOrIP: "1.2.3.4"}}
	execs := []executable.Hash{{
		Hash: "abc",
		C2s:  []executable.C2{{DomainOrIP: "5.6.7.8"}},
	}}
	actors := []playbook.ThreatActor{{
		ID:   "actor-1",
		Name: "APT-X",
		Playbooks: []playbook.Playbook{{
			ID: "playbook-1",
			Steps: []playbook.Step{
				{ID: "step-1", NextStepID: "step-2", InfrastructureRefs: []string{"1.2.3.4"}, HashRefs: []string{"abc"}},
				{ID: "step-2", InfrastructureRefs: []string{"9.9.9.9"}}, // dangling: never extracted
			},
		}},
	}}

	g := Build(ReportMeta{URL: "https://example.com/report", Title: "Threat Report"}, infra, execs, actors)

	if !hasNode(g, reportID("https://example.com/report")) ||
		!hasNode(g, infraID("1.2.3.4")) ||
		!hasNode(g, hashID("abc")) {
		t.Fatalf("expected infra+hash nodes, got %+v", g.Nodes)
	}
	if !hasEdge(g, reportID("https://example.com/report"), "actor-1", RelExtracted) ||
		!hasEdge(g, reportID("https://example.com/report"), infraID("1.2.3.4"), RelExtracted) ||
		!hasEdge(g, reportID("https://example.com/report"), hashID("abc"), RelExtracted) {
		t.Fatalf("expected report provenance edges")
	}
	// C2 endpoint not in the infra list still gets a node + CONTACTS edge.
	if !hasNode(g, infraID("5.6.7.8")) {
		t.Fatalf("expected C2 infra node for 5.6.7.8")
	}
	if !hasEdge(g, hashID("abc"), infraID("5.6.7.8"), RelContacts) {
		t.Fatalf("expected CONTACTS edge hash->c2")
	}
	// INVOLVES edges to extracted IOCs are kept...
	if !hasEdge(g, "step-1", infraID("1.2.3.4"), RelInvolves) ||
		!hasEdge(g, "step-1", hashID("abc"), RelInvolves) {
		t.Fatalf("expected INVOLVES edges from step-1")
	}
	// ...and the structural chain is intact.
	if !hasEdge(g, "actor-1", "playbook-1", RelHasPlaybook) ||
		!hasEdge(g, "playbook-1", "step-1", RelHasStep) ||
		!hasEdge(g, "step-1", "step-2", RelNext) {
		t.Fatalf("expected actor/playbook/step chain")
	}
	// Dangling ref to a non-extracted IOC is dropped (node absent, edge removed).
	if hasNode(g, infraID("9.9.9.9")) {
		t.Fatalf("dangling IOC should not have a node")
	}
	if hasEdge(g, "step-2", infraID("9.9.9.9"), RelInvolves) {
		t.Fatalf("dangling INVOLVES edge should be dropped")
	}
}

func TestBuildCopiesEvidenceConfidenceToProps(t *testing.T) {
	g := Build(
		ReportMeta{URL: "https://example.com/report"},
		[]infrastructure.Infrastructure{{
			DomainOrIP: "1.2.3.4",
			Evidence:   "connected to 1.2.3.4",
			Confidence: "high",
		}},
		nil,
		nil,
	)

	n := findNode(g, infraID("1.2.3.4"))
	if n == nil {
		t.Fatalf("missing infrastructure node")
	}
	if n.Props["evidence"] != "connected to 1.2.3.4" || n.Props["confidence"] != "high" {
		t.Fatalf("unexpected props: %#v", n.Props)
	}
}

func hasNode(g Graph, id string) bool {
	return findNode(g, id) != nil
}

func findNode(g Graph, id string) *Node {
	for _, n := range g.Nodes {
		if n.ID == id {
			return &n
		}
	}
	return nil
}

func hasEdge(g Graph, from, to, rel string) bool {
	for _, e := range g.Edges {
		if e.From == from && e.To == to && e.Rel == rel {
			return true
		}
	}
	return false
}
