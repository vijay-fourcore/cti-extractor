// Package graph assembles the extractor outputs into the paper's Phase 3 knowledge graph:
// a directed graph over ThreatActor → Playbook → Step → Infrastructure/Hash with INVOLVES
// edges from steps to the IOCs they use.
package graph

import (
	"fmt"
	"time"

	"go.uber.org/zap"

	"github.com/vijay-fourcore/cti-extractor/pkg/extractors/executable"
	"github.com/vijay-fourcore/cti-extractor/pkg/extractors/infrastructure"
	"github.com/vijay-fourcore/cti-extractor/pkg/extractors/playbook"
)

// Node types and edge relationships.
const (
	TypeThreatActor    = "ThreatActor"
	TypePlaybook       = "Playbook"
	TypeStep           = "Step"
	TypeInfrastructure = "Infrastructure"
	TypeHash           = "Hash"
	TypeReport         = "Report"

	RelHasPlaybook = "HAS_PLAYBOOK"
	RelHasStep     = "HAS_STEP"
	RelNext        = "NEXT"
	RelInvolves    = "INVOLVES"
	RelContacts    = "CONTACTS"
	RelExtracted   = "EXTRACTED"
)

type Node struct {
	ID    string         `json:"id"`
	Type  string         `json:"type"`
	Props map[string]any `json:"props,omitempty"`
}

type Edge struct {
	From  string         `json:"from"`
	To    string         `json:"to"`
	Rel   string         `json:"rel"`
	Props map[string]any `json:"props,omitempty"`
}

type Graph struct {
	Nodes []Node `json:"nodes"`
	Edges []Edge `json:"edges"`
}

type ReportMeta struct {
	URL                string    `json:"url"`
	Title              string    `json:"title"`
	ExtractedAt        time.Time `json:"extracted_at"`
	ExtractionProvider string    `json:"extraction_provider"`
	ExtractionModel    string    `json:"extraction_model"`
	VisionProvider     string    `json:"vision_provider"`
	VisionModel        string    `json:"vision_model"`
}

func infraID(v string) string { return "infra:" + v }
func hashID(v string) string  { return "hash:" + v }
func reportID(v string) string {
	if v == "" {
		return "report:unknown"
	}
	return "report:" + v
}

// Build assembles the knowledge graph and drops dangling edges (refs to IOCs that were
// never extracted). Integrity stats are logged.
func Build(meta ReportMeta, infra []infrastructure.Infrastructure, execs []executable.Hash, actors []playbook.ThreatActor) Graph {
	b := newBuilder()
	rid := reportID(meta.URL)
	b.addNode(rid, TypeReport, map[string]any{
		"url":                 meta.URL,
		"title":               meta.Title,
		"extracted_at":        meta.ExtractedAt.Format(time.RFC3339),
		"extraction_provider": meta.ExtractionProvider,
		"extraction_model":    meta.ExtractionModel,
		"vision_provider":     meta.VisionProvider,
		"vision_model":        meta.VisionModel,
	})

	for _, in := range infra {
		if in.DomainOrIP == "" {
			continue
		}
		b.addNode(infraID(in.DomainOrIP), TypeInfrastructure, map[string]any{
			"domain_or_IP":   in.DomainOrIP,
			"is_compromised": in.IsCompromised,
			"attack_stage":   in.AttackStage,
			"usage":          in.Usage,
			"evidence":       in.Evidence,
			"confidence":     in.Confidence,
		})
		b.addEdge(rid, infraID(in.DomainOrIP), RelExtracted, factProps(in.Evidence, in.Confidence))
	}

	for _, h := range execs {
		if h.Hash == "" {
			continue
		}
		b.addNode(hashID(h.Hash), TypeHash, map[string]any{
			"hash":               h.Hash,
			"execution_form":     h.ExecutionForm,
			"filepath":           h.Filepath,
			"injection":          h.Injection,
			"injected_processes": h.InjectedProcesses,
			"cmdline":            h.Cmdline,
			"files":              h.Files,
			"evidence":           h.Evidence,
			"confidence":         h.Confidence,
		})
		b.addEdge(rid, hashID(h.Hash), RelExtracted, factProps(h.Evidence, h.Confidence))
		for _, c2 := range h.C2s {
			if c2.DomainOrIP == "" {
				continue
			}
			id := infraID(c2.DomainOrIP)
			if !b.hasNode(id) { // C2 endpoint not in the infrastructure list — add a minimal node
				b.addNode(id, TypeInfrastructure, map[string]any{"domain_or_IP": c2.DomainOrIP})
				b.addEdge(rid, id, RelExtracted, nil)
			}
			b.addEdge(hashID(h.Hash), id, RelContacts, factProps(h.Evidence, h.Confidence))
		}
	}

	for ai, actor := range actors {
		aid := fallbackID(actor.ID, fmt.Sprintf("actor-%d", ai+1))
		b.addNode(aid, TypeThreatActor, map[string]any{
			"name":             actor.Name,
			"aliases":          actor.Aliases,
			"country":          actor.Country,
			"motivation":       actor.Motivation,
			"transfers_access": actor.TransfersAccess,
			"evidence":         actor.Evidence,
			"confidence":       actor.Confidence,
		})
		b.addEdge(rid, aid, RelExtracted, factProps(actor.Evidence, actor.Confidence))
		for pi, pb := range actor.Playbooks {
			pid := fallbackID(pb.ID, fmt.Sprintf("%s-playbook-%d", aid, pi+1))
			b.addNode(pid, TypePlaybook, map[string]any{
				"name":        pb.Name,
				"description": pb.Description,
				"evidence":    pb.Evidence,
				"confidence":  pb.Confidence,
			})
			b.addEdge(aid, pid, RelHasPlaybook, factProps(pb.Evidence, pb.Confidence))
			for si, st := range pb.Steps {
				sid := fallbackID(st.ID, fmt.Sprintf("%s-step-%d", pid, si+1))
				b.addNode(sid, TypeStep, map[string]any{
					"ttp":        st.TTP,
					"evidence":   st.Evidence,
					"confidence": st.Confidence,
				})
				b.addEdge(pid, sid, RelHasStep, factProps(st.Evidence, st.Confidence))
				if st.NextStepID != "" {
					b.addEdge(sid, st.NextStepID, RelNext, factProps(st.Evidence, st.Confidence))
				}
				for _, ref := range st.InfrastructureRefs {
					b.addEdge(sid, infraID(ref), RelInvolves, factProps(st.Evidence, st.Confidence))
				}
				for _, ref := range st.HashRefs {
					b.addEdge(sid, hashID(ref), RelInvolves, factProps(st.Evidence, st.Confidence))
				}
			}
		}
	}

	return b.finalize()
}

func fallbackID(id, fallback string) string {
	if id == "" {
		return fallback
	}
	return id
}

type builder struct {
	g     Graph
	index map[string]int // node id -> position in g.Nodes
}

func newBuilder() *builder { return &builder{index: map[string]int{}} }

func (b *builder) addNode(id, typ string, props map[string]any) {
	if id == "" {
		return
	}
	if _, ok := b.index[id]; ok {
		return // first definition wins
	}
	b.index[id] = len(b.g.Nodes)
	b.g.Nodes = append(b.g.Nodes, Node{ID: id, Type: typ, Props: props})
}

func (b *builder) hasNode(id string) bool {
	_, ok := b.index[id]
	return ok
}

func (b *builder) addEdge(from, to, rel string, props map[string]any) {
	b.g.Edges = append(b.g.Edges, Edge{From: from, To: to, Rel: rel, Props: props})
}

func factProps(evidence, confidence string) map[string]any {
	props := map[string]any{}
	if evidence != "" {
		props["evidence"] = evidence
	}
	if confidence != "" {
		props["confidence"] = confidence
	}
	if len(props) == 0 {
		return nil
	}
	return props
}

func (b *builder) finalize() Graph {
	kept := b.g.Edges[:0]
	dropped := 0
	for _, e := range b.g.Edges {
		if b.hasNode(e.From) && b.hasNode(e.To) {
			kept = append(kept, e)
		} else {
			dropped++
		}
	}
	b.g.Edges = kept

	cycles := countNextCycles(b.g)
	zap.L().Info("knowledge graph assembled",
		zap.Int("nodes", len(b.g.Nodes)),
		zap.Int("edges", len(b.g.Edges)),
		zap.Int("dangling_edges_dropped", dropped),
		zap.Int("next_cycles", cycles),
	)
	return b.g
}

// countNextCycles counts back-edges in the NEXT-edge subgraph (the step chain should be a DAG).
func countNextCycles(g Graph) int {
	next := map[string][]string{}
	for _, e := range g.Edges {
		if e.Rel == RelNext {
			next[e.From] = append(next[e.From], e.To)
		}
	}
	const (
		white = 0
		gray  = 1
		black = 2
	)
	color := map[string]int{}
	cycles := 0
	var dfs func(string)
	dfs = func(n string) {
		color[n] = gray
		for _, m := range next[n] {
			switch color[m] {
			case gray:
				cycles++
			case white:
				dfs(m)
			}
		}
		color[n] = black
	}
	for _, node := range g.Nodes {
		if node.Type == TypeStep && color[node.ID] == white {
			dfs(node.ID)
		}
	}
	return cycles
}
