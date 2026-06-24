// Package graph assembles the extractor outputs into the paper's Phase 3 knowledge graph:
// a directed graph over ThreatActor → Playbook → Step → Infrastructure/Hash with INVOLVES
// edges from steps to the IOCs they use.
package graph

import (
	"fmt"

	"go.uber.org/zap"

	"github.com/FourCoreLabs/cti-extractor/pkg/extractors/executable"
	"github.com/FourCoreLabs/cti-extractor/pkg/extractors/infrastructure"
	"github.com/FourCoreLabs/cti-extractor/pkg/extractors/playbook"
)

// Node types and edge relationships.
const (
	TypeThreatActor    = "ThreatActor"
	TypePlaybook       = "Playbook"
	TypeStep           = "Step"
	TypeInfrastructure = "Infrastructure"
	TypeHash           = "Hash"

	RelHasPlaybook = "HAS_PLAYBOOK"
	RelHasStep     = "HAS_STEP"
	RelNext        = "NEXT"
	RelInvolves    = "INVOLVES"
	RelContacts    = "CONTACTS"
)

type Node struct {
	ID    string         `json:"id"`
	Type  string         `json:"type"`
	Props map[string]any `json:"props,omitempty"`
}

type Edge struct {
	From string `json:"from"`
	To   string `json:"to"`
	Rel  string `json:"rel"`
}

type Graph struct {
	Nodes []Node `json:"nodes"`
	Edges []Edge `json:"edges"`
}

func infraID(v string) string { return "infra:" + v }
func hashID(v string) string  { return "hash:" + v }

// Build assembles the knowledge graph and drops dangling edges (refs to IOCs that were
// never extracted). Integrity stats are logged.
func Build(infra []infrastructure.Infrastructure, execs []executable.Hash, actors []playbook.ThreatActor) Graph {
	b := newBuilder()

	for _, in := range infra {
		if in.DomainOrIP == "" {
			continue
		}
		b.addNode(infraID(in.DomainOrIP), TypeInfrastructure, map[string]any{
			"domain_or_IP":   in.DomainOrIP,
			"is_compromised": in.IsCompromised,
			"attack_stage":   in.AttackStage,
			"usage":          in.Usage,
		})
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
		})
		for _, c2 := range h.C2s {
			if c2.DomainOrIP == "" {
				continue
			}
			id := infraID(c2.DomainOrIP)
			if !b.hasNode(id) { // C2 endpoint not in the infrastructure list — add a minimal node
				b.addNode(id, TypeInfrastructure, map[string]any{"domain_or_IP": c2.DomainOrIP})
			}
			b.addEdge(hashID(h.Hash), id, RelContacts)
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
		})
		for pi, pb := range actor.Playbooks {
			pid := fallbackID(pb.ID, fmt.Sprintf("%s-playbook-%d", aid, pi+1))
			b.addNode(pid, TypePlaybook, map[string]any{"name": pb.Name, "description": pb.Description})
			b.addEdge(aid, pid, RelHasPlaybook)
			for si, st := range pb.Steps {
				sid := fallbackID(st.ID, fmt.Sprintf("%s-step-%d", pid, si+1))
				b.addNode(sid, TypeStep, map[string]any{"ttp": st.TTP})
				b.addEdge(pid, sid, RelHasStep)
				if st.NextStepID != "" {
					b.addEdge(sid, st.NextStepID, RelNext)
				}
				for _, ref := range st.InfrastructureRefs {
					b.addEdge(sid, infraID(ref), RelInvolves)
				}
				for _, ref := range st.HashRefs {
					b.addEdge(sid, hashID(ref), RelInvolves)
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

func (b *builder) addEdge(from, to, rel string) {
	b.g.Edges = append(b.g.Edges, Edge{From: from, To: to, Rel: rel})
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
