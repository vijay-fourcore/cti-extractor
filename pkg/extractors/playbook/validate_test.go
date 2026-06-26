package playbook

import (
	"testing"

	"github.com/vijay-fourcore/cti-extractor/pkg/extractors/executable"
	"github.com/vijay-fourcore/cti-extractor/pkg/extractors/infrastructure"
)

func actorsWith(step Step) []ThreatActor {
	return []ThreatActor{{Playbooks: []Playbook{{Steps: []Step{step}}}}}
}

func TestValidateAttackClearsHallucinatedIDs(t *testing.T) {
	actors := actorsWith(Step{TTP: TTP{
		TacticID:       "TA0001",    // valid
		TechniqueID:    "T9999",     // hallucinated
		SubtechniqueID: "T1566.001", // valid
	}})

	cleared := validateAttack(actors)
	if cleared != 1 {
		t.Fatalf("cleared = %d, want 1", cleared)
	}
	ttp := actors[0].Playbooks[0].Steps[0].TTP
	if ttp.TacticID != "TA0001" || ttp.SubtechniqueID != "T1566.001" {
		t.Fatalf("valid ids should be kept: %+v", ttp)
	}
	if ttp.TechniqueID != "" {
		t.Fatalf("hallucinated technique id should be cleared, got %q", ttp.TechniqueID)
	}
}

func TestFilterRefsDropsUnknownIOCs(t *testing.T) {
	actors := actorsWith(Step{
		InfrastructureRefs: []string{"1.2.3.4", "9.9.9.9"}, // second is unknown
		HashRefs:           []string{"abc", "def"},         // def is unknown
	})
	infra := []infrastructure.Infrastructure{{DomainOrIP: "1.2.3.4"}}
	hashes := []executable.Hash{{Hash: "abc"}}

	dropped := filterRefs(actors, infra, hashes)
	if dropped != 2 {
		t.Fatalf("dropped = %d, want 2", dropped)
	}
	step := actors[0].Playbooks[0].Steps[0]
	if len(step.InfrastructureRefs) != 1 || step.InfrastructureRefs[0] != "1.2.3.4" {
		t.Fatalf("infra refs = %v", step.InfrastructureRefs)
	}
	if len(step.HashRefs) != 1 || step.HashRefs[0] != "abc" {
		t.Fatalf("hash refs = %v", step.HashRefs)
	}
}

func TestFilterRefsKeepsDifferentCaseRefs(t *testing.T) {
	actors := actorsWith(Step{
		InfrastructureRefs: []string{"example.com"},
		HashRefs:           []string{"abc"},
	})
	infra := []infrastructure.Infrastructure{{DomainOrIP: "Example.COM"}}
	hashes := []executable.Hash{{Hash: "ABC"}}

	dropped := filterRefs(actors, infra, hashes)
	if dropped != 0 {
		t.Fatalf("dropped = %d, want 0", dropped)
	}
	step := actors[0].Playbooks[0].Steps[0]
	if len(step.InfrastructureRefs) != 1 || len(step.HashRefs) != 1 {
		t.Fatalf("refs = %#v %#v", step.InfrastructureRefs, step.HashRefs)
	}
}
