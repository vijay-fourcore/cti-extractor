package pipeline

import (
	"reflect"
	"testing"

	"github.com/vijay-fourcore/cti-extractor/pkg/extractors/executable"
	"github.com/vijay-fourcore/cti-extractor/pkg/extractors/infrastructure"
	"github.com/vijay-fourcore/cti-extractor/pkg/extractors/playbook"
)

func TestNormalizeCleansAndFiltersExtractionResults(t *testing.T) {
	infra, execs, actors := Normalize(
		[]infrastructure.Infrastructure{
			{DomainOrIP: " Example.COM ", Confidence: "HIGH"},
			{DomainOrIP: "example.com"},
			{DomainOrIP: " "},
		},
		[]executable.Hash{
			{Hash: " ABC ", InjectedProcesses: []string{" proc.exe ", "proc.exe"}, C2s: []executable.C2{{DomainOrIP: " C2.EXAMPLE "}}, Confidence: "medium"},
			{Hash: "abc"},
			{Hash: ""},
		},
		[]playbook.ThreatActor{
			{Name: "Unknown"},
			{
				Name:    " APT-X ",
				Aliases: []string{" x ", "x"},
				Playbooks: []playbook.Playbook{{
					Name: " Chain ",
					Steps: []playbook.Step{
						{},
						{
							ID:                 " step-1 ",
							InfrastructureRefs: []string{" Example.COM ", "missing.example"},
							HashRefs:           []string{" ABC ", "missinghash"},
							Confidence:         "LOW",
						},
					},
				}},
			},
		},
	)

	if len(infra) != 1 || infra[0].DomainOrIP != "example.com" || infra[0].Confidence != "high" {
		t.Fatalf("infra = %#v", infra)
	}
	if len(execs) != 1 || execs[0].Hash != "abc" || !reflect.DeepEqual(execs[0].InjectedProcesses, []string{"proc.exe"}) {
		t.Fatalf("execs = %#v", execs)
	}
	if got := execs[0].C2s[0].DomainOrIP; got != "c2.example" {
		t.Fatalf("c2 = %q", got)
	}
	if len(actors) != 1 || actors[0].Name != "APT-X" || !reflect.DeepEqual(actors[0].Aliases, []string{"x"}) {
		t.Fatalf("actors = %#v", actors)
	}
	step := actors[0].Playbooks[0].Steps[0]
	if step.ID != "step-1" || step.Confidence != "low" {
		t.Fatalf("step = %#v", step)
	}
	if !reflect.DeepEqual(step.InfrastructureRefs, []string{"example.com"}) ||
		!reflect.DeepEqual(step.HashRefs, []string{"abc"}) {
		t.Fatalf("refs = %#v %#v", step.InfrastructureRefs, step.HashRefs)
	}
}
