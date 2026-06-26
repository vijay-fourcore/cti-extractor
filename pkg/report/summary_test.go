package report

import (
	"strings"
	"testing"

	"github.com/vijay-fourcore/cti-extractor/pkg/extractors/executable"
	"github.com/vijay-fourcore/cti-extractor/pkg/extractors/infrastructure"
	"github.com/vijay-fourcore/cti-extractor/pkg/extractors/playbook"
)

func TestSummaryIncludesSectionsAndValues(t *testing.T) {
	got := Summary(
		[]infrastructure.Infrastructure{{DomainOrIP: "1.2.3.4", Usage: infrastructure.UsageC2}},
		[]executable.Hash{{Hash: "abc", Cmdline: "run me"}},
		[]playbook.ThreatActor{{
			Name: "APT-X",
			Playbooks: []playbook.Playbook{{
				Name: "Initial access",
				Steps: []playbook.Step{{
					TTP: playbook.TTP{TechniqueID: "T1059", TechniqueName: "Command and Scripting Interpreter"},
				}},
			}},
		}},
	)

	for _, want := range []string{
		"# CTI Extraction Summary",
		"## Threat Actors (1)",
		"APT-X",
		"## Infrastructure IOCs (1)",
		"1.2.3.4",
		"## Executable IOCs (1)",
		"abc",
		"`run me`",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("summary missing %q:\n%s", want, got)
		}
	}
}

func TestSummaryHandlesEmptySections(t *testing.T) {
	got := Summary(nil, nil, nil)
	if strings.Count(got, "None extracted") != 3 {
		t.Fatalf("expected empty text for all sections:\n%s", got)
	}
}
