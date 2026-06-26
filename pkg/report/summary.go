package report

import (
	"fmt"
	"strings"

	"github.com/vijay-fourcore/cti-extractor/pkg/extractors/executable"
	"github.com/vijay-fourcore/cti-extractor/pkg/extractors/infrastructure"
	"github.com/vijay-fourcore/cti-extractor/pkg/extractors/playbook"
)

func Summary(infra []infrastructure.Infrastructure, execs []executable.Hash, actors []playbook.ThreatActor) string {
	var b strings.Builder
	w := func(format string, args ...any) { fmt.Fprintf(&b, format+"\n", args...) }

	w("# CTI Extraction Summary")
	b.WriteString("\n")

	w("## Threat Actors (%d)", len(actors))
	if len(actors) == 0 {
		w("- None extracted")
	}
	for _, actor := range actors {
		aliases := "None"
		if len(actor.Aliases) > 0 {
			aliases = strings.Join(actor.Aliases, ", ")
		}
		w("- %s", strOrNone(actor.Name))
		w("  - Aliases: %s", aliases)
		w("  - Country: %s", strOrNone(actor.Country))
		w("  - Motivation: %s", strOrNone(string(actor.Motivation)))
		w("  - Transfers access: %s", strOrNone(string(actor.TransfersAccess)))
		w("  - Confidence: %s", strOrNone(actor.Confidence))
		if actor.Evidence != "" {
			w("  - Evidence: %s", actor.Evidence)
		}
		for _, pb := range actor.Playbooks {
			w("  - Playbook: %s", strOrNone(pb.Name))
			if pb.Description != "" {
				w("    - Description: %s", pb.Description)
			}
			w("    - Confidence: %s", strOrNone(pb.Confidence))
			if pb.Evidence != "" {
				w("    - Evidence: %s", pb.Evidence)
			}
			for i, step := range pb.Steps {
				ttp := step.TTP
				w("    - Step %d: %s %s", i+1, strOrNone(ttp.TechniqueID), strOrNone(ttp.TechniqueName))
				w("      - Confidence: %s", strOrNone(step.Confidence))
				if step.Evidence != "" {
					w("      - Evidence: %s", step.Evidence)
				}
				if ttp.Procedure != "" {
					w("      - Procedure: %s", ttp.Procedure)
				}
				if len(step.InfrastructureRefs) > 0 {
					w("      - Infrastructure: %s", strings.Join(step.InfrastructureRefs, ", "))
				}
				if len(step.HashRefs) > 0 {
					w("      - Hashes: %s", strings.Join(step.HashRefs, ", "))
				}
			}
		}
	}
	b.WriteString("\n")

	w("## Infrastructure IOCs (%d)", len(infra))
	if len(infra) == 0 {
		w("- None extracted")
	}
	for _, ioc := range infra {
		w("- %s: compromised=%s, stage=%s, usage=%s",
			ioc.DomainOrIP,
			strOrNone(string(ioc.IsCompromised)),
			strOrNone(string(ioc.AttackStage)),
			strOrNone(string(ioc.Usage)),
		)
		w("  - Confidence: %s", strOrNone(ioc.Confidence))
		if ioc.Evidence != "" {
			w("  - Evidence: %s", ioc.Evidence)
		}
	}
	b.WriteString("\n")

	w("## Executable IOCs (%d)", len(execs))
	if len(execs) == 0 {
		w("- None extracted")
	}
	for _, h := range execs {
		w("- %s: execution=%s, filepath=%s, injection=%s",
			h.Hash,
			strOrNone(string(h.ExecutionForm)),
			strOrNone(h.Filepath),
			strOrNone(string(h.Injection)),
		)
		w("  - Confidence: %s", strOrNone(h.Confidence))
		if h.Evidence != "" {
			w("  - Evidence: %s", h.Evidence)
		}
		if h.Cmdline != "" {
			w("  - Cmdline: `%s`", h.Cmdline)
		}
		if len(h.InjectedProcesses) > 0 {
			w("  - Injected processes: %s", strings.Join(h.InjectedProcesses, ", "))
		}
		for _, f := range h.Files {
			w("  - File: %s, masquerading=%s, role=%s",
				f.Filepath,
				strOrNone(string(f.IsMasquerading)),
				strOrNone(string(f.Role)),
			)
		}
		for _, c2 := range h.C2s {
			w("  - C2: %s, behavior=%s", c2.DomainOrIP, strOrNone(string(c2.C2Behavior)))
		}
	}

	return b.String()
}

func strOrNone(s string) string {
	if s == "" || s == "None" {
		return "None"
	}
	return s
}
