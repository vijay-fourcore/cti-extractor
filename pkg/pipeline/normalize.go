package pipeline

import (
	"strings"

	"github.com/vijay-fourcore/cti-extractor/pkg/extractors/executable"
	"github.com/vijay-fourcore/cti-extractor/pkg/extractors/infrastructure"
	"github.com/vijay-fourcore/cti-extractor/pkg/extractors/playbook"
)

func Normalize(
	infra []infrastructure.Infrastructure,
	execs []executable.Hash,
	actors []playbook.ThreatActor,
) ([]infrastructure.Infrastructure, []executable.Hash, []playbook.ThreatActor) {
	infra = normalizeInfra(infra)
	execs = normalizeExecs(execs)
	actors = normalizeActors(actors, infra, execs)
	return infra, execs, actors
}

func normalizeInfra(in []infrastructure.Infrastructure) []infrastructure.Infrastructure {
	seen := map[string]struct{}{}
	out := in[:0]
	for _, x := range in {
		x.DomainOrIP = strings.ToLower(strings.TrimSpace(x.DomainOrIP))
		x.Evidence = strings.TrimSpace(x.Evidence)
		x.Confidence = cleanConfidence(x.Confidence)
		if x.DomainOrIP == "" {
			continue
		}
		if _, ok := seen[x.DomainOrIP]; ok {
			continue
		}
		seen[x.DomainOrIP] = struct{}{}
		out = append(out, x)
	}
	return out
}

func normalizeExecs(in []executable.Hash) []executable.Hash {
	seen := map[string]struct{}{}
	out := in[:0]
	for _, x := range in {
		x.Hash = strings.ToLower(strings.TrimSpace(x.Hash))
		x.Filepath = strings.TrimSpace(x.Filepath)
		x.Cmdline = strings.TrimSpace(x.Cmdline)
		x.Evidence = strings.TrimSpace(x.Evidence)
		x.Confidence = cleanConfidence(x.Confidence)
		x.InjectedProcesses = dedupeTrim(x.InjectedProcesses, false)
		for i := range x.Files {
			x.Files[i].Filepath = strings.TrimSpace(x.Files[i].Filepath)
		}
		for i := range x.C2s {
			x.C2s[i].DomainOrIP = strings.ToLower(strings.TrimSpace(x.C2s[i].DomainOrIP))
		}
		if x.Hash == "" {
			continue
		}
		if _, ok := seen[x.Hash]; ok {
			continue
		}
		seen[x.Hash] = struct{}{}
		out = append(out, x)
	}
	return out
}

func normalizeActors(
	in []playbook.ThreatActor,
	infra []infrastructure.Infrastructure,
	execs []executable.Hash,
) []playbook.ThreatActor {
	infraSet := map[string]struct{}{}
	for _, x := range infra {
		infraSet[x.DomainOrIP] = struct{}{}
	}
	hashSet := map[string]struct{}{}
	for _, x := range execs {
		hashSet[x.Hash] = struct{}{}
	}

	out := in[:0]
	for _, actor := range in {
		actor.ID = strings.TrimSpace(actor.ID)
		actor.Name = strings.TrimSpace(actor.Name)
		actor.Country = strings.TrimSpace(actor.Country)
		actor.Evidence = strings.TrimSpace(actor.Evidence)
		actor.Confidence = cleanConfidence(actor.Confidence)
		actor.Aliases = dedupeTrim(actor.Aliases, false)
		if vague(actor.Name) {
			continue
		}
		actor.Playbooks = normalizePlaybooks(actor.Playbooks, infraSet, hashSet)
		out = append(out, actor)
	}
	return out
}

func normalizePlaybooks(in []playbook.Playbook, infraSet, hashSet map[string]struct{}) []playbook.Playbook {
	out := in[:0]
	for _, pb := range in {
		pb.ID = strings.TrimSpace(pb.ID)
		pb.Name = strings.TrimSpace(pb.Name)
		pb.Description = strings.TrimSpace(pb.Description)
		pb.Evidence = strings.TrimSpace(pb.Evidence)
		pb.Confidence = cleanConfidence(pb.Confidence)
		pb.Steps = normalizeSteps(pb.Steps, infraSet, hashSet)
		if pb.Name == "" && pb.Description == "" && len(pb.Steps) == 0 {
			continue
		}
		out = append(out, pb)
	}
	return out
}

func normalizeSteps(in []playbook.Step, infraSet, hashSet map[string]struct{}) []playbook.Step {
	out := in[:0]
	for _, st := range in {
		st.ID = strings.TrimSpace(st.ID)
		st.NextStepID = strings.TrimSpace(st.NextStepID)
		st.TTP.TacticID = strings.TrimSpace(st.TTP.TacticID)
		st.TTP.TacticName = strings.TrimSpace(st.TTP.TacticName)
		st.TTP.TechniqueID = strings.TrimSpace(st.TTP.TechniqueID)
		st.TTP.TechniqueName = strings.TrimSpace(st.TTP.TechniqueName)
		st.TTP.SubtechniqueID = strings.TrimSpace(st.TTP.SubtechniqueID)
		st.TTP.SubtechniqueName = strings.TrimSpace(st.TTP.SubtechniqueName)
		st.TTP.Procedure = strings.TrimSpace(st.TTP.Procedure)
		st.Evidence = strings.TrimSpace(st.Evidence)
		st.Confidence = cleanConfidence(st.Confidence)
		st.InfrastructureRefs = keepKnown(dedupeTrim(st.InfrastructureRefs, true), infraSet)
		st.HashRefs = keepKnown(dedupeTrim(st.HashRefs, true), hashSet)
		if emptyStep(st) {
			continue
		}
		out = append(out, st)
	}
	return out
}

func cleanConfidence(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "high", "medium", "low":
		return strings.ToLower(strings.TrimSpace(s))
	default:
		return "None"
	}
}

func dedupeTrim(in []string, lower bool) []string {
	seen := map[string]struct{}{}
	out := in[:0]
	for _, s := range in {
		s = strings.TrimSpace(s)
		if lower {
			s = strings.ToLower(s)
		}
		if s == "" {
			continue
		}
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	return out
}

func keepKnown(in []string, set map[string]struct{}) []string {
	out := in[:0]
	for _, s := range in {
		if _, ok := set[s]; ok {
			out = append(out, s)
		}
	}
	return out
}

func vague(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "unknown", "n/a", "na", "none":
		return true
	default:
		return false
	}
}

func emptyStep(st playbook.Step) bool {
	return st.ID == "" &&
		st.NextStepID == "" &&
		st.TTP.TacticID == "" &&
		st.TTP.TechniqueID == "" &&
		st.TTP.Procedure == "" &&
		len(st.InfrastructureRefs) == 0 &&
		len(st.HashRefs) == 0
}
