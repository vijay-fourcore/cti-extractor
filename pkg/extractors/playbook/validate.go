package playbook

import (
	_ "embed"
	"encoding/json"
	"strings"

	"github.com/vijay-fourcore/cti-extractor/pkg/extractors/executable"
	"github.com/vijay-fourcore/cti-extractor/pkg/extractors/infrastructure"
)

// attack_ids.json is a slim {id: name} index of MITRE ATT&CK tactics + (sub)techniques,
// generated from mitre/cti enterprise-attack.json. Regenerate with:
//
//	curl -sL https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/enterprise-attack.json |
//	  jq -c '[.objects[] | select((.type=="attack-pattern" or .type=="x-mitre-tactic") and (.revoked!=true) and (.x_mitre_deprecated!=true)) | {key:(.external_references[]|select(.source_name=="mitre-attack").external_id), value:.name}] | from_entries' > attack_ids.json
//
//go:embed attack_ids.json
var attackIDsRaw []byte

var attackIDs = loadAttackIDs()

func loadAttackIDs() map[string]string {
	m := map[string]string{}
	_ = json.Unmarshal(attackIDsRaw, &m)
	return m
}

func validAttackID(id string) bool {
	_, ok := attackIDs[id]
	return ok
}

// validateAttack clears ATT&CK ids not present in the catalog (keeps names + procedure so
// the step is still usable). Returns the number of ids cleared.
func validateAttack(actors []ThreatActor) int {
	cleared := 0
	clear := func(id *string) {
		if *id != "" && !validAttackID(*id) {
			*id = ""
			cleared++
		}
	}
	for ai := range actors {
		for pi := range actors[ai].Playbooks {
			steps := actors[ai].Playbooks[pi].Steps
			for si := range steps {
				ttp := &steps[si].TTP
				clear(&ttp.TacticID)
				clear(&ttp.TechniqueID)
				clear(&ttp.SubtechniqueID)
			}
		}
	}
	return cleared
}

// filterRefs drops infrastructure_refs/hash_refs that point at IOCs not in the pre-extracted
// lists (the paper's "refs must come from the provided lists"). Returns the number dropped.
func filterRefs(actors []ThreatActor, infra []infrastructure.Infrastructure, hashes []executable.Hash) int {
	infraSet := make(map[string]struct{}, len(infra))
	for _, in := range infra {
		infraSet[strings.ToLower(strings.TrimSpace(in.DomainOrIP))] = struct{}{}
	}
	hashSet := make(map[string]struct{}, len(hashes))
	for _, h := range hashes {
		hashSet[strings.ToLower(strings.TrimSpace(h.Hash))] = struct{}{}
	}

	dropped := 0
	keep := func(refs []string, set map[string]struct{}) []string {
		out := refs[:0]
		for _, r := range refs {
			if _, ok := set[strings.ToLower(strings.TrimSpace(r))]; ok {
				out = append(out, r)
			} else {
				dropped++
			}
		}
		return out
	}
	for ai := range actors {
		for pi := range actors[ai].Playbooks {
			steps := actors[ai].Playbooks[pi].Steps
			for si := range steps {
				steps[si].InfrastructureRefs = keep(steps[si].InfrastructureRefs, infraSet)
				steps[si].HashRefs = keep(steps[si].HashRefs, hashSet)
			}
		}
	}
	return dropped
}
