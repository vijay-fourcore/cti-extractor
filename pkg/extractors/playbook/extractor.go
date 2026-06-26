package playbook

import (
	"context"
	"encoding/json"
	"fmt"

	"go.uber.org/zap"

	"github.com/vijay-fourcore/cti-extractor/pkg/extractors/executable"
	"github.com/vijay-fourcore/cti-extractor/pkg/extractors/infrastructure"
	"github.com/vijay-fourcore/cti-extractor/pkg/llm"
)

var playbookSchema = json.RawMessage(`{
  "type": "array",
  "items": {
    "type": "object",
    "properties": {
      "id":   { "type": "string" },
      "name": { "type": "string" },
      "aliases":  { "type": "array", "items": { "type": "string" } },
      "country":  { "type": "string" },
      "motivation":       { "type": "string", "enum": ["espionage", "financial_gain", "both", "None"] },
      "transfers_access": { "type": "string", "enum": ["true", "false", "None"] },
      "evidence":         { "type": "string" },
      "confidence":       { "type": "string", "enum": ["high", "medium", "low", "None"] },
      "playbooks": {
        "type": "array",
        "items": {
          "type": "object",
          "properties": {
            "id":          { "type": "string" },
            "name":        { "type": "string" },
            "description": { "type": "string" },
            "evidence":    { "type": "string" },
            "confidence":  { "type": "string", "enum": ["high", "medium", "low", "None"] },
            "steps": {
              "type": "array",
              "items": {
                "type": "object",
                "properties": {
                  "id":           { "type": "string" },
                  "next_step_id": { "type": "string" },
                  "ttp": {
                    "type": "object",
                    "properties": {
                      "tactic_id":         { "type": "string" },
                      "tactic_name":       { "type": "string" },
                      "technique_id":      { "type": "string" },
                      "technique_name":    { "type": "string" },
                      "subtechnique_id":   { "type": "string" },
                      "subtechnique_name": { "type": "string" },
                      "procedure":         { "type": "string" }
                    },
                    "required": ["tactic_id", "tactic_name", "technique_id", "technique_name", "subtechnique_id", "subtechnique_name", "procedure"]
                  },
                  "infrastructure_refs": { "type": "array", "items": { "type": "string" } },
                  "hash_refs":           { "type": "array", "items": { "type": "string" } },
                  "evidence":            { "type": "string" },
                  "confidence":          { "type": "string", "enum": ["high", "medium", "low", "None"] }
                },
                "required": ["id", "next_step_id", "ttp", "infrastructure_refs", "hash_refs", "evidence", "confidence"]
              }
            }
          },
          "required": ["id", "name", "description", "evidence", "confidence", "steps"]
        }
      }
    },
    "required": ["id", "name", "aliases", "country", "motivation", "transfers_access", "evidence", "confidence", "playbooks"]
  }
}`)

const extractionPrompt = `You are a structured threat intelligence playbook extraction engine. Given a threat intelligence report and pre-extracted IOCs, construct a directed adversary playbook graph.

## Output
Return a JSON array of ThreatActor objects only — no prose, no markdown, no explanation.
Every ThreatActor, Playbook, and Step must include one short evidence quote from the report and an entity-level confidence value.
Be exhaustive: extract EVERY threat actor and EVERY distinct step described anywhere in the report (including code blocks, tables, the "## Provider Markdown" section, and "### Image" enrichment sections). Do not summarize, merge, or stop early — emit the complete graph even if it is long.

## Evidence and inference
- Use only information that is explicitly stated or strongly implied in the report.
- Confidence levels:
  - High: explicit statements or direct behavioural descriptions.
  - Medium: strongly implied and supported by multiple consistent observations.
  - Low: weak or speculative — ignore low-confidence signals.
- Absence of evidence for one label is not evidence for another.

## Decision framework (applies to all enum fields)
1. Identify candidate labels (set C) = labels in the field's allowed set (excluding 'None') with explicit or strongly implied evidence.
2. If C is empty: assign 'None'.
3. If |C|=1: assign that label.
4. If |C|>1: assign composite label ('both') if it exists and all roles are supported; otherwise assign the highest-confidence label.

## ThreatActor fields

### id (string)
A stable short identifier for this actor (e.g. "actor-1"). Must be unique.

### name (string)
The primary name or designation of the threat actor as stated in the report.

### aliases (array of strings)
All alternative names or group designations mentioned. Empty array if none.

### country (string)
Country of origin or attribution as stated. Empty string if not determinable.

### motivation (enum: "espionage" | "financial_gain" | "both" | "None")
- "espionage": primary goal is intelligence collection or data theft for state/competitive advantage.
- "financial_gain": primary goal is monetary — ransomware, fraud, cryptocurrency theft.
- "both": high-confidence evidence for both roles.
- "None": not determinable.

### transfers_access (enum: "true" | "false" | "None")
- "true": actor explicitly sells, leases, or transfers access to compromised environments to other actors.
- "false": explicitly stated as not transferring access.
- "None": not determinable.

### evidence (string)
One short quote or exact snippet proving this actor is named or described. Empty string only if the actor is unnamed but the report clearly describes actor activity.

### confidence (enum: "high" | "medium" | "low" | "None")
Entity-level confidence for this actor attribution. Use "high" for explicit naming, "medium" for strong implication, "low" only for weak support, and "None" only when no confidence can be assigned.

### playbooks (array of Playbook)
One Playbook per distinct adversary operation or campaign. Create separate Playbooks when the report shows:
- Explicit campaign names or operation codenames.
- Non-overlapping timeframes suggesting separate intrusions.
- Different victim targets, sectors, or geographic regions with unrelated objectives.
- Clearly distinct attack chains with no shared steps.
If no separation is evident, use a single Playbook.

## Playbook fields

### id (string)
A stable short identifier (e.g. "playbook-1"). Must be unique across all playbooks in the response.

### name (string)
Campaign name, operation codename, or a short descriptive label if unnamed.

### description (string)
A one-to-two sentence summary of the campaign objective and scope.

### evidence (string)
One short quote or exact snippet proving this operation/campaign exists.

### confidence (enum: "high" | "medium" | "low" | "None")
Entity-level confidence for this playbook/campaign.

### steps (array of Step, ordered chronologically)
Steps represent distinct threat actor actions. Infer chronological order from the report narrative. The first Step in the array is the earliest action.

## Step fields

### id (string)
A stable short identifier (e.g. "step-1"). Must be unique across all steps in the response.

### next_step_id (string)
The id of the next Step in sequence. Empty string "" if this is the terminal step of the playbook.

### ttp (TTP object)
Map the step to the most specific applicable MITRE ATT&CK tactic and technique.

#### tactic_id / tactic_name
The ATT&CK tactic ID (e.g. "TA0001") and name (e.g. "Initial Access").

#### technique_id / technique_name
The ATT&CK technique ID (e.g. "T1566") and name (e.g. "Phishing"). Use the most specific technique supported by the evidence.

#### subtechnique_id / subtechnique_name
Sub-technique ID (e.g. "T1566.001") and name if evidence supports that precision. Empty string if not applicable.

#### procedure (string)
The specific threat actor action as described in the report — the concrete behaviour that maps to this TTP. Quote or closely paraphrase the report.

### infrastructure_refs (array of strings)
domain_or_IP values from the Pre-extracted Infrastructure IOCs that this step directly involves. Only reference values that appear exactly in the provided list. Empty array if none apply.

### hash_refs (array of strings)
Hash values from the Pre-extracted Executable IOCs that this step directly involves. Only reference values that appear exactly in the provided list. Empty array if none apply.

### evidence (string)
One short quote or exact snippet proving this step happened.

### confidence (enum: "high" | "medium" | "low" | "None")
Entity-level confidence for this step. Use "high" for explicit procedure text, "medium" for strong implication, "low" only for weak support, and "None" only when no confidence can be assigned.

## Scope rules
- Extract every distinct threat actor and their associated campaigns present in the report.
- Steps must correspond to real actions described in the report — do not invent steps.
- IOC references must come exclusively from the provided pre-extracted lists — do not invent or modify identifiers.
- If a step involves an IOC not in the pre-extracted lists, leave the ref array empty.`

type Extractor struct {
	llm llm.Client
}

func New(llm llm.Client) *Extractor {
	return &Extractor{llm: llm}
}

func (e *Extractor) Extract(
	ctx context.Context,
	markdown string,
	infra []infrastructure.Infrastructure,
	hashes []executable.Hash,
) ([]ThreatActor, error) {
	zap.L().Info("extracting playbook", zap.Int("infra_iocs", len(infra)), zap.Int("hash_iocs", len(hashes)))

	infraJSON, err := json.Marshal(infra)
	if err != nil {
		return nil, fmt.Errorf("marshal infra iocs: %w", err)
	}
	hashJSON, err := json.Marshal(hashes)
	if err != nil {
		return nil, fmt.Errorf("marshal hash iocs: %w", err)
	}

	userMsg := fmt.Sprintf("## Threat Intelligence Report\n%s\n\n## Pre-extracted Infrastructure IOCs\n%s\n\n## Pre-extracted Executable IOCs\n%s",
		markdown, infraJSON, hashJSON)

	raw, err := e.llm.GenerateJSON(ctx, extractionPrompt, []llm.Part{{Text: userMsg}}, playbookSchema)
	if err != nil {
		return nil, fmt.Errorf("playbook extraction: %w", err)
	}

	var results []ThreatActor
	if err := json.Unmarshal([]byte(raw), &results); err != nil {
		return nil, fmt.Errorf("parse playbook response: %w", err)
	}

	cleared := validateAttack(results)
	dropped := filterRefs(results, infra, hashes)
	zap.L().Info("playbook extraction complete",
		zap.Int("threat_actors", len(results)),
		zap.Int("attack_ids_cleared", cleared),
		zap.Int("dangling_refs_dropped", dropped),
	)
	return results, nil
}
