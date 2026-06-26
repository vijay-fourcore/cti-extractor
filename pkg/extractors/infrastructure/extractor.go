package infrastructure

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"go.uber.org/zap"

	"github.com/vijay-fourcore/cti-extractor/pkg/llm"
)

var infrastructureSchema = json.RawMessage(`{
  "type": "array",
  "items": {
    "type": "object",
    "properties": {
      "domain_or_IP":   { "type": "string" },
      "is_compromised": { "type": "string", "enum": ["true", "false", "None"] },
      "attack_stage":   { "type": "string", "enum": ["initial_access", "post_initial_access", "both", "None"] },
      "usage":          { "type": "string", "enum": ["C2", "hosting", "both", "None"] },
      "evidence":       { "type": "string" },
      "confidence":     { "type": "string", "enum": ["high", "medium", "low", "None"] }
    },
    "required": ["domain_or_IP", "is_compromised", "attack_stage", "usage", "evidence", "confidence"]
  }
}`)

const extractionPrompt = `You are a structured threat intelligence extraction engine. Extract every infrastructure entity (domain or IP address) from the threat intelligence report provided.

## Output
Return a JSON array only — no prose, no markdown, no explanation.
Each element maps to one unique domain or IP observed as attacker-associated infrastructure.
Each element must include one short evidence quote from the report and an entity-level confidence value.
Indicators appear throughout the document — body text, fenced code blocks, tables, the "## Provider Markdown" section, the "## Extracted Links" list, and "### Image" enrichment sections. Scan ALL of them and extract every infrastructure indicator; never drop one because its classification is low-confidence (use "None" for that label instead).

## Evidence and inference
- Use only information that is explicitly stated or strongly implied in the report.
- Confidence levels:
  - High: explicit statements or direct behavioural descriptions.
  - Medium: strongly implied and supported by multiple consistent observations.
  - Low: weak or speculative — ignore low-confidence signals when assigning values.
- Absence of evidence for one label is not evidence for another.

## Decision framework (applies to all fields)
1. Identify candidate labels (set C) = labels in the field's allowed set (excluding 'None') that have explicit or strongly implied evidence.
2. If C is empty: assign 'None'.
3. If |C|=1: assign that label.
4. If |C|>1:
   - If the field defines a valid composite/union label ('both') and evidence supports all involved roles on the same artifact → assign 'both'.
   - Otherwise assign the label with the highest confidence.

## Field definitions

### domain_or_IP (string)
The domain or IP, refanged to canonical form: convert any defanged indicator (hxxp→http, [.]→., (.)→., [dot]→., [at]→@, [:]→:) back to its real value. Do not otherwise resolve or invent values. One record per unique artifact.

### is_compromised (enum: "true" | "false" | "None")
- "true": the host is explicitly stated to be compromised/hijacked — it belongs to a victim or third party and was taken over by the attacker.
- "false": the host is attacker-owned, rented, or registered infrastructure.
- "None": ownership status is not determinable from the report.

### attack_stage (enum: "initial_access" | "post_initial_access" | "both" | "None")
- "initial_access": used for delivery, phishing lures, exploit landing pages, or first-hop exploitation before the victim is compromised.
- "post_initial_access": used for C2 communications, lateral movement support, exfiltration, or persistence after initial compromise.
- "both": evidence supports both roles for this artifact.
- "None": stage is not determinable.

### usage (enum: "C2" | "hosting" | "both" | "None")
- "C2": used for command-and-control or implant beacon communications.
- "hosting": used to host and serve payloads, tools, scripts, or malicious files to victims.
- "both": artifact serves both C2 and hosting roles.
- "None": usage is not determinable.

### evidence (string)
One short quote or exact snippet from the report proving this infrastructure indicator is relevant. Empty string only if the indicator was selected from a table/list without surrounding prose.

### confidence (enum: "high" | "medium" | "low" | "None")
Entity-level confidence that this indicator is attacker-associated infrastructure. Use "high" for explicit statements, "medium" for strong implication, "low" only for weak support, and "None" only when no confidence can be assigned.

## Scope rules
- Extract every unique domain or IP associated with threat-actor infrastructure.
- Exclude victim infrastructure unless it was actively weaponized by the attacker.
- If a domain and an IP resolve to the same host but both appear distinctly in the report, emit separate records.
- Do not hallucinate indicators. If uncertain whether a string is infrastructure, omit it.`

var iocListSchema = json.RawMessage(`{"type":"array","items":{"type":"string"}}`)

const selectPrompt = `You are a threat intelligence IOC selector. From the report, list every infrastructure indicator (domain or IP address) that played an ACTIVE role in the adversary activity.

## Output
Return a JSON array of strings only — each a unique domain or IP, refanged to canonical form (hxxp→http, [.]→., (.)→., [dot]→., [at]→@, [:]→:).
Indicators appear throughout the document — body text, fenced code blocks, tables, the "## Provider Markdown" section, the "## Extracted Links" list, and "### Image" enrichment sections. Scan ALL of them.

## Selection rules
- Include domains/IPs used as attacker infrastructure: C2, payload hosting, phishing/delivery, exfiltration.
- Exclude benign or passively-mentioned infrastructure (vendor sites, references, the victim's own infrastructure unless weaponized by the attacker).
- Do not hallucinate. If uncertain whether a string is attacker infrastructure, omit it.`

type Extractor struct {
	llm llm.Client
}

func New(llm llm.Client) *Extractor {
	return &Extractor{llm: llm}
}

// Extract runs the paper's two-step flow: select atomic IOCs, then classify their attributes.
func (e *Extractor) Extract(ctx context.Context, markdown string) ([]Infrastructure, error) {
	iocs, err := e.selectIOCs(ctx, markdown)
	if err != nil {
		return nil, err
	}
	if len(iocs) == 0 {
		zap.L().Info("infrastructure extraction complete", zap.Int("count", 0))
		return nil, nil
	}
	return e.classify(ctx, markdown, iocs)
}

func (e *Extractor) selectIOCs(ctx context.Context, markdown string) ([]string, error) {
	zap.L().Info("selecting infrastructure IOCs")
	raw, err := e.llm.GenerateJSON(ctx, selectPrompt, []llm.Part{{Text: markdown}}, iocListSchema)
	if err != nil {
		return nil, fmt.Errorf("infrastructure selection: %w", err)
	}
	var iocs []string
	if err := json.Unmarshal([]byte(raw), &iocs); err != nil {
		return nil, fmt.Errorf("parse infrastructure selection: %w", err)
	}
	return dedupeStrings(iocs), nil
}

func (e *Extractor) classify(ctx context.Context, markdown string, iocs []string) ([]Infrastructure, error) {
	zap.L().Info("classifying infrastructure", zap.Int("count", len(iocs)))
	listJSON, _ := json.Marshal(iocs)
	userMsg := fmt.Sprintf("## Threat Intelligence Report\n%s\n\n## Infrastructure indicators to classify\nClassify exactly these %d indicators, one record each, in the same order:\n%s", markdown, len(iocs), listJSON)
	raw, err := e.llm.GenerateJSON(ctx, extractionPrompt, []llm.Part{{Text: userMsg}}, infrastructureSchema)
	if err != nil {
		return nil, fmt.Errorf("infrastructure classification: %w", err)
	}
	var results []Infrastructure
	if err := json.Unmarshal([]byte(raw), &results); err != nil {
		return nil, fmt.Errorf("parse infrastructure response: %w", err)
	}
	zap.L().Info("infrastructure extraction complete", zap.Int("count", len(results)))
	return results, nil
}

func dedupeStrings(in []string) []string {
	seen := make(map[string]struct{}, len(in))
	var out []string
	for _, s := range in {
		s = strings.TrimSpace(s)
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
