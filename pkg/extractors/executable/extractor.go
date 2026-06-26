package executable

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"go.uber.org/zap"

	"github.com/vijay-fourcore/cti-extractor/pkg/llm"
)

var executableSchema = json.RawMessage(`{
  "type": "array",
  "items": {
    "type": "object",
    "properties": {
      "hash":               { "type": "string" },
      "execution_form":     { "type": "string", "enum": ["filebased", "fileless", "None"] },
      "filepath":           { "type": "string" },
      "injection":          { "type": "string", "enum": ["true", "false", "None"] },
      "injected_processes": { "type": "array", "items": { "type": "string" } },
      "cmdline":            { "type": "string" },
      "files": {
        "type": "array",
        "items": {
          "type": "object",
          "properties": {
            "filepath":        { "type": "string" },
            "is_masquerading": { "type": "string", "enum": ["true", "false", "None"] },
            "role":            { "type": "string", "enum": ["component", "output", "None"] }
          },
          "required": ["filepath", "is_masquerading", "role"]
        }
      },
      "c2s": {
        "type": "array",
        "items": {
          "type": "object",
          "properties": {
            "domain_or_IP": { "type": "string" },
            "c2_behavior":  { "type": "string", "enum": ["active", "passive", "None"] }
          },
          "required": ["domain_or_IP", "c2_behavior"]
        }
      },
      "evidence":   { "type": "string" },
      "confidence": { "type": "string", "enum": ["high", "medium", "low", "None"] }
    },
    "required": ["hash", "execution_form", "filepath", "injection", "injected_processes", "cmdline", "files", "c2s", "evidence", "confidence"]
  }
}`)

const extractionPrompt = `You are a structured threat intelligence extraction engine. Extract every executable entity (malware sample or tool identified by a cryptographic hash) from the threat intelligence report provided.

## Output
Return a JSON array only — no prose, no markdown, no explanation.
Each element maps to one unique hash (MD5, SHA1, or SHA256) observed in the report.
Each element must include one short evidence quote from the report and an entity-level confidence value.
Use empty string "" for string fields with no evidence. Use empty array [] for list fields with no evidence.
Hashes and file paths appear throughout the document — body text, fenced code blocks, tables, the "## Provider Markdown" section, and "### Image" enrichment sections. Scan ALL of them and extract every hash; never drop one because its classification is low-confidence (use "None"/""/[] for that field instead). Refang any defanged C2 indicator (hxxp→http, [.]→., [at]→@, [:]→:) to its canonical form.

## Evidence and inference
- Use only information that is explicitly stated or strongly implied in the report.
- Confidence levels:
  - High: explicit statements or direct behavioural descriptions.
  - Medium: strongly implied and supported by multiple consistent observations.
  - Low: weak or speculative — ignore low-confidence signals when assigning values.
- Absence of evidence for one label is not evidence for another.

## Decision framework (applies to all enum fields)
1. Identify candidate labels (set C) = labels in the field's allowed set (excluding 'None') that have explicit or strongly implied evidence.
2. If C is empty: assign 'None'.
3. If |C|=1: assign that label.
4. If |C|>1: assign the label with the highest confidence evidence.

## Field definitions

### hash (string)
The exact hash string as it appears in the report (MD5, SHA1, or SHA256). One record per unique hash value. Do not normalise or lowercase.

### execution_form (enum: "filebased" | "fileless" | "None")
- "filebased": the sample is written to disk and executed as a file.
- "fileless": the sample executes entirely in memory without touching disk (e.g. reflective injection, living-off-the-land, script-in-registry).
- "None": execution form is not determinable from the report.

### filepath (string)
The on-disk path where the sample resides or is dropped, exactly as stated in the report. Empty string if not mentioned.

### injection (enum: "true" | "false" | "None")
- "true": the sample explicitly performs process injection (e.g. DLL injection, shellcode injection, process hollowing, thread hijacking).
- "false": the report explicitly states no injection is performed.
- "None": injection behaviour is not determinable.

### injected_processes (array of strings)
List of process names or paths that the sample injects into, exactly as stated. Empty array if injection is absent or targets are not named.

### cmdline (string)
The command-line string used to execute the sample, exactly as stated in the report. Empty string if not mentioned.

### files (array of File objects)
Files created, dropped, or modified by this sample. Each File object:
- filepath (string): exact path as stated in the report.
- is_masquerading (enum: "true" | "false" | "None"):
  - "true": the file deliberately mimics a legitimate file name, extension, or location to avoid detection.
  - "false": explicitly stated as not masquerading.
  - "None": not determinable.
- role (enum: "component" | "output" | "None"):
  - "component": a supporting file required for the sample to function (config, plugin, loader, dependency).
  - "output": a file produced as a result of the sample's activity (exfiltrated data, dropped payload, log).
  - "None": role is not determinable.

Empty array if no associated files are mentioned.

### c2s (array of C2 objects)
Command-and-control endpoints contacted by this sample. Each C2 object:
- domain_or_IP (string): exact domain or IP as stated in the report.
- c2_behavior (enum: "active" | "passive" | "None"):
  - "active": the sample initiates outbound connections to the C2 (beacon, check-in, polling).
  - "passive": the sample listens for inbound instructions (reverse shell listener, bind shell).
  - "None": direction is not determinable.

Empty array if no C2 communication is mentioned for this sample.

### evidence (string)
One short quote or exact snippet from the report proving this hash is malicious or attacker-used. Empty string only if the hash was selected from a table/list without surrounding prose.

### confidence (enum: "high" | "medium" | "low" | "None")
Entity-level confidence that this hash represents malicious or attacker-used software. Use "high" for explicit statements, "medium" for strong implication, "low" only for weak support, and "None" only when no confidence can be assigned.

## Scope rules
- Extract every unique hash that represents a malware sample, tool, loader, dropper, or attacker-controlled executable.
- Exclude hashes belonging to legitimate unmodified system files used only as injection victims, unless the report attributes malicious behaviour to that specific hash.
- Do not hallucinate hashes or file paths. If a value is uncertain, use empty string or empty array rather than guessing.`

var hashListSchema = json.RawMessage(`{"type":"array","items":{"type":"string"}}`)

const selectPrompt = `You are a threat intelligence IOC selector. From the report, list every cryptographic hash (MD5, SHA1, or SHA256) of malicious or attacker-used software.

## Output
Return a JSON array of strings only — each a unique hash exactly as it appears (do not normalise or lowercase).
Hashes appear throughout the document — body text, fenced code blocks, tables, the "## Provider Markdown" section, and "### Image" enrichment sections. Scan ALL of them.

## Selection rules
- Include hashes of malware samples, tools, loaders, droppers, or attacker-controlled executables.
- Exclude hashes of legitimate unmodified third-party/system binaries unless the report attributes malicious behaviour to that specific hash.
- Do not hallucinate hashes.`

type Extractor struct {
	llm llm.Client
}

func New(llm llm.Client) *Extractor {
	return &Extractor{llm: llm}
}

// Extract runs the paper's two-step flow: select hashes, then classify their attributes.
func (e *Extractor) Extract(ctx context.Context, markdown string) ([]Hash, error) {
	hashes, err := e.selectHashes(ctx, markdown)
	if err != nil {
		return nil, err
	}
	if len(hashes) == 0 {
		zap.L().Info("executable extraction complete", zap.Int("count", 0))
		return nil, nil
	}
	return e.classify(ctx, markdown, hashes)
}

func (e *Extractor) selectHashes(ctx context.Context, markdown string) ([]string, error) {
	zap.L().Info("selecting executable hashes")
	raw, err := e.llm.GenerateJSON(ctx, selectPrompt, []llm.Part{{Text: markdown}}, hashListSchema)
	if err != nil {
		return nil, fmt.Errorf("executable selection: %w", err)
	}
	var hashes []string
	if err := json.Unmarshal([]byte(raw), &hashes); err != nil {
		return nil, fmt.Errorf("parse executable selection: %w", err)
	}
	return dedupeStrings(hashes), nil
}

func (e *Extractor) classify(ctx context.Context, markdown string, hashes []string) ([]Hash, error) {
	zap.L().Info("classifying executables", zap.Int("count", len(hashes)))
	listJSON, _ := json.Marshal(hashes)
	userMsg := fmt.Sprintf("## Threat Intelligence Report\n%s\n\n## Hashes to classify\nClassify exactly these %d hashes, one record each, in the same order:\n%s", markdown, len(hashes), listJSON)
	raw, err := e.llm.GenerateJSON(ctx, extractionPrompt, []llm.Part{{Text: userMsg}}, executableSchema)
	if err != nil {
		return nil, fmt.Errorf("executable classification: %w", err)
	}
	var results []Hash
	if err := json.Unmarshal([]byte(raw), &results); err != nil {
		return nil, fmt.Errorf("parse executable response: %w", err)
	}
	zap.L().Info("executable extraction complete", zap.Int("count", len(results)))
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
