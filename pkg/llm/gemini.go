package llm

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync/atomic"

	"go.uber.org/zap"
	"google.golang.org/genai"
)

type geminiClient struct {
	client    *genai.Client
	modelName string
	maxTokens int32
	thinking  genai.ThinkingLevel // "" means no thinking config
	// noThinking is set once a model rejects ThinkingConfig, so later calls skip it.
	noThinking atomic.Bool
}

// NewGemini builds a client. thinking is "off"|"minimal"|"low"|"medium"|"high";
// maxTokens <= 0 falls back to 8192.
func NewGemini(client *genai.Client, modelName string, maxTokens int, thinking string) Client {
	if maxTokens <= 0 {
		maxTokens = 8192
	}
	return &geminiClient{
		client:    client,
		modelName: modelName,
		maxTokens: int32(maxTokens),
		thinking:  thinkingLevel(thinking),
	}
}

func thinkingLevel(s string) genai.ThinkingLevel {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "minimal":
		return genai.ThinkingLevelMinimal
	case "medium":
		return genai.ThinkingLevelMedium
	case "high":
		return genai.ThinkingLevelHigh
	case "off", "none", "":
		return "" // no thinking config
	default: // "low"
		return genai.ThinkingLevelLow
	}
}

func (g *geminiClient) Generate(ctx context.Context, system string, parts []Part) (string, error) {
	return g.call(ctx, system, parts, nil)
}

func (g *geminiClient) GenerateJSON(ctx context.Context, system string, parts []Part, schema json.RawMessage) (string, error) {
	gs, err := jsonSchemaToGenai(schema)
	if err != nil {
		return "", fmt.Errorf("parse schema: %w", err)
	}
	raw, err := g.call(ctx, system, parts, gs)
	if err != nil {
		return "", err
	}
	return stripCodeFence(raw), nil
}

func (g *geminiClient) call(ctx context.Context, system string, parts []Part, schema *genai.Schema) (string, error) {
	zap.L().Debug("gemini request", zap.String("model", g.modelName), zap.Bool("json_mode", schema != nil), zap.Int("parts", len(parts)))
	zeroTemp := float32(0) // deterministic extraction (paper notes drift even at temp=0)
	config := &genai.GenerateContentConfig{
		CandidateCount:  1,
		MaxOutputTokens: g.maxTokens,
		Temperature:     &zeroTemp,
		SafetySettings: []*genai.SafetySetting{
			{Category: genai.HarmCategoryDangerousContent, Threshold: genai.HarmBlockThresholdBlockNone},
		},
	}
	if g.thinking != "" && !g.noThinking.Load() {
		config.ThinkingConfig = &genai.ThinkingConfig{ThinkingLevel: g.thinking}
	}
	if system != "" {
		config.SystemInstruction = genai.NewContentFromText(system, genai.RoleModel)
	}
	if schema != nil {
		config.ResponseMIMEType = "application/json"
		config.ResponseSchema = schema
	}

	gParts := make([]*genai.Part, 0, len(parts))
	for _, p := range parts {
		if p.Data != nil {
			gParts = append(gParts, genai.NewPartFromBytes(p.Data, p.MIMEType))
		} else {
			gParts = append(gParts, genai.NewPartFromText(p.Text))
		}
	}

	message := []*genai.Content{genai.NewContentFromParts(gParts, genai.RoleUser)}

	var response *genai.GenerateContentResponse
	err := retry(ctx, func() error {
		var genErr error
		response, genErr = g.client.Models.GenerateContent(ctx, g.modelName, message, config)
		// ponytail: string-match the 400; SDK has no typed code. Retry once without thinking.
		if genErr != nil && config.ThinkingConfig != nil && isThinkingUnsupported(genErr) {
			g.noThinking.Store(true)
			config.ThinkingConfig = nil
			response, genErr = g.client.Models.GenerateContent(ctx, g.modelName, message, config)
		}
		return genErr
	})
	if err != nil {
		return "", fmt.Errorf("generate content: %w", err)
	}
	if response.PromptFeedback != nil {
		return "", fmt.Errorf("blocked: %s", response.PromptFeedback.BlockReasonMessage)
	}
	return strings.TrimSpace(response.Text()), nil
}

func isThinkingUnsupported(err error) bool {
	return strings.Contains(strings.ToLower(err.Error()), "thinking") &&
		strings.Contains(strings.ToLower(err.Error()), "not supported")
}

// jsonSchemaToGenai converts a JSON Schema (object/array/string/enum subset) to *genai.Schema.
func jsonSchemaToGenai(raw json.RawMessage) (*genai.Schema, error) {
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, err
	}

	gs := &genai.Schema{}

	if t, ok := m["type"]; ok {
		var typ string
		if err := json.Unmarshal(t, &typ); err != nil {
			return nil, err
		}
		switch typ {
		case "string":
			gs.Type = genai.TypeString
		case "number":
			gs.Type = genai.TypeNumber
		case "integer":
			gs.Type = genai.TypeInteger
		case "boolean":
			gs.Type = genai.TypeBoolean
		case "array":
			gs.Type = genai.TypeArray
		case "object":
			gs.Type = genai.TypeObject
		}
	}

	if e, ok := m["enum"]; ok {
		var enums []string
		if err := json.Unmarshal(e, &enums); err != nil {
			return nil, err
		}
		gs.Enum = enums
	}

	if items, ok := m["items"]; ok {
		child, err := jsonSchemaToGenai(items)
		if err != nil {
			return nil, err
		}
		gs.Items = child
	}

	if props, ok := m["properties"]; ok {
		var propsMap map[string]json.RawMessage
		if err := json.Unmarshal(props, &propsMap); err != nil {
			return nil, err
		}
		gs.Properties = make(map[string]*genai.Schema, len(propsMap))
		for k, v := range propsMap {
			child, err := jsonSchemaToGenai(v)
			if err != nil {
				return nil, err
			}
			gs.Properties[k] = child
		}
	}

	if req, ok := m["required"]; ok {
		var required []string
		if err := json.Unmarshal(req, &required); err != nil {
			return nil, err
		}
		gs.Required = required
	}

	return gs, nil
}

