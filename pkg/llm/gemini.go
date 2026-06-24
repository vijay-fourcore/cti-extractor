package llm

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"google.golang.org/genai"
)

type geminiClient struct {
	client    *genai.Client
	modelName string
}

func NewGemini(client *genai.Client, modelName string) Client {
	return &geminiClient{client: client, modelName: modelName}
}

func (g *geminiClient) Generate(ctx context.Context, system string, parts []Part) (string, error) {
	return g.call(ctx, system, parts, nil)
}

func (g *geminiClient) GenerateJSON(ctx context.Context, system string, parts []Part, schema json.RawMessage) (string, error) {
	gs, err := jsonSchemaToGenai(schema)
	if err != nil {
		return "", fmt.Errorf("parse schema: %w", err)
	}
	return g.call(ctx, system, parts, gs)
}

func (g *geminiClient) call(ctx context.Context, system string, parts []Part, schema *genai.Schema) (string, error) {
	config := &genai.GenerateContentConfig{
		CandidateCount:  1,
		MaxOutputTokens: 8192,
		ThinkingConfig:  &genai.ThinkingConfig{ThinkingLevel: genai.ThinkingLevelLow},
		SafetySettings: []*genai.SafetySetting{
			{Category: genai.HarmCategoryDangerousContent, Threshold: genai.HarmBlockThresholdBlockNone},
		},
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

func retry(ctx context.Context, fn func() error) error {
	var err error
	baseDelay := 2 * time.Second
	for i := 0; i < 7; i++ {
		err = fn()
		if err == nil {
			return nil
		}
		if !isRateLimit(err) {
			return err
		}
		select {
		case <-time.After(baseDelay * time.Duration(1<<i)):
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return err
}

func isRateLimit(err error) bool {
	if err == nil {
		return false
	}
	lower := strings.ToLower(err.Error())
	return strings.Contains(lower, "rate limit") || strings.Contains(lower, "too many requests") || strings.Contains(lower, "429")
}
