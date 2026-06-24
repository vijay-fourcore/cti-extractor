package llm

import (
	"context"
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
	config := &genai.GenerateContentConfig{
		CandidateCount:  1,
		MaxOutputTokens: 2048,
		ThinkingConfig:  &genai.ThinkingConfig{ThinkingLevel: genai.ThinkingLevelLow},
		SafetySettings: []*genai.SafetySetting{
			{Category: genai.HarmCategoryDangerousContent, Threshold: genai.HarmBlockThresholdBlockNone},
		},
	}
	if system != "" {
		config.SystemInstruction = genai.NewContentFromText(system, genai.RoleModel)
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
