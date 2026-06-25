package llm

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"go.uber.org/zap"
)

const openRouterAPI = "https://openrouter.ai/api/v1/chat/completions"

type openRouterClient struct {
	apiKey     string
	modelName  string
	httpClient *http.Client
	maxTokens  int
}

func NewOpenRouter(apiKey, modelName string, httpClient *http.Client, maxTokens int) Client {
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 5 * time.Minute}
	}
	return &openRouterClient{apiKey: apiKey, modelName: modelName, httpClient: httpClient, maxTokens: maxTokens}
}

func (c *openRouterClient) Generate(ctx context.Context, system string, parts []Part) (string, error) {
	return c.call(ctx, system, parts, nil)
}

func (c *openRouterClient) GenerateJSON(ctx context.Context, system string, parts []Part, schema json.RawMessage) (string, error) {
	raw, err := c.call(ctx, system, parts, schema)
	if err != nil {
		return "", err
	}
	return stripCodeFence(raw), nil // models often wrap JSON in ```json fences despite response_format
}

func (c *openRouterClient) call(ctx context.Context, system string, parts []Part, schema json.RawMessage) (string, error) {
	messages := make([]map[string]any, 0, 2)
	if system != "" {
		messages = append(messages, map[string]any{"role": "system", "content": system})
	}
	messages = append(messages, map[string]any{"role": "user", "content": buildContent(parts)})

	body := map[string]any{
		"model":       c.modelName,
		"messages":    messages,
		"temperature": 0, // deterministic extraction
	}
	if c.maxTokens > 0 {
		body["max_tokens"] = c.maxTokens
	}
	if schema != nil {
		body["response_format"] = map[string]any{
			"type": "json_schema",
			"json_schema": map[string]any{
				"name":   "extraction",
				"strict": true,
				"schema": schema,
			},
		}
	}

	zap.L().Debug("openrouter request", zap.String("model", c.modelName), zap.Bool("json_mode", schema != nil), zap.Int("parts", len(parts)))

	var result string
	err := retry(ctx, func() error {
		var doErr error
		result, doErr = c.doRequest(ctx, body)
		return doErr
	})
	return result, err
}

func (c *openRouterClient) doRequest(ctx context.Context, body map[string]any) (string, error) {
	b, err := json.Marshal(body)
	if err != nil {
		return "", err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, openRouterAPI, bytes.NewReader(b))
	if err != nil {
		return "", err
	}
	req.Header.Set("Authorization", "Bearer "+c.apiKey)
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()

	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", fmt.Errorf("read response: %w", err)
	}
	if resp.StatusCode >= 400 {
		return "", fmt.Errorf("openrouter %s: %s", resp.Status, data)
	}

	var out struct {
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
	}
	if err := json.Unmarshal(data, &out); err != nil {
		return "", fmt.Errorf("parse response: %w", err)
	}
	if len(out.Choices) == 0 {
		return "", fmt.Errorf("no choices in response")
	}
	return strings.TrimSpace(out.Choices[0].Message.Content), nil
}

// buildContent converts parts to OpenAI-compatible content.
// Text-only → plain string. Mixed/image → content array.
func buildContent(parts []Part) any {
	hasBinary := false
	for _, p := range parts {
		if p.Data != nil {
			hasBinary = true
			break
		}
	}

	if !hasBinary {
		var sb strings.Builder
		for _, p := range parts {
			sb.WriteString(p.Text)
		}
		return sb.String()
	}

	content := make([]map[string]any, 0, len(parts))
	for _, p := range parts {
		if p.Data != nil {
			b64 := base64.StdEncoding.EncodeToString(p.Data)
			content = append(content, map[string]any{
				"type":      "image_url",
				"image_url": map[string]string{"url": fmt.Sprintf("data:%s;base64,%s", p.MIMEType, b64)},
			})
		} else {
			content = append(content, map[string]any{"type": "text", "text": p.Text})
		}
	}
	return content
}
