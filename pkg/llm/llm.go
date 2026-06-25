package llm

import (
	"context"
	"encoding/json"
	"strings"
)

type Part struct {
	Text     string
	Data     []byte
	MIMEType string
}

type Client interface {
	Generate(ctx context.Context, system string, parts []Part) (string, error)
	GenerateJSON(ctx context.Context, system string, parts []Part, schema json.RawMessage) (string, error)
}

// stripCodeFence unwraps a Markdown-fenced JSON response (```json ... ```), which models
// often emit even in JSON mode. Returns the inner content; a no-op if there's no fence.
func stripCodeFence(s string) string {
	s = strings.TrimSpace(s)
	if !strings.HasPrefix(s, "```") {
		return s
	}
	// Drop the opening fence line (``` or ```json), then the trailing fence.
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[i+1:]
	} else {
		s = strings.TrimPrefix(s, "```")
	}
	if i := strings.LastIndex(s, "```"); i >= 0 {
		s = s[:i]
	}
	return strings.TrimSpace(s)
}
