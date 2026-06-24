package llm

import (
	"context"
	"encoding/json"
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
