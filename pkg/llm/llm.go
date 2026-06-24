package llm

import "context"

type Part struct {
	Text     string
	Data     []byte
	MIMEType string
}

type Client interface {
	Generate(ctx context.Context, system string, parts []Part) (string, error)
}
