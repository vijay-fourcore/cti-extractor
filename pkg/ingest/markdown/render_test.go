package markdown

import (
	"strings"
	"testing"

	"github.com/FourCoreLabs/cti-extractor/pkg/ingest/content"
)

func TestRenderDocumentDeterministically(t *testing.T) {
	doc := &content.Document{
		Title: "Threat Report",
		Sections: []content.Section{
			{
				Heading: "Findings",
				Level:   2,
				Blocks: []content.Block{
					{Type: content.BlockParagraph, Text: "Payload observed."},
					{Type: content.BlockList, Items: []string{"evil.example", "1.2.3.4"}},
				},
			},
		},
		Links: []string{"https://example.com/ioc.txt"},
	}

	got := New().Render(doc)
	required := []string{
		"# Threat Report",
		"## Findings",
		"Payload observed.",
		"- evil.example",
		"## Extracted Links",
		"- [https://example.com/ioc.txt](https://example.com/ioc.txt)",
	}
	for _, want := range required {
		if !strings.Contains(got, want) {
			t.Fatalf("rendered markdown missing %q:\n%s", want, got)
		}
	}
}
