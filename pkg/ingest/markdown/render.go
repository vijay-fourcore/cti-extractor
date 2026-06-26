package markdown

import (
	"fmt"
	"strings"

	"github.com/vijay-fourcore/cti-extractor/pkg/ingest/content"
)

type Renderer struct{}

func New() *Renderer {
	return &Renderer{}
}

func (r *Renderer) Render(doc *content.Document) string {
	var b strings.Builder
	if strings.TrimSpace(doc.Title) != "" {
		b.WriteString("# ")
		b.WriteString(escapeLine(doc.Title))
		b.WriteString("\n\n")
	}

	for _, section := range doc.Sections {
		renderSection(&b, doc, section)
	}

	if pm := strings.TrimSpace(doc.Metadata["provider_markdown"]); pm != "" {
		b.WriteString("## Provider Markdown\n\n")
		b.WriteString(pm)
		b.WriteString("\n\n")
	}

	if len(doc.Links) > 0 {
		b.WriteString("## Extracted Links\n\n")
		for _, link := range doc.Links {
			b.WriteString("- [")
			b.WriteString(link)
			b.WriteString("](")
			b.WriteString(link)
			b.WriteString(")\n")
		}
		b.WriteString("\n")
	}

	if len(doc.PreservedBlocks) > 0 {
		b.WriteString("## Supplemental Preserved Blocks\n\n")
		for i, block := range doc.PreservedBlocks {
			if i > 0 {
				b.WriteString("\n\n")
			}
			b.WriteString(fmt.Sprintf("### Preserved block %d\n\n", i+1))
			renderCodeBlock(&b, block)
		}
	}

	return strings.TrimSpace(b.String())
}

func renderSection(b *strings.Builder, doc *content.Document, section content.Section) {
	if section.Heading != "" {
		level := section.Level
		if level < 1 {
			level = 2
		}
		if level > 6 {
			level = 6
		}
		b.WriteString(strings.Repeat("#", level))
		b.WriteString(" ")
		b.WriteString(escapeLine(section.Heading))
		b.WriteString("\n\n")
	}

	for _, block := range section.Blocks {
		switch block.Type {
		case content.BlockParagraph:
			b.WriteString(escapeParagraph(block.Text))
			b.WriteString("\n\n")
		case content.BlockList:
			for i, item := range block.Items {
				if block.Ordered {
					b.WriteString(fmt.Sprintf("%d. %s\n", i+1, escapeParagraph(item)))
				} else {
					b.WriteString("- ")
					b.WriteString(escapeParagraph(item))
					b.WriteString("\n")
				}
			}
			b.WriteString("\n")
		case content.BlockCode:
			if block.Code != nil {
				renderCodeBlock(b, *block.Code)
				b.WriteString("\n")
			}
		case content.BlockBlockquote:
			for _, line := range strings.Split(block.Text, "\n") {
				b.WriteString("> ")
				b.WriteString(escapeParagraph(line))
				b.WriteString("\n")
			}
			b.WriteString("\n")
		case content.BlockTable:
			if block.TableIndex >= 0 && block.TableIndex < len(doc.Tables) {
				renderTable(b, doc.Tables[block.TableIndex])
			}
		case content.BlockImage:
			if block.ImageIndex >= 0 && block.ImageIndex < len(doc.Images) {
				renderImage(b, doc.Images[block.ImageIndex])
			}
		}
	}
}

func renderCodeBlock(b *strings.Builder, block content.CodeBlock) {
	b.WriteString("````")
	if block.Language != "" {
		b.WriteString(block.Language)
	}
	b.WriteString("\n")
	b.WriteString(strings.TrimSpace(block.Text))
	b.WriteString("\n````\n")
}

func renderTable(b *strings.Builder, table content.Table) {
	if table.Caption != "" {
		b.WriteString("_")
		b.WriteString(escapeParagraph(table.Caption))
		b.WriteString("_\n\n")
	}
	headers := table.Headers
	rows := table.Rows
	if len(headers) == 0 && len(rows) > 0 {
		headers = make([]string, len(rows[0]))
		for i := range headers {
			headers[i] = fmt.Sprintf("Column %d", i+1)
		}
	}
	if len(headers) == 0 {
		return
	}
	writeRow(b, headers)
	separator := make([]string, len(headers))
	for i := range separator {
		separator[i] = "---"
	}
	writeRow(b, separator)
	for _, row := range rows {
		writeRow(b, fitRow(row, len(headers)))
	}
	b.WriteString("\n")
}

func writeRow(b *strings.Builder, row []string) {
	b.WriteString("| ")
	for i, cell := range row {
		if i > 0 {
			b.WriteString(" | ")
		}
		b.WriteString(escapeTableCell(cell))
	}
	b.WriteString(" |\n")
}

func fitRow(row []string, width int) []string {
	out := make([]string, width)
	copy(out, row)
	return out
}

func renderImage(b *strings.Builder, image content.Image) {
	// Keep transcribed indicators even if flagged not-relevant; only skip truly empty images.
	if !image.Relevant && image.Enrichment == "" {
		return
	}
	b.WriteString("### Image\n\n")
	b.WriteString("- source: ")
	b.WriteString(image.URL)
	b.WriteString("\n")
	if image.Alt != "" {
		b.WriteString("- alt: ")
		b.WriteString(escapeParagraph(image.Alt))
		b.WriteString("\n")
	}
	if image.Caption != "" {
		b.WriteString("- caption: ")
		b.WriteString(escapeParagraph(image.Caption))
		b.WriteString("\n")
	}
	if image.SectionHeading != "" {
		b.WriteString("- section: ")
		b.WriteString(escapeParagraph(image.SectionHeading))
		b.WriteString("\n")
	}
	if image.SurroundingText != "" {
		b.WriteString("- context: ")
		b.WriteString(escapeParagraph(image.SurroundingText))
		b.WriteString("\n")
	}
	if image.Enrichment != "" {
		b.WriteString("- enrichment: ")
		b.WriteString(escapeParagraph(image.Enrichment))
		b.WriteString("\n")
	}
	b.WriteString("\n")
}

func escapeLine(text string) string {
	return strings.TrimSpace(text)
}

func escapeParagraph(text string) string {
	return strings.TrimSpace(text)
}

func escapeTableCell(text string) string {
	return strings.ReplaceAll(strings.TrimSpace(text), "|", "\\|")
}
