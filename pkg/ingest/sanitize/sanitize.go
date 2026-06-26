package sanitize

import (
	"fmt"
	"net/url"
	"regexp"
	"strings"

	"github.com/PuerkitoBio/goquery"
	"github.com/vijay-fourcore/cti-extractor/pkg/ingest/content"
)

var (
	spaceRegex     = regexp.MustCompile(`\s+`)
	iocSignalRegex = regexp.MustCompile(`(?i)(sha(?:1|256|512)\s*:|md5\s*:|filename\s*:|domain\s*:|url\s*:|ip(?:v4|v6)?\s*:|https?://|[a-z0-9-]+\[\.\][a-z0-9.-]+|\b[a-f0-9]{32}\b|\b[a-f0-9]{40}\b|\b[a-f0-9]{64}\b)`)
)

type Sanitizer struct{}

func New() *Sanitizer {
	return &Sanitizer{}
}

func (s *Sanitizer) Sanitize(rawHTML []byte, sourceURL string) (*content.Document, error) {
	doc, err := goquery.NewDocumentFromReader(strings.NewReader(string(rawHTML)))
	if err != nil {
		return nil, fmt.Errorf("parse html: %w", err)
	}

	removeBoilerplate(doc.Selection)
	title := cleanText(doc.Find("title").First().Text())
	root := selectContentRoot(doc)

	out := &content.Document{
		SourceURL: sourceURL,
		Title:     title,
		Metadata:  extractMetadata(doc),
	}

	current := ensureSection(out, "", 0)
	walkArticle(root, out, &current, sourceURL)
	out.Sections = pruneEmptySections(out.Sections)
	extractLinks(root, out, sourceURL)
	out.PreservedBlocks = BuildPreservedBlocks(root, "")
	return out, nil
}

// extractLinks collects in-body anchor hrefs (IOC feeds, VT/pastebin links, etc.) that
// walkNode does not capture, deduped and resolved to absolute http(s) URLs.
func extractLinks(root *goquery.Selection, doc *content.Document, sourceURL string) {
	seen := map[string]struct{}{}
	for _, l := range doc.Links {
		seen[l] = struct{}{}
	}
	root.Find("a").Each(func(_ int, a *goquery.Selection) {
		href, ok := a.Attr("href")
		if !ok {
			return
		}
		norm := NormalizeURL(sourceURL, href)
		if norm == "" {
			return
		}
		if _, dup := seen[norm]; dup {
			return
		}
		seen[norm] = struct{}{}
		doc.Links = append(doc.Links, norm)
	})
}

func removeBoilerplate(sel *goquery.Selection) {
	sel.Find(strings.Join([]string{
		"script", "style", "noscript iframe", "svg", "canvas", "form",
		"nav", "header", "footer", "aside",
		"[role='navigation']", "[role='banner']", "[role='contentinfo']", "[role='complementary']",
		".nav", ".navbar", ".menu", ".breadcrumb", ".breadcrumbs", ".sidebar", ".side-bar",
		".footer", ".header", ".cookie", ".cookies", ".cookie-banner", ".cookie-consent",
		".ad", ".ads", ".advert", ".advertisement", ".sponsor", ".sponsored",
		".share", ".social", ".social-share", ".related", ".recommend", ".recommended",
		".newsletter", ".subscribe", ".signup", ".author-box", ".bio", ".promo", ".promotion",
		".read-more", ".more-posts", ".more-articles", ".popular-posts", ".trending",
		".post-navigation", ".prev-next", ".next-post", ".previous-post", ".you-may-also-like",
		".cta", ".call-to-action", ".webinar", ".event-banner", ".product-card",
		"#nav", "#navbar", "#sidebar", "#footer", "#header", "#comments",
	}, ",")).Remove()
	removeByAttrSignals(sel)
}

func removeByAttrSignals(sel *goquery.Selection) {
	signals := []string{
		"advert", "cookie", "newsletter", "subscribe", "signup", "social", "share",
		"related", "recommended", "read-more", "more-posts", "more-articles",
		"popular-posts", "trending", "promo", "promotion", "sponsored", "webinar",
		"event-banner", "post-navigation", "prev-next", "you-may-also-like",
	}
	sel.Find("[class], [id], [aria-label]").Each(func(_ int, node *goquery.Selection) {
		combined := strings.ToLower(attr(node, "class") + " " + attr(node, "id") + " " + attr(node, "aria-label"))
		for _, signal := range signals {
			if strings.Contains(combined, signal) {
				node.Remove()
				return
			}
		}
	})
}

func selectContentRoot(doc *goquery.Document) *goquery.Selection {
	candidates := []string{
		"article",
		"main article",
		"main",
		"[role='main']",
		".post-content",
		".entry-content",
		".article-content",
		".content",
		"#content",
	}

	var best *goquery.Selection
	bestScore := -1
	for _, selector := range candidates {
		doc.Find(selector).EachWithBreak(func(_ int, sel *goquery.Selection) bool {
			score := contentScore(sel)
			if score > bestScore {
				best = sel
				bestScore = score
			}
			return true
		})
	}
	if best != nil && bestScore > 0 {
		return best
	}
	return doc.Find("body").First()
}

func contentScore(sel *goquery.Selection) int {
	text := cleanText(sel.Text())
	score := len(text)
	score += sel.Find("p").Length() * 80
	score += sel.Find("pre, code, table").Length() * 120
	score -= sel.Find("nav, aside, footer, header").Length() * 200
	return score
}

func walkArticle(root *goquery.Selection, doc *content.Document, current **content.Section, sourceURL string) {
	root.Children().Each(func(_ int, child *goquery.Selection) {
		walkNode(child, doc, current, sourceURL)
	})
}

func walkNode(sel *goquery.Selection, doc *content.Document, current **content.Section, sourceURL string) {
	name := goquery.NodeName(sel)
	switch name {
	case "h1", "h2", "h3", "h4", "h5", "h6":
		heading := cleanText(sel.Text())
		if heading == "" {
			return
		}
		*current = ensureSection(doc, heading, headingLevel(name))
	case "p":
		text := cleanText(sel.Text())
		if text != "" {
			(*current).Blocks = append((*current).Blocks, content.Block{Type: content.BlockParagraph, Text: text})
		}
		extractImagesIn(sel, doc, current, sourceURL)
	case "ul", "ol":
		items := listItems(sel)
		if len(items) > 0 {
			(*current).Blocks = append((*current).Blocks, content.Block{Type: content.BlockList, Items: items, Ordered: name == "ol"})
		}
	case "pre":
		text := strings.TrimSpace(sel.Text())
		if text != "" {
			block := &content.CodeBlock{Text: text, Context: (*current).Heading}
			(*current).Blocks = append((*current).Blocks, content.Block{Type: content.BlockCode, Code: block})
		}
	case "blockquote":
		text := cleanText(sel.Text())
		if text != "" {
			(*current).Blocks = append((*current).Blocks, content.Block{Type: content.BlockBlockquote, Text: text})
		}
	case "dl":
		for _, item := range definitionItems(sel) {
			(*current).Blocks = append((*current).Blocks, content.Block{Type: content.BlockParagraph, Text: item})
		}
	case "table":
		table := parseTable(sel)
		if len(table.Rows) > 0 || len(table.Headers) > 0 {
			doc.Tables = append(doc.Tables, table)
			(*current).Blocks = append((*current).Blocks, content.Block{Type: content.BlockTable, TableIndex: len(doc.Tables) - 1})
		}
	case "figure":
		extractFigure(sel, doc, current, sourceURL)
	case "img":
		addImageFromSelection(sel, doc, current, sourceURL, "", nearbyText(sel))
	default:
		if isContainer(name) {
			sel.Children().Each(func(_ int, child *goquery.Selection) {
				walkNode(child, doc, current, sourceURL)
			})
		}
	}
}

func ensureSection(doc *content.Document, heading string, level int) *content.Section {
	if len(doc.Sections) == 0 || heading != "" {
		doc.Sections = append(doc.Sections, content.Section{Heading: heading, Level: level})
	}
	return &doc.Sections[len(doc.Sections)-1]
}

func pruneEmptySections(sections []content.Section) []content.Section {
	out := sections[:0]
	for _, section := range sections {
		if section.Heading == "" && len(section.Blocks) == 0 {
			continue
		}
		out = append(out, section)
	}
	return out
}

func listItems(sel *goquery.Selection) []string {
	var items []string
	sel.ChildrenFiltered("li").Each(func(_ int, li *goquery.Selection) {
		text := cleanText(li.Clone().ChildrenFiltered("ul, ol").Remove().End().Text())
		if text != "" {
			items = append(items, text)
		}
	})
	return items
}

func parseTable(sel *goquery.Selection) content.Table {
	var table content.Table
	if caption := cleanText(sel.Find("caption").First().Text()); caption != "" {
		table.Caption = caption
	}
	sel.Find("tr").Each(func(rowIndex int, tr *goquery.Selection) {
		var cells []string
		headerRow := rowIndex == 0 && tr.Find("th").Length() > 0
		tr.Find("th, td").Each(func(_ int, cell *goquery.Selection) {
			cells = append(cells, cleanText(cell.Text()))
		})
		if len(cells) == 0 {
			return
		}
		if headerRow {
			table.Headers = cells
			return
		}
		table.Rows = append(table.Rows, cells)
	})
	return table
}

func extractFigure(sel *goquery.Selection, doc *content.Document, current **content.Section, sourceURL string) {
	caption := cleanText(sel.Find("figcaption").First().Text())
	context := nearbyText(sel)
	sel.Find("img").Each(func(_ int, img *goquery.Selection) {
		addImageFromSelection(img, doc, current, sourceURL, caption, context)
	})
}

func extractImagesIn(sel *goquery.Selection, doc *content.Document, current **content.Section, sourceURL string) {
	sel.Find("img").Each(func(_ int, img *goquery.Selection) {
		addImageFromSelection(img, doc, current, sourceURL, "", cleanText(sel.Text()))
	})
}

func addImageFromSelection(sel *goquery.Selection, doc *content.Document, current **content.Section, sourceURL, caption, surrounding string) {
	src := firstAttr(sel, "src", "data-src", "data-lazy-src", "data-original")
	if src == "" {
		src = firstSrcsetURL(firstAttr(sel, "srcset", "data-srcset"))
	}
	normalized := NormalizeURL(sourceURL, src)
	if normalized == "" {
		return
	}
	img := content.Image{
		URL:             normalized,
		Alt:             cleanText(attr(sel, "alt")),
		Title:           cleanText(attr(sel, "title")),
		Caption:         caption,
		SurroundingText: surrounding,
		SectionHeading:  (*current).Heading,
		Relevant:        !IsDecorativeImage(normalized, attr(sel, "alt"), attr(sel, "title")),
	}
	if !img.Relevant {
		img.RelevanceReason = "decorative image"
		return
	}
	doc.Images = append(doc.Images, img)
	(*current).Blocks = append((*current).Blocks, content.Block{Type: content.BlockImage, ImageIndex: len(doc.Images) - 1})
}

func BuildPreservedBlocks(root *goquery.Selection, existingMarkdown string) []content.CodeBlock {
	var blocks []content.CodeBlock
	seen := map[string]struct{}{}
	normalizedMarkdown := normalizeText(existingMarkdown)
	add := func(text, context string) {
		text = strings.TrimSpace(text)
		normalized := normalizeText(text)
		if len(normalized) < 24 || !iocSignalRegex.MatchString(normalized) {
			return
		}
		if normalizedMarkdown != "" && strings.Contains(normalizedMarkdown, normalized) {
			return
		}
		if _, ok := seen[normalized]; ok {
			return
		}
		seen[normalized] = struct{}{}
		blocks = append(blocks, content.CodeBlock{Text: text, Context: context})
	}

	root.Find("pre, .code-block, jamf-script-editor").Each(func(_ int, sel *goquery.Selection) {
		add(sel.Text(), "preserved block")
	})
	root.Find("noscript").Each(func(_ int, sel *goquery.Selection) {
		add(sel.Text(), "noscript")
	})
	return blocks
}

func extractMetadata(doc *goquery.Document) map[string]string {
	metadata := map[string]string{}
	doc.Find("meta").Each(func(_ int, sel *goquery.Selection) {
		name := firstAttr(sel, "name", "property")
		value := attr(sel, "content")
		if name != "" && value != "" {
			metadata[strings.ToLower(name)] = value
		}
	})
	return metadata
}

func NormalizeURL(baseURL, raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" || strings.HasPrefix(strings.ToLower(raw), "data:") {
		return ""
	}
	base, err := url.Parse(baseURL)
	if err != nil {
		return ""
	}
	parsed, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	resolved := base.ResolveReference(parsed)
	if resolved.Scheme != "http" && resolved.Scheme != "https" {
		return ""
	}
	resolved.Fragment = ""
	return resolved.String()
}

func IsDecorativeImage(rawURL, alt, title string) bool {
	combined := strings.ToLower(rawURL + " " + alt + " " + title)
	// ponytail: dropped broad terms (icon/banner/background/header/footer/event) that
	// legitimately appear in evidentiary screenshot filenames; add back if noise returns.
	signals := []string{
		"logo", "favicon", "sprite", "avatar", "author", "profile", "headshot",
		"share", "social", "facebook", "twitter", "linkedin", "youtube", "instagram",
		"tracking", "pixel", "spacer", "transparent", "placeholder", "loading",
		"ad-", "/ads/", "advert", "promo", "promotion", "webinar", "newsletter", "subscribe",
		"related", "recommended", "read-more", "more-posts", "popular-posts",
	}
	for _, signal := range signals {
		if strings.Contains(combined, signal) {
			return true
		}
	}
	return false
}

func isContainer(name string) bool {
	switch name {
	case "div", "section", "article", "main", "body", "details", "summary":
		return true
	default:
		return false
	}
}

// definitionItems flattens a <dl> into "term: definition" lines (IOC key/value blocks).
func definitionItems(sel *goquery.Selection) []string {
	var items []string
	var term string
	sel.Children().Each(func(_ int, c *goquery.Selection) {
		switch goquery.NodeName(c) {
		case "dt":
			term = cleanText(c.Text())
		case "dd":
			def := cleanText(c.Text())
			if line := strings.TrimSpace(term + ": " + def); line != ":" {
				items = append(items, line)
			}
		}
	})
	return items
}

func headingLevel(name string) int {
	if len(name) != 2 || name[0] != 'h' {
		return 0
	}
	return int(name[1] - '0')
}

func nearbyText(sel *goquery.Selection) string {
	var parts []string
	prev := cleanText(sel.PrevFiltered("p, figcaption, h1, h2, h3, h4, h5, h6").Text())
	next := cleanText(sel.NextFiltered("p, figcaption").Text())
	if prev != "" {
		parts = append(parts, prev)
	}
	if next != "" {
		parts = append(parts, next)
	}
	return strings.Join(parts, " ")
}

func attr(sel *goquery.Selection, name string) string {
	value, _ := sel.Attr(name)
	return strings.TrimSpace(value)
}

func firstAttr(sel *goquery.Selection, names ...string) string {
	for _, name := range names {
		if value := attr(sel, name); value != "" {
			return value
		}
	}
	return ""
}

func firstSrcsetURL(srcset string) string {
	for _, candidate := range strings.Split(srcset, ",") {
		fields := strings.Fields(strings.TrimSpace(candidate))
		if len(fields) > 0 {
			return fields[0]
		}
	}
	return ""
}

func cleanText(text string) string {
	return strings.TrimSpace(spaceRegex.ReplaceAllString(text, " "))
}

func normalizeText(text string) string {
	return strings.ToLower(cleanText(text))
}
