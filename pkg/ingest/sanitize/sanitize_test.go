package sanitize

import (
	"strings"
	"testing"
)

func TestSanitizePreservesArticleStructureAndImages(t *testing.T) {
	html := []byte(`<!doctype html>
<html>
<head><title>Threat Report</title></head>
<body>
<nav>navigation</nav>
<article>
	<h1>Campaign Overview</h1>
	<p>Observed payload from evil[.]example.</p>
	<figure>
		<img src="/images/chain.png" alt="Malware chain">
		<figcaption>Execution chain</figcaption>
	</figure>
	<table><tr><th>Indicator</th><th>Type</th></tr><tr><td>1.2.3.4</td><td>ip</td></tr></table>
	<pre>sha256: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa</pre>
</article>
<footer>footer</footer>
</body>
</html>`)

	doc, err := New().Sanitize(html, "https://example.com/research/post")
	if err != nil {
		t.Fatalf("Sanitize() error = %v", err)
	}
	if doc.Title != "Threat Report" {
		t.Fatalf("Title = %q", doc.Title)
	}
	if len(doc.Sections) != 1 || doc.Sections[0].Heading != "Campaign Overview" {
		t.Fatalf("unexpected sections: %#v", doc.Sections)
	}
	if strings.Contains(doc.Sections[0].Blocks[0].Text, "navigation") {
		t.Fatalf("boilerplate leaked into article text")
	}
	if len(doc.Images) != 1 {
		t.Fatalf("len(Images) = %d, want 1", len(doc.Images))
	}
	if doc.Images[0].URL != "https://example.com/images/chain.png" {
		t.Fatalf("image URL = %q", doc.Images[0].URL)
	}
	if doc.Images[0].Caption != "Execution chain" {
		t.Fatalf("image caption = %q", doc.Images[0].Caption)
	}
	if len(doc.Tables) != 1 {
		t.Fatalf("len(Tables) = %d, want 1", len(doc.Tables))
	}
	if len(doc.PreservedBlocks) != 1 {
		t.Fatalf("len(PreservedBlocks) = %d, want 1", len(doc.PreservedBlocks))
	}
}

func TestIsDecorativeImage(t *testing.T) {
	if !IsDecorativeImage("https://example.com/assets/logo.svg", "", "") {
		t.Fatalf("logo should be decorative")
	}
	if IsDecorativeImage("https://example.com/uploads/figure-1.png", "Malware process tree", "") {
		t.Fatalf("threat figure should not be decorative")
	}
}

func TestSanitizeRemovesPromotionalAndRelatedBlocks(t *testing.T) {
	html := []byte(`<html><body><article>
	<h1>Research</h1>
	<p>Main report about CVE-2026-0001.</p>
	<div class="related-posts"><h2>Read more</h2><a href="/blog/other">Other blog</a></div>
	<section class="promo webinar"><p>Register for our webinar.</p></section>
	<p>Final IOC: evil.example</p>
</article></body></html>`)

	doc, err := New().Sanitize(html, "https://example.com/blog/research")
	if err != nil {
		t.Fatalf("Sanitize() error = %v", err)
	}

	var text string
	for _, section := range doc.Sections {
		for _, block := range section.Blocks {
			text += " " + block.Text
		}
	}
	if strings.Contains(text, "Other blog") || strings.Contains(text, "webinar") {
		t.Fatalf("promotional/related content leaked into sanitized text: %q", text)
	}
	if !strings.Contains(text, "Final IOC") {
		t.Fatalf("main article content missing: %q", text)
	}
}
