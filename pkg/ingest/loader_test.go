package ingest

import "testing"

func TestAddProviderLinksKeepsOnlyCTIRelevantLinks(t *testing.T) {
	doc := &Document{}

	addProviderLinks(doc, []string{
		"https://vendor.example/blog/another-product-post",
		"https://vendor.example/resources/iocs.txt",
		"https://vendor.example/webinar/register",
		"https://github.com/example/yara-rules",
	})

	if len(doc.Links) != 2 {
		t.Fatalf("len(Links) = %d, want 2: %#v", len(doc.Links), doc.Links)
	}
	if doc.Links[0] != "https://vendor.example/resources/iocs.txt" {
		t.Fatalf("first link = %q", doc.Links[0])
	}
	if doc.Links[1] != "https://github.com/example/yara-rules" {
		t.Fatalf("second link = %q", doc.Links[1])
	}
}
