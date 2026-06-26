package ingest

import (
	"net/url"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/vijay-fourcore/cti-extractor/pkg/ingest/sanitize"
)

var providerLinkSignalRegex = regexp.MustCompile(`(?i)(\bcve-\d{4}-\d+\b|\bioc(s)?\b|\bindicator(s)?\b|\byara\b|\bstix\b|\bmalware\b|\bpayload\b|\bexploit\b|\bsample\b|\bhash(es)?\b|\bsha256\b|\bmd5\b|\bttp(s)?\b|\battack\b)`)

// collectURLs validates and dedups raw URLs; keep returns true to accept (and mark seen).
func collectURLs(raw []string, seen map[string]struct{}, keep func(parsed *url.URL, raw string) bool) {
	for _, u := range raw {
		u = strings.TrimSpace(u)
		parsed, err := url.Parse(u)
		if u == "" || err != nil || parsed.Scheme == "" || parsed.Host == "" {
			continue
		}
		if _, ok := seen[u]; ok {
			continue
		}
		if keep(parsed, u) {
			seen[u] = struct{}{}
		}
	}
}

func addProviderLinks(doc *Document, links []string) {
	seen := map[string]struct{}{}
	for _, existing := range doc.Links {
		seen[existing] = struct{}{}
	}
	collectURLs(links, seen, func(parsed *url.URL, raw string) bool {
		if !isRelevantProviderLink(parsed) {
			return false
		}
		doc.Links = append(doc.Links, raw)
		return true
	})
}

func addProviderImages(doc *Document, images []string) {
	seen := map[string]struct{}{}
	for _, existing := range doc.Images {
		seen[existing.URL] = struct{}{}
	}
	collectURLs(images, seen, func(_ *url.URL, raw string) bool {
		if sanitize.IsDecorativeImage(raw, "", "") {
			return false
		}
		doc.Images = append(doc.Images, Image{
			URL:             raw,
			Relevant:        true,
			RelevanceReason: "provider discovered image",
		})
		return true
	})
}

func isRelevantProviderLink(parsed *url.URL) bool {
	path := strings.ToLower(parsed.EscapedPath())
	query := strings.ToLower(parsed.RawQuery)
	combined := strings.ToLower(parsed.Host + " " + path + " " + query)

	if isLikelyBlogOrPromoPath(path) {
		return false
	}
	if providerLinkSignalRegex.MatchString(combined) {
		return true
	}

	switch strings.ToLower(filepath.Ext(path)) {
	case ".txt", ".csv", ".json", ".xml", ".yar", ".yara", ".ioc", ".stix", ".zip", ".7z", ".gz":
		return true
	default:
		return false
	}
}

func isLikelyBlogOrPromoPath(path string) bool {
	signals := []string{
		"/blog/", "/blogs/", "/post/", "/posts/", "/article/", "/articles/",
		"/news/", "/press/", "/category/", "/categories/", "/tag/", "/tags/",
		"/author/", "/about", "/contact", "/privacy", "/terms", "/subscribe",
		"/newsletter", "/webinar", "/event", "/events", "/case-stud", "/customer",
		"/product", "/products", "/pricing", "/demo",
	}
	for _, signal := range signals {
		if strings.Contains(path, signal) {
			return true
		}
	}
	return false
}
