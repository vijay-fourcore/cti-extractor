package acquire

import (
	"context"
	"fmt"
	"mime"
	"net/http"
	"net/url"
	"path/filepath"
	"strings"
)

type Detector struct {
	Client *http.Client
}

func NewDetector(client *http.Client) *Detector {
	return &Detector{Client: clientOrDefault(client)}
}

func (d *Detector) Detect(ctx context.Context, rawURL string) (FileType, error) {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return FileTypeUnknown, fmt.Errorf("parse URL: %w", err)
	}

	switch strings.ToLower(filepath.Ext(parsed.Path)) {
	case ".pdf":
		return FileTypePDF, nil
	case ".html", ".htm", ".mhtml":
		return FileTypeHTML, nil
	case ".jpg", ".jpeg", ".png", ".gif", ".webp", ".svg":
		return FileTypeImage, nil
	case ".txt", ".text":
		return FileTypeText, nil
	case ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx":
		return FileTypeDocument, nil
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodHead, rawURL, nil)
	if err != nil {
		return FileTypeUnknown, fmt.Errorf("create HEAD request: %w", err)
	}
	req.Header.Set("User-Agent", BrowserUserAgent)
	resp, err := d.client().Do(req)
	if err != nil {
		return FileTypeUnknown, fmt.Errorf("HEAD request: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 400 {
		return FileTypeHTML, nil
	}

	contentType := resp.Header.Get("Content-Type")
	if contentType == "" {
		return FileTypeUnknown, nil
	}
	mediaType, _, err := mime.ParseMediaType(contentType)
	if err != nil {
		mediaType = strings.ToLower(contentType)
	}
	return fileTypeFromMediaType(mediaType), nil
}

func (d *Detector) client() *http.Client {
	return clientOrDefault(d.Client)
}

func fileTypeFromMediaType(mediaType string) FileType {
	mediaType = strings.ToLower(mediaType)
	switch {
	case mediaType == "application/pdf":
		return FileTypePDF
	case mediaType == "text/html" || mediaType == "application/xhtml+xml" || mediaType == "application/xml" || strings.Contains(mediaType, "html"):
		return FileTypeHTML
	case strings.HasPrefix(mediaType, "text/plain"):
		return FileTypeText
	case strings.HasPrefix(mediaType, "image/"):
		return FileTypeImage
	case strings.Contains(mediaType, "wordprocessingml") || strings.Contains(mediaType, "spreadsheetml") || strings.Contains(mediaType, "presentationml"):
		return FileTypeDocument
	default:
		return FileTypeUnknown
	}
}
