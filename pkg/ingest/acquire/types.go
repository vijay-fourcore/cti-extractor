package acquire

import (
	"context"
	"errors"
	"net/http"
	"time"
)

type FileType string

const (
	FileTypeHTML     FileType = "html"
	FileTypePDF      FileType = "pdf"
	FileTypeText     FileType = "txt"
	FileTypeImage    FileType = "image"
	FileTypeDocument FileType = "document"
	FileTypeUnknown  FileType = "unknown"
)

const BrowserUserAgent = `Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/137.0.0.0 Safari/537.36`

var ErrUnsupportedType = errors.New("unsupported remote file type")

type Config struct {
	HTTPClient       *http.Client
	MaxResponseBytes int64
}

func clientOrDefault(client *http.Client) *http.Client {
	if client != nil {
		return client
	}
	return &http.Client{Timeout: 60 * time.Second}
}

type HTMLFetcher interface {
	FetchHTML(ctx context.Context, rawURL string) ([]byte, error)
}
