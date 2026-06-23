package acquire

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
)

const defaultMaxResponseBytes int64 = 20 * 1024 * 1024

type Fetcher struct {
	Client           *http.Client
	MaxResponseBytes int64
}

func NewFetcher(cfg Config) *Fetcher {
	limit := cfg.MaxResponseBytes
	if limit <= 0 {
		limit = defaultMaxResponseBytes
	}
	return &Fetcher{Client: clientOrDefault(cfg.HTTPClient), MaxResponseBytes: limit}
}

func (f *Fetcher) FetchHTML(ctx context.Context, rawURL string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, fmt.Errorf("create html request: %w", err)
	}
	req.Header.Set("User-Agent", BrowserUserAgent)
	req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")

	resp, err := f.client().Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch html: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return nil, fmt.Errorf("fetch html status: %s", resp.Status)
	}

	contentType := strings.ToLower(resp.Header.Get("Content-Type"))
	if contentType != "" && !strings.Contains(contentType, "html") && !strings.Contains(contentType, "xml") {
		return nil, fmt.Errorf("unexpected html content type: %s", contentType)
	}

	return readLimited(resp.Body, f.limit())
}

func (f *Fetcher) FetchText(ctx context.Context, rawURL string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return "", fmt.Errorf("create text request: %w", err)
	}
	req.Header.Set("User-Agent", BrowserUserAgent)
	req.Header.Set("Accept", "text/plain,*/*;q=0.8")

	resp, err := f.client().Do(req)
	if err != nil {
		return "", fmt.Errorf("fetch text: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("fetch text status: %s", resp.Status)
	}

	data, err := readLimited(resp.Body, f.limit())
	if err != nil {
		return "", err
	}
	return string(data), nil
}

func (f *Fetcher) FetchPDF(ctx context.Context, rawURL string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, fmt.Errorf("create pdf request: %w", err)
	}
	req.Header.Set("User-Agent", BrowserUserAgent)
	req.Header.Set("Accept", "application/pdf,*/*;q=0.8")

	resp, err := f.client().Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch pdf: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		body, _ := readLimited(resp.Body, 4096)
		return nil, fmt.Errorf("fetch pdf status %s: %s", resp.Status, string(body))
	}

	data, err := readLimited(resp.Body, f.limit())
	if err != nil {
		return nil, err
	}
	if !bytes.HasPrefix(data, []byte("%PDF")) {
		return nil, errors.New("the URL does not point to a valid PDF")
	}
	return data, nil
}

func (f *Fetcher) FetchBytes(ctx context.Context, rawURL string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, fmt.Errorf("create request: %w", err)
	}
	req.Header.Set("User-Agent", BrowserUserAgent)

	resp, err := f.client().Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch bytes: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return nil, fmt.Errorf("fetch bytes status: %s", resp.Status)
	}
	return readLimited(resp.Body, f.limit())
}

func (f *Fetcher) client() *http.Client {
	return clientOrDefault(f.Client)
}

func (f *Fetcher) limit() int64 {
	if f.MaxResponseBytes > 0 {
		return f.MaxResponseBytes
	}
	return defaultMaxResponseBytes
}

func readLimited(r io.Reader, limit int64) ([]byte, error) {
	limited := io.LimitReader(r, limit+1)
	data, err := io.ReadAll(limited)
	if err != nil {
		return nil, fmt.Errorf("read response: %w", err)
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("response exceeds limit of %d bytes", limit)
	}
	return data, nil
}
