package acquire

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
)

type FirecrawlScrapeRequest struct {
	URL             string   `json:"url"`
	Formats         []string `json:"formats"`
	Actions         []any    `json:"actions"`
	OnlyMainContent bool     `json:"onlyMainContent"`
	WaitForMs       int      `json:"waitFor"`
	MaxAge          int      `json:"maxAge"`
}

type FirecrawlScrapeResponse struct {
	Success bool `json:"success"`
	Data    struct {
		Markdown   string   `json:"markdown"`
		Screenshot string   `json:"screenshot"`
		Links      []string `json:"links"`
		Images     []string `json:"images"`
		Metadata   struct {
			Title       string `json:"title"`
			Description string `json:"description"`
			Language    string `json:"language"`
			SourceURL   string `json:"sourceURL"`
			StatusCode  int    `json:"statusCode"`
			Error       string `json:"error"`
		} `json:"metadata"`
	} `json:"data"`
	Error   string          `json:"error"`
	Details json.RawMessage `json:"details"`
}

type FirecrawlClient struct {
	APIKey  string
	BaseURL string
	Client  *http.Client
}

func NewFirecrawlClient(apiKey string, client *http.Client) *FirecrawlClient {
	return &FirecrawlClient{
		APIKey:  apiKey,
		BaseURL: "https://api.firecrawl.dev/v1",
		Client:  clientOrDefault(client),
	}
}

func (f *FirecrawlClient) ScrapeMarkdown(ctx context.Context, rawURL string, waitForMs ...int) (*FirecrawlScrapeResponse, error) {
	request := FirecrawlScrapeRequest{
		URL:             rawURL,
		Formats:         []string{"markdown", "links", "images"},
		OnlyMainContent: false,
		WaitForMs:       3000,
		MaxAge:          0,
		Actions:         []any{},
	}
	if len(waitForMs) > 0 {
		request.WaitForMs = waitForMs[0]
	}
	return f.scrape(ctx, request)
}

func (f *FirecrawlClient) ScrapeWithScreenshot(ctx context.Context, rawURL string, waitForMs ...int) (*FirecrawlScrapeResponse, error) {
	request := FirecrawlScrapeRequest{
		URL:             rawURL,
		Formats:         []string{"screenshot@fullPage"},
		OnlyMainContent: true,
		Actions:         []any{},
	}
	if len(waitForMs) > 0 {
		request.WaitForMs = waitForMs[0]
	}
	return f.scrape(ctx, request)
}

func (f *FirecrawlClient) scrape(ctx context.Context, request FirecrawlScrapeRequest) (*FirecrawlScrapeResponse, error) {
	body, err := json.Marshal(request)
	if err != nil {
		return nil, fmt.Errorf("marshal firecrawl request: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, f.BaseURL+"/scrape", bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("create firecrawl request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+f.APIKey)

	resp, err := f.client().Do(req)
	if err != nil {
		return nil, fmt.Errorf("firecrawl request: %w", err)
	}
	defer resp.Body.Close()

	data, err := readLimited(resp.Body, defaultMaxResponseBytes)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		var errorResp FirecrawlScrapeResponse
		if err := json.Unmarshal(data, &errorResp); err != nil {
			return nil, fmt.Errorf("firecrawl status %d: %s", resp.StatusCode, string(data))
		}
		return nil, fmt.Errorf("firecrawl status %d: %s details=%s", resp.StatusCode, errorResp.Error, string(errorResp.Details))
	}

	var scrapeResp FirecrawlScrapeResponse
	if err := json.Unmarshal(data, &scrapeResp); err != nil {
		return nil, fmt.Errorf("decode firecrawl response: %w", err)
	}
	if !scrapeResp.Success {
		return nil, fmt.Errorf("firecrawl scrape unsuccessful: %s", scrapeResp.Error)
	}
	return &scrapeResp, nil
}

func (f *FirecrawlClient) client() *http.Client {
	return clientOrDefault(f.Client)
}
