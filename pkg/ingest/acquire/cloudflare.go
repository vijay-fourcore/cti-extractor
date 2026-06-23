package acquire

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
)

type CloudflareError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

type CloudflareScrapeResponse struct {
	Success bool              `json:"success"`
	Result  string            `json:"result"`
	Errors  []CloudflareError `json:"errors"`
}

type CloudflareClient struct {
	APIKey    string
	AccountID string
	BaseURL   string
	Client    *http.Client
}

func NewCloudflareClient(apiKey, accountID string, client *http.Client) *CloudflareClient {
	return &CloudflareClient{
		APIKey:    apiKey,
		AccountID: accountID,
		BaseURL:   "https://api.cloudflare.com",
		Client:    clientOrDefault(client),
	}
}

func (c *CloudflareClient) ScrapeMarkdown(ctx context.Context, rawURL string) (*CloudflareScrapeResponse, error) {
	body, err := json.Marshal(map[string]any{"url": rawURL})
	if err != nil {
		return nil, fmt.Errorf("marshal cloudflare request: %w", err)
	}

	endpoint := c.BaseURL + "/client/v4/accounts/" + c.AccountID + "/browser-rendering/markdown"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("create cloudflare request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+c.APIKey)

	resp, err := c.client().Do(req)
	if err != nil {
		return nil, fmt.Errorf("cloudflare request: %w", err)
	}
	defer resp.Body.Close()

	data, err := readLimited(resp.Body, defaultMaxResponseBytes)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("cloudflare status %d: %s", resp.StatusCode, string(data))
	}

	var scrapeResp CloudflareScrapeResponse
	if err := json.Unmarshal(data, &scrapeResp); err != nil {
		return nil, fmt.Errorf("decode cloudflare response: %w", err)
	}
	if !scrapeResp.Success {
		return nil, fmt.Errorf("cloudflare scrape unsuccessful: %+v", scrapeResp.Errors)
	}
	return &scrapeResp, nil
}

func (c *CloudflareClient) client() *http.Client {
	return clientOrDefault(c.Client)
}
