package main

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// Client talks to the three services the watch uses. The base URLs are
// fields so that tests can point them at a local server serving recorded
// responses; production code uses defaultClient.
type Client struct {
	HTTP        *http.Client
	GoDLURL     string // https://go.dev/dl/
	GitHubAPI   string // https://api.github.com
	OSVAPI      string // https://api.osv.dev
	GitHubToken string // optional; only ever sent to GitHubAPI
}

func defaultClient(token string) *Client {
	return &Client{
		HTTP:        &http.Client{Timeout: 60 * time.Second},
		GoDLURL:     "https://go.dev/dl/",
		GitHubAPI:   "https://api.github.com",
		OSVAPI:      "https://api.osv.dev",
		GitHubToken: token,
	}
}

func (c *Client) do(ctx context.Context, method, url string, body []byte, github bool) ([]byte, error) {
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, url, rd)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "mymule-ed3k-upstream-watch")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if github {
		req.Header.Set("Accept", "application/vnd.github+json")
		if c.GitHubToken != "" {
			req.Header.Set("Authorization", "Bearer "+c.GitHubToken)
		}
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		msg := strings.TrimSpace(string(b))
		if len(msg) > 200 {
			msg = msg[:200]
		}
		hint := ""
		if github && (resp.StatusCode == 403 || resp.StatusCode == 429) && c.GitHubToken == "" {
			hint = " (GitHub rate limit? set GITHUB_TOKEN)"
		}
		return nil, fmt.Errorf("%s %s: HTTP %d%s: %s", method, url, resp.StatusCode, hint, msg)
	}
	return b, nil
}
