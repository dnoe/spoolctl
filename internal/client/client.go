package client

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

type Client struct {
	BaseURL           string
	APIKey            string
	AllowInsecureHTTP bool
	HTTPClient        *http.Client
}

type PullRequest struct {
	MaxEvents         int `json:"max_events,omitempty"`
	WaitSec           int `json:"wait_sec,omitempty"`
	VisibilityTimeout int `json:"visibility_timeout_sec,omitempty"`
}

type LeasedEvent struct {
	EventID      string            `json:"event_id"`
	QueueID      string            `json:"queue_id"`
	AttemptCount int               `json:"attempt_count"`
	OrderingKey  string            `json:"ordering_key,omitempty"`
	LeaseToken   string            `json:"lease_token"`
	LeaseExpires int64             `json:"lease_expires_at"`
	CreatedAt    int64             `json:"created_at"`
	Headers      map[string]string `json:"headers,omitempty"`
	Body         json.RawMessage   `json:"body,omitempty"`
	BodyBase64   string            `json:"body_base64,omitempty"`
}

type PullResponse struct {
	Events []LeasedEvent `json:"events"`
}

type AckRequest struct {
	LeaseToken string `json:"lease_token"`
}

type NackRequest struct {
	LeaseToken string `json:"lease_token"`
	DelaySec   int64  `json:"delay_sec,omitempty"`
	Reason     string `json:"reason,omitempty"`
}

type DLQItem struct {
	EventID      string `json:"event_id"`
	QueueID      string `json:"queue_id"`
	AttemptCount int    `json:"attempt_count"`
	LastStatus   int    `json:"last_status"`
	LastError    string `json:"last_error"`
	OrderingKey  string `json:"ordering_key,omitempty"`
	CreatedAt    int64  `json:"created_at"`
}

type DLQListResponse struct {
	Items []DLQItem `json:"items"`
}

type ReplayResponse struct {
	Replayed int `json:"replayed"`
}

func New(baseURL, apiKey string) *Client {
	return &Client{
		BaseURL: strings.TrimRight(strings.TrimSpace(baseURL), "/"),
		APIKey:  strings.TrimSpace(apiKey),
		HTTPClient: &http.Client{
			Timeout: 40 * time.Second,
		},
	}
}

func (c *Client) Pull(ctx context.Context, queueID string, req PullRequest) ([]LeasedEvent, error) {
	var out PullResponse
	path := "/v1/queues/" + url.PathEscape(queueID) + "/pull"
	if err := c.doJSON(ctx, http.MethodPost, path, req, &out); err != nil {
		return nil, err
	}
	return out.Events, nil
}

func (c *Client) Ack(ctx context.Context, queueID, leaseToken string) error {
	path := "/v1/queues/" + url.PathEscape(queueID) + "/ack"
	return c.doJSON(ctx, http.MethodPost, path, AckRequest{LeaseToken: leaseToken}, nil)
}

func (c *Client) Nack(ctx context.Context, queueID, leaseToken string, delaySec int64, reason string) error {
	path := "/v1/queues/" + url.PathEscape(queueID) + "/nack"
	return c.doJSON(ctx, http.MethodPost, path, NackRequest{
		LeaseToken: leaseToken,
		DelaySec:   delaySec,
		Reason:     reason,
	}, nil)
}

func (c *Client) ListDLQ(ctx context.Context, queueID string, limit int) ([]DLQItem, error) {
	var out DLQListResponse
	path := "/v1/queues/" + url.PathEscape(queueID) + "/dlq"
	if limit > 0 {
		path += "?limit=" + strconv.Itoa(limit)
	}
	if err := c.doJSON(ctx, http.MethodGet, path, nil, &out); err != nil {
		return nil, err
	}
	return out.Items, nil
}

func (c *Client) ReplayDLQ(ctx context.Context, queueID string, eventIDs []string) (int, error) {
	var out ReplayResponse
	path := "/v1/queues/" + url.PathEscape(queueID) + "/dlq/replay"
	body := map[string]any{"event_ids": eventIDs}
	if err := c.doJSON(ctx, http.MethodPost, path, body, &out); err != nil {
		return 0, err
	}
	return out.Replayed, nil
}

func (c *Client) DeleteDLQ(ctx context.Context, queueID, eventID string) error {
	path := "/v1/queues/" + url.PathEscape(queueID) + "/dlq/" + url.PathEscape(eventID)
	return c.doJSON(ctx, http.MethodDelete, path, nil, nil)
}

func (c *Client) validateBaseURL() error {
	u, err := url.Parse(c.BaseURL)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return errors.New("invalid SPOOLHOOK_URL base URL")
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		return nil
	case "http":
		if c.AllowInsecureHTTP {
			return nil
		}
		host := strings.ToLower(u.Hostname())
		if host == "localhost" || host == "127.0.0.1" || host == "::1" {
			return nil
		}
		return errors.New("refusing to send Bearer API key over non-HTTPS non-loopback URL (pass --allow-insecure-http to override)")
	default:
		return fmt.Errorf("unsupported URL scheme %q", u.Scheme)
	}
}

func (c *Client) doJSON(ctx context.Context, method, path string, in any, out any) error {
	if err := c.validateBaseURL(); err != nil {
		return err
	}
	var bodyReader io.Reader
	if in != nil {
		raw, err := json.Marshal(in)
		if err != nil {
			return err
		}
		bodyReader = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.BaseURL+path, bodyReader)
	if err != nil {
		return err
	}
	if c.APIKey != "" {
		req.Header.Set("Authorization", "Bearer "+c.APIKey)
	}
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("User-Agent", "spoolctl/0.1")
	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	if out != nil && len(bytes.TrimSpace(raw)) > 0 {
		if err := json.Unmarshal(raw, out); err != nil {
			return fmt.Errorf("decode response: %w", err)
		}
	}
	return nil
}
