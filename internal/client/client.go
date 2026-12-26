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
	MaxEvents         int    `json:"max_events,omitempty"`
	WaitSec           int    `json:"wait_sec"`
	VisibilityTimeout int    `json:"visibility_timeout_sec,omitempty"`
	BodyEncoding      string `json:"body_encoding,omitempty"`
}

type LeasedEvent struct {
	EventID      string            `json:"event_id"`
	QueueID      string            `json:"queue_id"`
	DeliveryID   string            `json:"delivery_id,omitempty"`
	AttemptCount int               `json:"attempt_count"`
	IsReplay     bool              `json:"is_replay"`
	ReplayCount  int               `json:"replay_count,omitempty"`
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

// APIError represents a non-2xx HTTP response from the SpoolHook API.
type APIError struct {
	StatusCode int
	Body       string
}

func (e *APIError) Error() string {
	return fmt.Sprintf("HTTP %d: %s", e.StatusCode, e.Body)
}

// IsPermanent reports whether retrying this HTTP status without changing config/credentials is futile.
func (e *APIError) IsPermanent() bool {
	switch e.StatusCode {
	case http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound, http.StatusConflict:
		return true
	default:
		return false
	}
}

type NackRequest struct {
	LeaseToken string `json:"lease_token"`
	DelaySec   int64  `json:"delay_sec,omitempty"`
	Reason     string `json:"reason,omitempty"`
	HTTPStatus int    `json:"http_status,omitempty"`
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

type DLQFilter struct {
	StatusMin     int    `json:"status_min,omitempty"`
	StatusMax     int    `json:"status_max,omitempty"`
	HasStatusMin  bool   `json:"-"`
	HasStatusMax  bool   `json:"-"`
	ErrorContains string `json:"error_contains,omitempty"`
	Since         int64  `json:"since,omitempty"`
	Until         int64  `json:"until,omitempty"`
	Limit         int    `json:"limit,omitempty"`
}

type DLQListResponse struct {
	Items []DLQItem `json:"items"`
}

type DLQStatsResponse struct {
	QueueID  string         `json:"queue_id"`
	Total    int            `json:"total"`
	ByStatus map[string]int `json:"by_status"`
	ByError  map[string]int `json:"by_error"`
	Age      map[string]int `json:"age"`
}

type ReplayResponse struct {
	Replayed int      `json:"replayed"`
	Matched  int      `json:"matched"`
	DryRun   bool     `json:"dry_run,omitempty"`
	EventIDs []string `json:"event_ids,omitempty"`
}

func New(baseURL, apiKey string) *Client {
	return &Client{
		BaseURL: strings.TrimRight(strings.TrimSpace(baseURL), "/"),
		APIKey:  strings.TrimSpace(apiKey),
		HTTPClient: &http.Client{
			Timeout: 40 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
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
	return c.NackWithStatus(ctx, queueID, leaseToken, delaySec, reason, 0)
}

func (c *Client) NackWithStatus(ctx context.Context, queueID, leaseToken string, delaySec int64, reason string, httpStatus int) error {
	if httpStatus < 0 || httpStatus > 599 {
		httpStatus = 0
	}
	path := "/v1/queues/" + url.PathEscape(queueID) + "/nack"
	return c.doJSON(ctx, http.MethodPost, path, NackRequest{
		LeaseToken: leaseToken,
		DelaySec:   delaySec,
		Reason:     reason,
		HTTPStatus: httpStatus,
	}, nil)
}

func (c *Client) ListDLQ(ctx context.Context, queueID string, limit int) ([]DLQItem, error) {
	return c.ListDLQFiltered(ctx, queueID, DLQFilter{Limit: limit})
}

func (c *Client) ListDLQFiltered(ctx context.Context, queueID string, f DLQFilter) ([]DLQItem, error) {
	var out DLQListResponse
	q := url.Values{}
	if f.Limit > 0 {
		q.Set("limit", strconv.Itoa(f.Limit))
	}
	if f.HasStatusMin || f.StatusMin > 0 {
		q.Set("status_min", strconv.Itoa(f.StatusMin))
	}
	if f.HasStatusMax || f.StatusMax > 0 {
		q.Set("status_max", strconv.Itoa(f.StatusMax))
	}
	if strings.TrimSpace(f.ErrorContains) != "" {
		q.Set("error_contains", strings.TrimSpace(f.ErrorContains))
	}
	if f.Since > 0 {
		q.Set("since", strconv.FormatInt(f.Since, 10))
	}
	if f.Until > 0 {
		q.Set("until", strconv.FormatInt(f.Until, 10))
	}
	path := "/v1/queues/" + url.PathEscape(queueID) + "/dlq"
	if enc := q.Encode(); enc != "" {
		path += "?" + enc
	}
	if err := c.doJSON(ctx, http.MethodGet, path, nil, &out); err != nil {
		return nil, err
	}
	if out.Items == nil {
		out.Items = []DLQItem{}
	}
	return out.Items, nil
}

func (c *Client) DLQStats(ctx context.Context, queueID string) (*DLQStatsResponse, error) {
	var out DLQStatsResponse
	path := "/v1/queues/" + url.PathEscape(queueID) + "/dlq/stats"
	if err := c.doJSON(ctx, http.MethodGet, path, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) ReplayDLQ(ctx context.Context, queueID string, eventIDs []string) (int, error) {
	resp, err := c.ReplayDLQFiltered(ctx, queueID, eventIDs, DLQFilter{}, false)
	if err != nil {
		return 0, err
	}
	return resp.Replayed, nil
}

func (c *Client) ReplayDLQFiltered(ctx context.Context, queueID string, eventIDs []string, f DLQFilter, dryRun bool) (*ReplayResponse, error) {
	return c.ReplayDLQFilteredAll(ctx, queueID, eventIDs, f, false, dryRun)
}

func (c *Client) ReplayDLQFilteredAll(ctx context.Context, queueID string, eventIDs []string, f DLQFilter, all bool, dryRun bool) (*ReplayResponse, error) {
	var out ReplayResponse
	path := "/v1/queues/" + url.PathEscape(queueID) + "/dlq/replay"
	body := map[string]any{}
	if len(eventIDs) > 0 {
		body["event_ids"] = eventIDs
	}
	if all {
		body["all"] = true
	}
	if f.HasStatusMin || f.StatusMin > 0 {
		body["status_min"] = f.StatusMin
	}
	if f.HasStatusMax || f.StatusMax > 0 {
		body["status_max"] = f.StatusMax
	}
	if strings.TrimSpace(f.ErrorContains) != "" {
		body["error_contains"] = strings.TrimSpace(f.ErrorContains)
	}
	if f.Since > 0 {
		body["since"] = f.Since
	}
	if f.Until > 0 {
		body["until"] = f.Until
	}
	if f.Limit > 0 {
		body["limit"] = f.Limit
	}
	if dryRun {
		body["dry_run"] = true
	}
	if err := c.doJSON(ctx, http.MethodPost, path, body, &out); err != nil {
		return nil, err
	}
	return &out, nil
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
	req.Header.Set("User-Agent", "spoolctl/0.2")
	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	const maxResponseBytes = 32 << 20
	raw, readErr := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if readErr != nil {
		return fmt.Errorf("read response: %w", readErr)
	}
	if int64(len(raw)) > maxResponseBytes {
		return fmt.Errorf("response body exceeded %d byte limit", maxResponseBytes)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return &APIError{
			StatusCode: resp.StatusCode,
			Body:       strings.TrimSpace(string(raw)),
		}
	}
	if out != nil && len(bytes.TrimSpace(raw)) > 0 {
		if err := json.Unmarshal(raw, out); err != nil {
			return fmt.Errorf("decode response: %w", err)
		}
	}
	return nil
}
