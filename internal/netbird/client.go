package netbird

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const defaultMaxResponse = 4 << 20

var ErrInvalidConfig = errors.New("invalid NetBird client configuration")

type Client struct {
	base        *url.URL
	token       string
	http        *http.Client
	maxResponse int64
}

type Config struct {
	BaseURL          string
	APIToken         string
	HTTPClient       *http.Client
	MaxResponseBytes int64
}

func NewClient(cfg Config) (*Client, error) {
	if strings.TrimSpace(cfg.APIToken) == "" {
		return nil, fmt.Errorf("%w: API token is required", ErrInvalidConfig)
	}
	u, err := url.Parse(strings.TrimSpace(cfg.BaseURL))
	if err != nil {
		return nil, fmt.Errorf("%w: invalid base URL", ErrInvalidConfig)
	}
	if u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, fmt.Errorf("%w: base URL must be an https origin without userinfo/query/fragment", ErrInvalidConfig)
	}
	u.Path = strings.TrimRight(u.Path, "/")
	hc := cfg.HTTPClient
	if hc == nil {
		hc = &http.Client{Timeout: 15 * time.Second}
	}
	// Do not forward the API token to another origin through redirects.
	copyClient := *hc
	originalRedirect := copyClient.CheckRedirect
	copyClient.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) >= 3 {
			return fmt.Errorf("too many redirects")
		}
		if len(via) > 0 && (req.URL.Scheme != via[0].URL.Scheme || req.URL.Host != via[0].URL.Host) {
			return fmt.Errorf("cross-origin redirect refused")
		}
		if originalRedirect != nil {
			return originalRedirect(req, via)
		}
		return nil
	}
	limit := cfg.MaxResponseBytes
	if limit <= 0 {
		limit = defaultMaxResponse
	}
	return &Client{base: u, token: cfg.APIToken, http: &copyClient, maxResponse: limit}, nil
}

type Peer struct {
	ID           string    `json:"id"`
	Name         string    `json:"name"`
	IP           string    `json:"ip,omitempty"`
	IPv6         string    `json:"ipv6,omitempty"`
	ConnectionIP string    `json:"connection_ip,omitempty"`
	Connected    bool      `json:"connected"`
	LastSeen     time.Time `json:"last_seen,omitempty"`
	OS           string    `json:"os,omitempty"`
}
type Group struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	PeersCount int    `json:"peers_count,omitempty"`
}
type SetupKeyRequest struct {
	Name                string   `json:"name"`
	Type                string   `json:"type"`
	ExpiresIn           int      `json:"expires_in"`
	AutoGroups          []string `json:"auto_groups"`
	UsageLimit          int      `json:"usage_limit"`
	Ephemeral           bool     `json:"ephemeral"`
	AllowExtraDNSLabels bool     `json:"allow_extra_dns_labels"`
}
type SetupKey struct {
	ID      int64     `json:"id"`
	Name    string    `json:"name"`
	Key     string    `json:"key"`
	Expires time.Time `json:"expires"`
	Type    string    `json:"type"`
	Valid   bool      `json:"valid"`
	Revoked bool      `json:"revoked"`
}
type CreateGroupRequest struct {
	Name  string   `json:"name"`
	Peers []string `json:"peers,omitempty"`
}

func (c *Client) ListPeers(ctx context.Context) ([]Peer, error) {
	var out []Peer
	if err := c.do(ctx, http.MethodGet, "/api/peers", nil, &out); err != nil {
		return nil, err
	}
	return out, nil
}
func (c *Client) ListGroups(ctx context.Context) ([]Group, error) {
	var out []Group
	if err := c.do(ctx, http.MethodGet, "/api/groups", nil, &out); err != nil {
		return nil, err
	}
	return out, nil
}
func (c *Client) CreateGroup(ctx context.Context, in CreateGroupRequest) (Group, error) {
	if strings.TrimSpace(in.Name) == "" {
		return Group{}, fmt.Errorf("%w: group name required", ErrInvalidConfig)
	}
	var out Group
	err := c.do(ctx, http.MethodPost, "/api/groups", in, &out)
	return out, err
}
func (c *Client) CreateOneOffSetupKey(ctx context.Context, name string, expiresInSeconds int, autoGroups []string) (SetupKey, error) {
	if strings.TrimSpace(name) == "" {
		return SetupKey{}, fmt.Errorf("%w: setup key name required", ErrInvalidConfig)
	}
	if expiresInSeconds < 86400 || expiresInSeconds > 31536000 {
		return SetupKey{}, fmt.Errorf("%w: setup key expiry must be 86400..31536000 seconds", ErrInvalidConfig)
	}
	if len(autoGroups) == 0 {
		return SetupKey{}, fmt.Errorf("%w: setup key must assign at least one approved group", ErrInvalidConfig)
	}
	in := SetupKeyRequest{Name: name, Type: "one-off", ExpiresIn: expiresInSeconds, AutoGroups: append([]string(nil), autoGroups...), UsageLimit: 1, Ephemeral: false, AllowExtraDNSLabels: false}
	var out SetupKey
	err := c.do(ctx, http.MethodPost, "/api/setup-keys", in, &out)
	if err == nil && (out.ID == 0 || out.Key == "") {
		return SetupKey{}, fmt.Errorf("NetBird API returned an incomplete setup key response")
	}
	return out, err
}
func (c *Client) DeleteSetupKey(ctx context.Context, id int64) error {
	if id <= 0 {
		return fmt.Errorf("%w: setup key ID must be positive", ErrInvalidConfig)
	}
	return c.do(ctx, http.MethodDelete, fmt.Sprintf("/api/setup-keys/%d", id), nil, nil)
}
func (c *Client) DeletePeer(ctx context.Context, id string) error {
	if strings.TrimSpace(id) == "" || strings.Contains(id, "/") {
		return fmt.Errorf("%w: invalid peer ID", ErrInvalidConfig)
	}
	return c.do(ctx, http.MethodDelete, "/api/peers/"+url.PathEscape(id), nil, nil)
}

func (c *Client) do(ctx context.Context, method, path string, body any, out any) error {
	u := *c.base
	u.Path = c.base.Path + path
	var reader io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return fmt.Errorf("encode NetBird request: %w", err)
		}
		reader = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, u.String(), reader)
	if err != nil {
		return fmt.Errorf("build NetBird request: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Authorization", "Token "+c.token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("NetBird API request failed: %w", err)
	}
	defer resp.Body.Close()
	limited := io.LimitReader(resp.Body, c.maxResponse+1)
	data, err := io.ReadAll(limited)
	if err != nil {
		return fmt.Errorf("read NetBird API response: %w", err)
	}
	if int64(len(data)) > c.maxResponse {
		return fmt.Errorf("NetBird API response exceeds configured size limit")
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		msg := strings.TrimSpace(string(data))
		if len(msg) > 512 {
			msg = msg[:512]
		}
		return fmt.Errorf("NetBird API %s %s returned HTTP %d: %s", method, path, resp.StatusCode, msg)
	}
	if out == nil || resp.StatusCode == http.StatusNoContent || len(data) == 0 {
		return nil
	}
	if err = json.Unmarshal(data, out); err != nil {
		return fmt.Errorf("decode NetBird API response: %w", err)
	}
	return nil
}
