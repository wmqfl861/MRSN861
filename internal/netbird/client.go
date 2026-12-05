package netbird

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/wmqfl861/MRSN861/internal/strictjson"
)

const (
	defaultTimeout     = 15 * time.Second
	defaultMaxResponse = 4 << 20
	// rollbackTimeout bounds the requests that remove a setup key a failed create left behind.
	rollbackTimeout = 15 * time.Second
)

var (
	ErrInvalidConfig = errors.New("invalid NetBird client configuration")

	// ErrDeleteUnconfirmed means the target's absence was not established.
	ErrDeleteUnconfirmed = errors.New("NetBird resource absence not confirmed")

	errCrossOriginRedirect = errors.New("cross-origin redirect refused")
	errTooManyRedirects    = errors.New("too many redirects")
)

// resourceID matches the identifiers NetBird issues for peers, groups, setup keys and policies.
var resourceID = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)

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

// String and GoString describe the configuration without the API token or URL credentials.
func (c Config) String() string {
	s := c.summary()
	return fmt.Sprintf("netbird.Config(BaseURL=%s APIToken=redacted HTTPClient=%t MaxResponseBytes=%d)",
		s.BaseURL, s.CustomHTTPClient, s.MaxResponseBytes)
}

func (c Config) GoString() string { return c.String() }

// Config JSON is a diagnostic summary, not a round-trip configuration format.
func (c Config) MarshalJSON() ([]byte, error) { return json.Marshal(c.summary()) }

func (c Config) LogValue() slog.Value {
	s := c.summary()
	return slog.GroupValue(slog.String("base_url", s.BaseURL), slog.Bool("custom_http_client", s.CustomHTTPClient),
		slog.Int64("max_response_bytes", s.MaxResponseBytes))
}

type configSummary struct {
	BaseURL          string `json:"base_url"`
	CustomHTTPClient bool   `json:"custom_http_client"`
	MaxResponseBytes int64  `json:"max_response_bytes"`
}

func (c Config) summary() configSummary {
	u, _ := url.Parse(c.BaseURL)
	return configSummary{urlOrigin(u), c.HTTPClient != nil, c.MaxResponseBytes}
}

// urlOrigin omits userinfo, paths, queries and fragments even before config validation.
func urlOrigin(u *url.URL) string {
	if u == nil || (u.Scheme != "https" && u.Scheme != "http") || u.Hostname() == "" {
		return "<invalid>"
	}
	return (&url.URL{Scheme: u.Scheme, Host: u.Host}).String()
}

func NewClient(cfg Config) (*Client, error) {
	// Trimmed once here, so that the token that is checked is the token that is sent.
	token := strings.TrimSpace(cfg.APIToken)
	if token == "" {
		return nil, fmt.Errorf("%w: API token is required", ErrInvalidConfig)
	}
	u, err := url.Parse(strings.TrimSpace(cfg.BaseURL))
	if err != nil {
		return nil, fmt.Errorf("%w: invalid base URL", ErrInvalidConfig)
	}
	if u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.ForceQuery || u.RawQuery != "" || u.Fragment != "" {
		return nil, fmt.Errorf("%w: base URL must be HTTPS without userinfo/query/fragment", ErrInvalidConfig)
	}
	u.Path = strings.TrimRight(u.Path, "/")
	hc := cfg.HTTPClient
	if hc == nil {
		hc = &http.Client{}
	}
	// Both settings go onto a copy: the caller's client is not modified.
	client := *hc
	originalRedirect := client.CheckRedirect
	client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		first := via[0]
		// Inspect the initial method: a 301/302/303 may already have rewritten it to GET.
		if first.Method != http.MethodGet || first.Context().Value(directReadKey{}) != nil {
			return http.ErrUseLastResponse
		}
		if len(via) >= 3 {
			return errTooManyRedirects
		}
		if !sameOrigin(req.URL, first.URL) {
			return errCrossOriginRedirect
		}
		if originalRedirect != nil {
			if err := originalRedirect(req, via); err != nil {
				return err
			}
			// The callback receives a mutable request; recheck the destination.
			if !sameOrigin(req.URL, first.URL) {
				return errCrossOriginRedirect
			}
		}
		return nil
	}
	// Go does not set a deadline for a nonpositive client timeout.
	if client.Timeout <= 0 {
		client.Timeout = defaultTimeout
	}
	limit := cfg.MaxResponseBytes
	if limit <= 0 {
		limit = defaultMaxResponse
	}
	if limit == math.MaxInt64 {
		limit-- // reserve one byte to detect an oversized response
	}
	return &Client{base: u, token: token, http: &client, maxResponse: limit}, nil
}

type directReadKey struct{}

func directRead(ctx context.Context) context.Context {
	return context.WithValue(ctx, directReadKey{}, true)
}

func sameOrigin(a, b *url.URL) bool {
	return a != nil && a.User == nil && a.Scheme == b.Scheme && a.Host == b.Host
}

// String and GoString leave out the API token.
func (c Client) String() string { return "netbird.Client(" + urlOrigin(c.base) + ")" }

func (c Client) GoString() string { return c.String() }

func (c Client) LogValue() slog.Value { return slog.StringValue(c.String()) }

type Peer struct {
	ID           string         `json:"id"`
	Name         string         `json:"name"`
	IP           string         `json:"ip,omitempty"`
	IPv6         string         `json:"ipv6,omitempty"`
	ConnectionIP string         `json:"connection_ip,omitempty"`
	Connected    bool           `json:"connected"`
	LastSeen     time.Time      `json:"last_seen,omitempty"`
	OS           string         `json:"os,omitempty"`
	Groups       []GroupMinimum `json:"groups,omitempty"`
}
type Group struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	PeersCount int    `json:"peers_count,omitempty"`
}

// GroupMinimum is the group object embedded in peers and policy rules.
type GroupMinimum struct {
	ID             string `json:"id"`
	Name           string `json:"name"`
	PeersCount     int    `json:"peers_count,omitempty"`
	ResourcesCount int    `json:"resources_count,omitempty"`
}
type CreateGroupRequest struct {
	Name  string   `json:"name"`
	Peers []string `json:"peers,omitempty"`
}

type Policy struct {
	ID                  string       `json:"id,omitempty"`
	Name                string       `json:"name"`
	Description         string       `json:"description,omitempty"`
	Enabled             bool         `json:"enabled"`
	Rules               []PolicyRule `json:"rules"`
	SourcePostureChecks []string     `json:"source_posture_checks,omitempty"`
}

// PolicyRule is one rule of a Policy. Each side is either a list of groups or a resource.
type PolicyRule struct {
	ID                  string              `json:"id,omitempty"`
	Name                string              `json:"name"`
	Description         string              `json:"description,omitempty"`
	Enabled             bool                `json:"enabled"`
	Action              string              `json:"action"`
	Protocol            string              `json:"protocol"`
	Bidirectional       bool                `json:"bidirectional"`
	Sources             []GroupMinimum      `json:"sources,omitempty"`
	Destinations        []GroupMinimum      `json:"destinations,omitempty"`
	SourceResource      *Resource           `json:"sourceResource,omitempty"`
	DestinationResource *Resource           `json:"destinationResource,omitempty"`
	Ports               []string            `json:"ports,omitempty"`
	PortRanges          []PortRange         `json:"port_ranges,omitempty"`
	AuthorizedGroups    map[string][]string `json:"authorized_groups,omitempty"`
}

// Resource is a network resource used instead of a group as a rule side.
type Resource struct {
	ID   string `json:"id"`
	Type string `json:"type"`
}

type PortRange struct {
	Start int `json:"start"`
	End   int `json:"end"`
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
	seen := make(map[string]bool, len(out))
	for _, group := range out {
		if !resourceID.MatchString(group.ID) || strings.TrimSpace(group.Name) == "" || seen[group.ID] {
			return nil, errors.New("NetBird API GET groups returned an invalid or duplicate group identity")
		}
		seen[group.ID] = true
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

const netbirdSSHProtocol = "netbird-ssh"

func (c *Client) ListPolicies(ctx context.Context) ([]Policy, error) {
	policies, err := c.readPolicies(ctx)
	if err != nil {
		return nil, err
	}
	if err := validatePolicies(policies); err != nil {
		return nil, err
	}
	return policies, nil
}

func (c *Client) readPolicies(ctx context.Context) ([]Policy, error) {
	var out []Policy
	if err := c.do(ctx, http.MethodGet, "/api/policies", nil, &out); err != nil {
		return nil, err
	}
	return out, nil
}

func validatePolicies(policies []Policy) error {
	seen := make(map[string]bool, len(policies))
	for _, policy := range policies {
		if !usablePolicyIdentity(policy) || seen[policy.ID] || len(policy.Rules) == 0 {
			return errors.New("NetBird API GET policies returned an invalid policy identity or missing rules")
		}
		seen[policy.ID] = true
		for _, rule := range policy.Rules {
			if !usablePolicyRule(rule) {
				return errors.New("NetBird API GET policies returned an unusable rule")
			}
		}
	}
	return nil
}

func usablePolicyIdentity(policy Policy) bool {
	return resourceID.MatchString(policy.ID) && strings.TrimSpace(policy.Name) != ""
}

func usablePolicyRule(rule PolicyRule) bool {
	if !resourceID.MatchString(rule.ID) || (rule.Action != "accept" && rule.Action != "drop") ||
		!usablePolicySide(rule.Sources, rule.SourceResource) || !usablePolicySide(rule.Destinations, rule.DestinationResource) {
		return false
	}
	switch rule.Protocol {
	case "all", "tcp", "udp", "icmp":
		return true
	case netbirdSSHProtocol:
		for id := range rule.AuthorizedGroups {
			if !resourceID.MatchString(id) {
				return false
			}
		}
		return true
	default:
		return false
	}
}

func usablePolicySide(groups []GroupMinimum, resource *Resource) bool {
	if resource != nil {
		if len(groups) != 0 || !resourceID.MatchString(resource.ID) {
			return false
		}
		switch resource.Type {
		case "domain", "host", "peer", "subnet":
			return true
		default:
			return false
		}
	}
	for _, group := range groups {
		if !resourceID.MatchString(group.ID) {
			return false
		}
	}
	// An empty group side may mean the pinned handler filtered out groups. Treat it
	// as inconclusive rather than using it to prove a negative about policy scope.
	return len(groups) != 0
}

// DeletePolicy removes a policy and succeeds only if the target is confirmed absent.
func (c *Client) DeletePolicy(ctx context.Context, id string) error {
	return c.deleteResource(ctx, "policies", id, "policy: "+strings.ToLower(id)+" not found")
}

// DeletePeer removes a peer and succeeds only if the target is confirmed absent.
func (c *Client) DeletePeer(ctx context.Context, id string) error {
	return c.deleteResource(ctx, "peers", id, "peer not found: "+strings.ToLower(id))
}

func (c *Client) deleteResource(ctx context.Context, collection, id, notFoundMessage string) error {
	path, err := resourcePath(collection, id)
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	// The pinned handlers reply 200 {} after deleting. Even that reply is not
	// sufficient: a proxy can produce it without forwarding the mutation.
	status, data, deleteErr := c.request(ctx, http.MethodDelete, path, nil, collection)
	if deleteErr == nil {
		switch {
		case status != http.StatusOK:
			deleteErr = responseStatus(http.MethodDelete, collection, status)
		case !emptyJSONObject(data):
			deleteErr = fmt.Errorf("NetBird API DELETE %s returned an unexpected acknowledgment", collection)
		}
	}

	// Use the exact GET-by-ID route, without redirects. For peers the list can
	// omit peers (e.g. embedded proxies), so an empty list would not prove absence.
	status, data, readErr := c.request(directRead(ctx), http.MethodGet, path, nil, collection)
	if readErr == nil && status == http.StatusNotFound && confirmsAbsence(data, notFoundMessage) {
		return nil // idempotent: only the observed absence is guaranteed
	}
	if readErr == nil {
		if status == http.StatusOK {
			var reply struct {
				ID SetupKeyID `json:"id"`
			}
			if strictjson.DecodeExtensible(data, &reply) == nil && string(reply.ID) == id {
				return errors.Join(fmt.Errorf("%w: %s target still present", ErrDeleteUnconfirmed, collection), deleteErr)
			}
			readErr = fmt.Errorf("NetBird API GET %s did not identify the target", collection)
		} else {
			readErr = responseStatus(http.MethodGet, collection, status)
		}
	}
	return errors.Join(fmt.Errorf("%w: %s deletion outcome unknown", ErrDeleteUnconfirmed, collection), deleteErr, readErr)
}

func confirmsAbsence(data []byte, notFoundMessage string) bool {
	// Read by exact field name: Go's struct decoder matches case variants.
	var fields map[string]json.RawMessage
	if err := strictjson.DecodeExtensible(data, &fields); err != nil {
		return false
	}
	var code int
	var message string
	return json.Unmarshal(fields["code"], &code) == nil && code == http.StatusNotFound &&
		json.Unmarshal(fields["message"], &message) == nil && message == notFoundMessage
}

func emptyJSONObject(data []byte) bool {
	var obj map[string]json.RawMessage
	return strictjson.DecodeExtensible(data, &obj) == nil && obj != nil && len(obj) == 0
}

// resourcePath accepts plain identifiers only, so nothing in an ID can change the path
// and the result is used as is, without escaping.
func resourcePath(collection, id string) (string, error) {
	if !resourceID.MatchString(id) {
		return "", fmt.Errorf("%w: invalid %s ID", ErrInvalidConfig, collection)
	}
	return "/api/" + collection + "/" + id, nil
}

func (c *Client) do(ctx context.Context, method, path string, body, out any) error {
	operation := strings.TrimPrefix(path, "/api/") // fixed collection or endpoint, never an ID or proxy path
	status, data, err := c.request(ctx, method, path, body, operation)
	if err != nil {
		return err
	}
	if status != http.StatusOK {
		return responseStatus(method, operation, status)
	}
	// The pinned endpoints return JSON, not an empty body or JSON null.
	if bytes.Equal(bytes.TrimSpace(data), []byte("null")) || strictjson.DecodeExtensible(data, out) != nil {
		return fmt.Errorf("NetBird API %s %s returned invalid JSON or an unexpected response shape", method, operation)
	}
	return nil
}

func responseStatus(method, operation string, status int) error {
	return fmt.Errorf("NetBird API %s %s returned HTTP %d", method, operation, status)
}

// request retains the bounded body for decoding or internal contract checks only.
// Errors must not expose a response body, request URL, or arbitrary wrapped error text.
func (c *Client) request(ctx context.Context, method, path string, body any, operation string) (int, []byte, error) {
	u := *c.base
	u.Path = c.base.Path + path
	var reader io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return 0, nil, fmt.Errorf("cannot encode NetBird API %s %s request", method, operation)
		}
		reader = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, u.String(), reader)
	if err != nil {
		return 0, nil, fmt.Errorf("cannot build NetBird API %s %s request", method, operation)
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Authorization", "Token "+c.token)
	if method == http.MethodGet {
		req.Header.Set("Cache-Control", "no-cache")
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
		req.GetBody = nil // do not provide a replayable body for a POST
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return 0, nil, requestError(method, operation, "request failed", err)
	}
	defer resp.Body.Close()

	status := resp.StatusCode
	if status != http.StatusOK && !(method == http.MethodGet && status == http.StatusNotFound && ctx.Value(directReadKey{}) != nil) {
		return status, nil, nil
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, c.maxResponse+1))
	if err != nil {
		return status, nil, requestError(method, operation, "response read failed", err)
	}
	if int64(len(data)) > c.maxResponse {
		return status, nil, fmt.Errorf("NetBird API %s %s response exceeds the configured size limit", method, operation)
	}
	return status, data, nil
}

func requestError(method, operation, problem string, err error) error {
	for _, safe := range []error{context.Canceled, context.DeadlineExceeded, errCrossOriginRedirect, errTooManyRedirects} {
		if errors.Is(err, safe) {
			return fmt.Errorf("NetBird API %s %s %s: %w", method, operation, problem, safe)
		}
	}
	return fmt.Errorf("NetBird API %s %s %s", method, operation, problem)
}
