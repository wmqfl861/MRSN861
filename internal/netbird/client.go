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
	"regexp"
	"strings"
	"time"
)

const (
	defaultTimeout     = 15 * time.Second
	defaultMaxResponse = 4 << 20
	// rollbackTimeout bounds the requests that remove a setup key a failed create left behind.
	rollbackTimeout = 15 * time.Second
)

var (
	ErrInvalidConfig = errors.New("invalid NetBird client configuration")

	// ErrSetupKeyNameInUse is returned when a setup key with the requested name exists already.
	ErrSetupKeyNameInUse = errors.New("setup key name already in use")

	// ErrSetupKeyCleanup is in the error chain when a failed setup-key create could not be
	// rolled back, so a usable key may have been left on the server.
	ErrSetupKeyCleanup = errors.New("setup key cleanup failed")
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

// String and GoString leave out the API token, and the credentials a base URL may carry.
// They use value receivers so that a dereferenced Config is redacted too, not only a pointer.
func (c Config) String() string {
	return fmt.Sprintf("netbird.Config(BaseURL=%s APIToken=redacted HTTPClient=%t MaxResponseBytes=%d)",
		withoutCredentials(c.BaseURL), c.HTTPClient != nil, c.MaxResponseBytes)
}

func (c Config) GoString() string { return c.String() }

// withoutCredentials returns the URL without its userinfo, or a placeholder for a URL that
// does not parse and could hide anything.
func withoutCredentials(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return "<invalid>"
	}
	u.User = nil
	return u.String()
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
	if u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, fmt.Errorf("%w: base URL must be an https origin without userinfo/query/fragment", ErrInvalidConfig)
	}
	u.Path = strings.TrimRight(u.Path, "/")
	hc := cfg.HTTPClient
	if hc == nil {
		hc = &http.Client{}
	}
	// Both settings go onto a copy: the caller's client is not modified.
	client := *hc
	// Do not forward the API token to another origin through redirects.
	originalRedirect := client.CheckRedirect
	client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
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
	// A request without a timeout can hang for as long as the server keeps the connection.
	if client.Timeout == 0 {
		client.Timeout = defaultTimeout
	}
	limit := cfg.MaxResponseBytes
	if limit <= 0 {
		limit = defaultMaxResponse
	}
	return &Client{base: u, token: token, http: &client, maxResponse: limit}, nil
}

// String and GoString leave out the API token. They use value receivers so that a
// dereferenced Client is redacted too, not only a pointer.
func (c Client) String() string {
	return "netbird.Client(" + c.base.Scheme + "://" + c.base.Host + ")"
}

func (c Client) GoString() string { return c.String() }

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
type SetupKeyRequest struct {
	Name                string   `json:"name"`
	Type                string   `json:"type"`
	ExpiresIn           int      `json:"expires_in"`
	AutoGroups          []string `json:"auto_groups"`
	UsageLimit          int      `json:"usage_limit"`
	Ephemeral           bool     `json:"ephemeral"`
	AllowExtraDNSLabels bool     `json:"allow_extra_dns_labels"`
}

// SetupKeyID is the server's setup key identifier. The server type is a string, while the
// documentation example prints it as a bare number, so both encodings are accepted.
type SetupKeyID string

func (id *SetupKeyID) UnmarshalJSON(b []byte) error {
	b = bytes.TrimSpace(b)
	if len(b) > 0 && b[0] == '"' {
		var v string
		if err := json.Unmarshal(b, &v); err != nil {
			return err
		}
		*id = SetupKeyID(v)
		return nil
	}
	var n json.Number
	if err := json.Unmarshal(b, &n); err != nil {
		return err
	}
	*id = SetupKeyID(n.String())
	return nil
}

type SetupKey struct {
	ID         SetupKeyID `json:"id"`
	Name       string     `json:"name"`
	Key        string     `json:"key"`
	Expires    time.Time  `json:"expires"`
	Type       string     `json:"type"`
	Valid      bool       `json:"valid"`
	Revoked    bool       `json:"revoked"`
	State      string     `json:"state,omitempty"`
	UsedTimes  int        `json:"used_times,omitempty"`
	UsageLimit int        `json:"usage_limit,omitempty"`
	AutoGroups []string   `json:"auto_groups,omitempty"`
	LastUsed   time.Time  `json:"last_used,omitempty"`
	UpdatedAt  time.Time  `json:"updated_at,omitempty"`
}

// String and GoString leave out the plain key that a create response carries. They use value
// receivers so that a dereferenced SetupKey is redacted too, not only a pointer.
func (k SetupKey) String() string {
	return fmt.Sprintf("netbird.SetupKey(id=%s name=%q type=%s state=%s)", k.ID, k.Name, k.Type, k.State)
}

func (k SetupKey) GoString() string { return k.String() }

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
func (c *Client) ListPolicies(ctx context.Context) ([]Policy, error) {
	var out []Policy
	if err := c.do(ctx, http.MethodGet, "/api/policies", nil, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// DeletePolicy removes a policy, for example the Default policy that NetBird creates with
// every account to let every peer reach every other peer.
func (c *Client) DeletePolicy(ctx context.Context, id string) error {
	path, err := resourcePath("policies", id)
	if err != nil {
		return err
	}
	return c.do(ctx, http.MethodDelete, path, nil, nil)
}

// CreateOneOffSetupKey creates a single-use key and returns it together with the plain
// key, which the server hands out in this response only.
//
// NetBird does not keep setup key names unique, but the name must be: the adapter refuses
// a name that is in use and, when the create fails, finds the key it left behind by name.
// Callers therefore embed the enrollment request ID in the name. Every error returns a
// zero SetupKey and states whether the rollback succeeded; the error chain contains
// ErrSetupKeyCleanup when the server may still hold a usable key.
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
	existing, err := c.setupKeysNamed(ctx, name)
	if err != nil {
		return SetupKey{}, fmt.Errorf("cannot check whether setup key name %q is in use: %w", name, err)
	}
	if len(existing) != 0 {
		return SetupKey{}, fmt.Errorf("%w: setup key %s is already named %q", ErrSetupKeyNameInUse, existing[0].ID, name)
	}
	in := SetupKeyRequest{Name: name, Type: "one-off", ExpiresIn: expiresInSeconds, AutoGroups: append([]string(nil), autoGroups...), UsageLimit: 1, Ephemeral: false, AllowExtraDNSLabels: false}
	var out SetupKey
	if err := c.do(ctx, http.MethodPost, "/api/setup-keys", in, &out); err != nil {
		return SetupKey{}, c.rollbackSetupKey(ctx, name, err)
	}
	if out.ID == "" || out.Key == "" {
		return SetupKey{}, c.rollbackSetupKey(ctx, name, errors.New("NetBird API returned an incomplete setup key response"))
	}
	return out, nil
}

// rollbackSetupKey deletes the setup key that a failed create may have left behind. The
// create may have failed because its context expired, so the rollback runs on its own.
func (c *Client) rollbackSetupKey(ctx context.Context, name string, cause error) error {
	rollbackCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), rollbackTimeout)
	defer cancel()
	keys, err := c.setupKeysNamed(rollbackCtx, name)
	switch {
	case err != nil:
		return errors.Join(cause, fmt.Errorf("%w: cannot look up setup key %q: %v", ErrSetupKeyCleanup, name, err))
	case len(keys) > 1:
		return errors.Join(cause, fmt.Errorf("%w: %d setup keys are named %q, none was deleted", ErrSetupKeyCleanup, len(keys), name))
	case len(keys) == 1:
		if err := c.DeleteSetupKey(rollbackCtx, keys[0].ID); err != nil {
			return errors.Join(cause, fmt.Errorf("%w: could not delete setup key %q (id %s): %v", ErrSetupKeyCleanup, name, keys[0].ID, err))
		}
		return fmt.Errorf("%w; deleted setup key %q (id %s) that the failed request left behind", cause, name, keys[0].ID)
	default:
		return fmt.Errorf("%w; the server holds no setup key named %q", cause, name)
	}
}

func (c *Client) setupKeysNamed(ctx context.Context, name string) ([]SetupKey, error) {
	keys, err := c.ListSetupKeys(ctx)
	if err != nil {
		return nil, err
	}
	var named []SetupKey
	for _, key := range keys {
		if key.Name == name {
			named = append(named, key)
		}
	}
	return named, nil
}

// ListSetupKeys never returns the plain key; only the create response carries it.
func (c *Client) ListSetupKeys(ctx context.Context) ([]SetupKey, error) {
	var out []SetupKey
	if err := c.do(ctx, http.MethodGet, "/api/setup-keys", nil, &out); err != nil {
		return nil, err
	}
	return out, nil
}

func (c *Client) DeleteSetupKey(ctx context.Context, id SetupKeyID) error {
	path, err := resourcePath("setup-keys", string(id))
	if err != nil {
		return err
	}
	return c.do(ctx, http.MethodDelete, path, nil, nil)
}

func (c *Client) DeletePeer(ctx context.Context, id string) error {
	path, err := resourcePath("peers", id)
	if err != nil {
		return err
	}
	return c.do(ctx, http.MethodDelete, path, nil, nil)
}

// resourcePath accepts plain identifiers only, so nothing in an ID can change the path
// and the result is used as is, without escaping.
func resourcePath(collection, id string) (string, error) {
	if !resourceID.MatchString(id) {
		return "", fmt.Errorf("%w: invalid %s ID", ErrInvalidConfig, collection)
	}
	return "/api/" + collection + "/" + id, nil
}

func (c *Client) do(ctx context.Context, method, path string, body any, out any) (err error) {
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
	// net/http closes a body that was read to the end without an error, so a close error
	// only arises on a call that is failing already. It is dropped on success on purpose:
	// the response was handled, and reporting a failure would make the caller undo an
	// operation the server has carried out.
	defer func() {
		if closeErr := resp.Body.Close(); closeErr != nil && err != nil {
			err = errors.Join(err, fmt.Errorf("close NetBird API response body: %w", closeErr))
		}
	}()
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
	if err := json.Unmarshal(data, out); err != nil {
		return fmt.Errorf("decode NetBird API response: %w", err)
	}
	return nil
}
