package netbird

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"
	"time"
)

var (
	// ErrSetupKeyNameInUse means a key for the same logical name was already visible.
	ErrSetupKeyNameInUse = errors.New("setup key name already in use")
	// ErrSetupKeyCleanup means the result is unknown and the attempt must be reconciled.
	ErrSetupKeyCleanup = errors.New("setup key cleanup unconfirmed")

	// v0.84.1 creates uppercase UUIDv4 secrets; a list response instead carries a masked key.
	plainSetupKey = regexp.MustCompile(`^[0-9A-F]{8}-[0-9A-F]{4}-4[0-9A-F]{3}-[89AB][0-9A-F]{3}-[0-9A-F]{12}$`)
)

const setupKeysPath = "/api/setup-keys"

type SetupKeyRequest struct {
	Name                string   `json:"name"`
	Type                string   `json:"type"`
	ExpiresIn           int      `json:"expires_in"`
	AutoGroups          []string `json:"auto_groups"`
	UsageLimit          int      `json:"usage_limit"`
	Ephemeral           bool     `json:"ephemeral"`
	AllowExtraDNSLabels bool     `json:"allow_extra_dns_labels"`
}

// SetupKeyID is a string in v0.84.1. Also accept a bare decimal integer, as shown in
// the API example, but not a fractional or exponent encoding that would change the ID.
type SetupKeyID string

func (id *SetupKeyID) UnmarshalJSON(b []byte) error {
	b = bytes.TrimSpace(b)
	if len(b) > 0 && b[0] == '"' || bytes.Equal(b, []byte("null")) {
		var v string
		if err := json.Unmarshal(b, &v); err != nil {
			return err
		}
		*id = SetupKeyID(v)
		return nil
	}
	for _, digit := range b {
		if digit < '0' || digit > '9' {
			return errors.New("setup key ID must be a string or decimal integer")
		}
	}
	*id = SetupKeyID(b)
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

// String, GoString and LogValue omit response fields that could contain key material.
// JSON is intentionally unchanged: a create response carries the one-time secret.
func (k SetupKey) String() string { return "netbird.SetupKey(redacted)" }

func (k SetupKey) GoString() string { return k.String() }

func (k SetupKey) LogValue() slog.Value { return slog.StringValue(k.String()) }

// SetupKeyAttempt is a prepared, single-submit create request. Copies share submission state.
type SetupKeyAttempt struct{ data *setupKeyAttemptData }

type setupKeyAttemptData struct {
	logicalName string
	prefix      string
	request     SetupKeyRequest
	submitted   atomic.Bool
}

// Name is the exact, non-secret name to record durably before submitting the attempt.
func (a SetupKeyAttempt) Name() string {
	if a.data == nil {
		return ""
	}
	return a.data.request.Name
}

// PrepareOneOffSetupKey validates and snapshots the request without sending anything.
// Pass an opaque enrollment identifier as name (not a credential). The actual NetBird
// name includes a fresh nonce; it is an attempt identifier, not a server idempotency key.
func PrepareOneOffSetupKey(name string, expiresInSeconds int, autoGroups []string) (SetupKeyAttempt, error) {
	if strings.TrimSpace(name) == "" {
		return SetupKeyAttempt{}, fmt.Errorf("%w: setup key name required", ErrInvalidConfig)
	}
	if expiresInSeconds < 86400 || expiresInSeconds > 31536000 {
		return SetupKeyAttempt{}, fmt.Errorf("%w: setup key expiry must be 86400..31536000 seconds", ErrInvalidConfig)
	}
	if len(autoGroups) == 0 {
		return SetupKeyAttempt{}, fmt.Errorf("%w: setup key must assign at least one approved group", ErrInvalidConfig)
	}
	groups := slices.Clone(autoGroups)
	for _, id := range groups {
		if !resourceID.MatchString(id) {
			return SetupKeyAttempt{}, fmt.Errorf("%w: invalid setup key group ID", ErrInvalidConfig)
		}
	}
	slices.Sort(groups)
	groups = slices.Compact(groups)
	label := sha256.Sum256([]byte(name))
	prefix := "mrsn-" + hex.EncodeToString(label[:16]) + "-"
	var nonce [16]byte
	rand.Read(nonce[:]) // crypto/rand.Read always fills the buffer in Go 1.26
	return SetupKeyAttempt{data: &setupKeyAttemptData{
		logicalName: name,
		prefix:      prefix,
		request: SetupKeyRequest{Name: prefix + hex.EncodeToString(nonce[:]), Type: "one-off",
			ExpiresIn: expiresInSeconds, AutoGroups: groups, UsageLimit: 1},
	}}, nil
}

// SetupKeyOutcomeUnknownError carries an exact inventory lookup name for a failed POST
// whose result could not be reconciled. Its chain also matches ErrSetupKeyCleanup.
type SetupKeyOutcomeUnknownError struct {
	attemptName string
	cause       error
}

func (e *SetupKeyOutcomeUnknownError) AttemptName() string { return e.attemptName }

func (e *SetupKeyOutcomeUnknownError) Error() string {
	return fmt.Sprintf("setup key POST outcome unknown for attempt %q: %v", e.attemptName, e.cause)
}

func (e *SetupKeyOutcomeUnknownError) Unwrap() error { return e.cause }

// CreateOneOffSetupKey prepares and submits a new single-use attempt. Callers that need
// to recover across a process crash must use PrepareOneOffSetupKey and persist its Name
// before passing the attempt to CreateOneOffSetupKeyAttempt.
func (c *Client) CreateOneOffSetupKey(ctx context.Context, name string, expiresInSeconds int, autoGroups []string) (SetupKey, error) {
	attempt, err := PrepareOneOffSetupKey(name, expiresInSeconds, autoGroups)
	if err != nil {
		return SetupKey{}, err
	}
	return c.CreateOneOffSetupKeyAttempt(ctx, attempt)
}

// CreateOneOffSetupKeyAttempt submits a prepared request at most once. It returns the
// plaintext key only on a validated success. Do not replay an unknown attempt; retain its
// Name for reconciliation instead.
func (c *Client) CreateOneOffSetupKeyAttempt(ctx context.Context, attempt SetupKeyAttempt) (SetupKey, error) {
	if attempt.data == nil {
		return SetupKey{}, fmt.Errorf("%w: a prepared setup key attempt is required", ErrInvalidConfig)
	}
	a := attempt.data
	keys, err := c.ListSetupKeys(ctx)
	if err != nil {
		return SetupKey{}, fmt.Errorf("cannot check setup key inventory before POST: %w", err)
	}
	for _, key := range keys {
		suffix, matches := strings.CutPrefix(key.Name, a.prefix)
		if key.Name == a.logicalName || (matches && validNonce(suffix)) {
			return SetupKey{}, ErrSetupKeyNameInUse
		}
	}
	if err := ctx.Err(); err != nil {
		return SetupKey{}, err
	}
	if !a.submitted.CompareAndSwap(false, true) {
		return SetupKey{}, fmt.Errorf("%w: setup key attempt was already submitted", ErrInvalidConfig)
	}

	var out struct {
		SetupKey
		Revoked             *bool `json:"revoked"`
		UsedTimes           *int  `json:"used_times"`
		Ephemeral           *bool `json:"ephemeral"`
		AllowExtraDNSLabels *bool `json:"allow_extra_dns_labels"`
	}
	if err := c.do(ctx, http.MethodPost, setupKeysPath, a.request, &out); err != nil {
		return SetupKey{}, c.rollbackSetupKey(ctx, attempt.Name(), "", err)
	}
	key := out.SetupKey
	var confirmedID SetupKeyID
	if resourceID.MatchString(string(key.ID)) && key.Name == attempt.Name() {
		id, err := c.setupKeyAttemptID(ctx, attempt.Name())
		if err != nil {
			return SetupKey{}, unknownSetupKeyOutcome(attempt.Name(), err)
		}
		if id != key.ID {
			return SetupKey{}, unknownSetupKeyOutcome(attempt.Name(), errors.New("response and inventory identify different keys"))
		}
		confirmedID = id
	}
	var problem string
	switch {
	case !resourceID.MatchString(string(key.ID)) || key.Name != a.request.Name:
		problem = "identity does not match the request"
	case !plainSetupKey.MatchString(key.Key):
		problem = "missing or invalid one-time secret"
	case key.Type != a.request.Type || key.UsageLimit != a.request.UsageLimit || !sameGroups(key.AutoGroups, a.request.AutoGroups):
		problem = "authorization scope does not match the request"
	case !isFalse(out.Ephemeral) || !isFalse(out.AllowExtraDNSLabels):
		problem = "peer options do not match the request"
	case !key.Valid || key.State != "valid" || !isFalse(out.Revoked) || out.UsedTimes == nil || *out.UsedTimes != 0:
		problem = "key was not reported as unused and valid"
	// GenerateSetupKey computes Expires just before UpdatedAt on the same server clock.
	case key.Expires.IsZero() || key.UpdatedAt.IsZero() || !key.Expires.After(key.UpdatedAt) || key.Expires.Sub(key.UpdatedAt) > time.Duration(a.request.ExpiresIn)*time.Second:
		problem = "key expiry is not bounded by the request"
	}
	if problem != "" {
		return SetupKey{}, c.rollbackSetupKey(ctx, attempt.Name(), confirmedID, errors.New("NetBird API POST setup-keys: "+problem))
	}
	return key, nil
}

func validNonce(s string) bool {
	if len(s) != 32 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

func isFalse(p *bool) bool { return p != nil && !*p }

func sameGroups(returned, requested []string) bool {
	groups := slices.Clone(returned)
	slices.Sort(groups)
	return slices.Equal(groups, requested)
}

// rollbackSetupKey requires an exact wire-name match and preserves any identity
// already confirmed by the response and inventory together.
func (c *Client) rollbackSetupKey(ctx context.Context, attemptName string, confirmedID SetupKeyID, cause error) error {
	rollbackCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), rollbackTimeout)
	defer cancel()
	id, err := c.setupKeyAttemptID(rollbackCtx, attemptName)
	if err != nil {
		return unknownSetupKeyOutcome(attemptName, cause, err)
	}
	if confirmedID != "" && id != confirmedID {
		return unknownSetupKeyOutcome(attemptName, cause, errors.New("attempt identity changed before cleanup"))
	}
	if err := c.DeleteSetupKey(rollbackCtx, id); err != nil {
		return unknownSetupKeyOutcome(attemptName, cause, fmt.Errorf("cannot confirm cleanup of the exact attempt: %w", err))
	}
	return fmt.Errorf("%w; confirmed setup key for attempt %q is absent after cleanup", cause, attemptName)
}

func unknownSetupKeyOutcome(attemptName string, causes ...error) error {
	return &SetupKeyOutcomeUnknownError{attemptName: attemptName, cause: errors.Join(ErrSetupKeyCleanup, errors.Join(causes...))}
}

func (c *Client) setupKeyAttemptID(ctx context.Context, attemptName string) (SetupKeyID, error) {
	keys, err := c.ListSetupKeys(ctx)
	if err != nil {
		return "", fmt.Errorf("cannot read setup key inventory: %w", err)
	}
	var id SetupKeyID
	for _, key := range keys {
		if key.Name != attemptName {
			continue
		}
		if id != "" {
			return "", errors.New("multiple exact attempt matches; none deleted")
		}
		id = key.ID
	}
	if id == "" {
		return "", errors.New("no exact attempt match visible yet; this does not prove non-commit")
	}
	return id, nil
}

// ListSetupKeys returns the inventory; the pinned server masks the Key field in listings.
func (c *Client) ListSetupKeys(ctx context.Context) ([]SetupKey, error) {
	var out []SetupKey
	if err := c.do(directRead(ctx), http.MethodGet, setupKeysPath, nil, &out); err != nil {
		return nil, err
	}
	seen := make(map[SetupKeyID]bool, len(out))
	for _, key := range out {
		if !resourceID.MatchString(string(key.ID)) || strings.TrimSpace(key.Name) == "" || seen[key.ID] {
			return nil, errors.New("NetBird API GET setup-keys returned an invalid or duplicate key identity")
		}
		seen[key.ID] = true
	}
	return out, nil
}

// DeleteSetupKey removes a setup key and succeeds only if the target is confirmed absent.
func (c *Client) DeleteSetupKey(ctx context.Context, id SetupKeyID) error {
	return c.deleteResource(ctx, "setup-keys", string(id), "setup key: "+strings.ToLower(string(id))+" not found")
}
