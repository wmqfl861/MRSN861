package enrollment

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
)

var (
	ErrNotFound            = errors.New("enrollment request not found")
	ErrConflict            = errors.New("enrollment request state conflict")
	ErrExpired             = errors.New("enrollment request expired")
	ErrFingerprintMismatch = errors.New("device key fingerprint mismatch")
	ErrInvalidToken        = errors.New("invalid enrollment token")
	ErrInvalidInput        = errors.New("invalid enrollment input")
)

type Status string

const (
	StatusPending  Status = "PENDING"
	StatusApproved Status = "APPROVED"
	StatusConsumed Status = "CONSUMED"
	StatusRejected Status = "REJECTED"
	StatusRevoked  Status = "REVOKED"
)

type Request struct {
	ID                   string     `json:"id"`
	Label                string     `json:"label"`
	Region               string     `json:"region"`
	OS                   string     `json:"os"`
	DeviceKeyFingerprint string     `json:"device_key_fingerprint"`
	RequestedRoles       []string   `json:"requested_roles"`
	ApprovedRoles        []string   `json:"approved_roles,omitempty"`
	Status               Status     `json:"status"`
	CreatedAt            time.Time  `json:"created_at"`
	ExpiresAt            time.Time  `json:"expires_at"`
	ApprovedAt           *time.Time `json:"approved_at,omitempty"`
	ConsumedAt           *time.Time `json:"consumed_at,omitempty"`
	RejectedAt           *time.Time `json:"rejected_at,omitempty"`
	RevokedAt            *time.Time `json:"revoked_at,omitempty"`
	DeviceID             string     `json:"device_id,omitempty"`
	SubstratePeerID      string     `json:"substrate_peer_id,omitempty"`
	TokenHash            [32]byte   `json:"-"`
}
type Input struct {
	Label, Region, OS string
	DevicePublicKey   []byte
	RequestedRoles    []string
	TTL               time.Duration
}
type Ticket struct {
	Request Request `json:"request"`
	Token   string  `json:"token"`
}

// CompareAndSwap must be atomic across processes in every production Store implementation.
type Store interface {
	Create(Request) error
	Get(string) (Request, error)
	CompareAndSwap(id string, expected Status, next Request) error
}
type Service struct{ store Store }

func NewService(store Store) (*Service, error) {
	if store == nil {
		return nil, fmt.Errorf("%w: store required", ErrInvalidInput)
	}
	return &Service{store: store}, nil
}
func (s *Service) Issue(in Input, now time.Time) (Ticket, error) {
	if strings.TrimSpace(in.Label) == "" || strings.TrimSpace(in.Region) == "" || strings.TrimSpace(in.OS) == "" || len(in.DevicePublicKey) < 32 {
		return Ticket{}, fmt.Errorf("%w: label, region, OS and public key (at least 32 bytes) required", ErrInvalidInput)
	}
	if in.TTL < time.Minute || in.TTL > 24*time.Hour {
		return Ticket{}, fmt.Errorf("%w: TTL must be 1 minute to 24 hours", ErrInvalidInput)
	}
	roles, err := normalizeRoles(in.RequestedRoles)
	if err != nil {
		return Ticket{}, err
	}
	peer := false
	for _, r := range roles {
		if r == "PEER" {
			peer = true
		}
	}
	if !peer {
		return Ticket{}, fmt.Errorf("%w: PEER role required", ErrInvalidInput)
	}
	id, err := newID()
	if err != nil {
		return Ticket{}, err
	}
	raw := make([]byte, 32)
	if _, err = rand.Read(raw); err != nil {
		return Ticket{}, err
	}
	token := hex.EncodeToString(raw)
	th := sha256.Sum256([]byte(token))
	kh := sha256.Sum256(in.DevicePublicKey)
	req := Request{ID: id, Label: strings.TrimSpace(in.Label), Region: strings.TrimSpace(in.Region), OS: strings.TrimSpace(in.OS), DeviceKeyFingerprint: hex.EncodeToString(kh[:]), RequestedRoles: roles, Status: StatusPending, CreatedAt: now.UTC(), ExpiresAt: now.Add(in.TTL).UTC(), TokenHash: th}
	if err = s.store.Create(req); err != nil {
		return Ticket{}, err
	}
	return Ticket{Request: clone(req), Token: token}, nil
}

// Approve grants only the mandatory PEER role by default. Additional privileged roles
// require an explicit ApproveWithRoles call by an authorized owner.
func (s *Service) Approve(id, fingerprint string, now time.Time) (Request, error) {
	return s.ApproveWithRoles(id, fingerprint, []string{"PEER"}, now)
}
func (s *Service) ApproveWithRoles(id, fingerprint string, approvedRoles []string, now time.Time) (Request, error) {
	r, e := s.store.Get(id)
	if e != nil {
		return Request{}, e
	}
	if r.Status != StatusPending {
		return Request{}, ErrConflict
	}
	if !now.Before(r.ExpiresAt) {
		return Request{}, ErrExpired
	}
	got := strings.ToLower(strings.TrimSpace(fingerprint))
	if len(got) != len(r.DeviceKeyFingerprint) || subtle.ConstantTimeCompare([]byte(got), []byte(r.DeviceKeyFingerprint)) != 1 {
		return Request{}, ErrFingerprintMismatch
	}
	roles, e := normalizeRoles(approvedRoles)
	if e != nil {
		return Request{}, e
	}
	requested := map[string]bool{}
	for _, role := range r.RequestedRoles {
		requested[role] = true
	}
	hasPeer := false
	for _, role := range roles {
		if !requested[role] {
			return Request{}, fmt.Errorf("%w: role %s was not requested", ErrInvalidInput, role)
		}
		if role == "PEER" {
			hasPeer = true
		}
	}
	if !hasPeer {
		return Request{}, fmt.Errorf("%w: PEER role approval is mandatory", ErrInvalidInput)
	}
	t := now.UTC()
	r.Status = StatusApproved
	r.ApprovedAt = &t
	r.ApprovedRoles = roles
	if e = s.store.CompareAndSwap(id, StatusPending, r); e != nil {
		return Request{}, e
	}
	return clone(r), nil
}
func (s *Service) Reject(id string, now time.Time) (Request, error) {
	r, e := s.store.Get(id)
	if e != nil {
		return Request{}, e
	}
	if r.Status != StatusPending {
		return Request{}, ErrConflict
	}
	t := now.UTC()
	r.Status = StatusRejected
	r.RejectedAt = &t
	if e = s.store.CompareAndSwap(id, StatusPending, r); e != nil {
		return Request{}, e
	}
	return clone(r), nil
}
func (s *Service) Consume(id, token, deviceID, peerID string, devicePublicKey []byte, now time.Time) (Request, error) {
	if strings.TrimSpace(token) == "" || strings.TrimSpace(deviceID) == "" || strings.TrimSpace(peerID) == "" || len(devicePublicKey) < 32 {
		return Request{}, ErrInvalidInput
	}
	r, e := s.store.Get(id)
	if e != nil {
		return Request{}, e
	}
	if r.Status != StatusApproved {
		return Request{}, ErrConflict
	}
	if !now.Before(r.ExpiresAt) {
		return Request{}, ErrExpired
	}
	got := sha256.Sum256([]byte(token))
	if subtle.ConstantTimeCompare(got[:], r.TokenHash[:]) != 1 {
		return Request{}, ErrInvalidToken
	}
	keyHash := sha256.Sum256(devicePublicKey)
	fingerprint := []byte(hex.EncodeToString(keyHash[:]))
	if subtle.ConstantTimeCompare(fingerprint, []byte(r.DeviceKeyFingerprint)) != 1 {
		return Request{}, ErrFingerprintMismatch
	}
	t := now.UTC()
	r.Status = StatusConsumed
	r.ConsumedAt = &t
	r.DeviceID = strings.TrimSpace(deviceID)
	r.SubstratePeerID = strings.TrimSpace(peerID)
	if e = s.store.CompareAndSwap(id, StatusApproved, r); e != nil {
		return Request{}, e
	}
	return clone(r), nil
}
func (s *Service) Revoke(id string, now time.Time) (Request, error) {
	r, e := s.store.Get(id)
	if e != nil {
		return Request{}, e
	}
	if r.Status != StatusApproved && r.Status != StatusConsumed {
		return Request{}, ErrConflict
	}
	expected := r.Status
	t := now.UTC()
	r.Status = StatusRevoked
	r.RevokedAt = &t
	if e = s.store.CompareAndSwap(id, expected, r); e != nil {
		return Request{}, e
	}
	return clone(r), nil
}
func normalizeRoles(roles []string) ([]string, error) {
	allowed := map[string]bool{"PEER": true, "RELAY": true, "EGRESS": true, "ROUTING_PEER": true}
	seen := map[string]bool{}
	out := make([]string, 0, len(roles))
	for _, r := range roles {
		r = strings.ToUpper(strings.TrimSpace(r))
		if !allowed[r] || seen[r] {
			return nil, fmt.Errorf("%w: invalid or duplicate role %q", ErrInvalidInput, r)
		}
		seen[r] = true
		out = append(out, r)
	}
	return out, nil
}
func newID() (string, error) {
	b := make([]byte, 16)
	if _, e := rand.Read(b); e != nil {
		return "", e
	}
	b[6] = (b[6] & 15) | 64
	b[8] = (b[8] & 63) | 128
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x", b[:4], b[4:6], b[6:8], b[8:10], b[10:]), nil
}
func clone(r Request) Request {
	r.RequestedRoles = append([]string(nil), r.RequestedRoles...)
	r.ApprovedRoles = append([]string(nil), r.ApprovedRoles...)
	if r.ApprovedAt != nil {
		v := *r.ApprovedAt
		r.ApprovedAt = &v
	}
	if r.ConsumedAt != nil {
		v := *r.ConsumedAt
		r.ConsumedAt = &v
	}
	if r.RejectedAt != nil {
		v := *r.RejectedAt
		r.RejectedAt = &v
	}
	if r.RevokedAt != nil {
		v := *r.RevokedAt
		r.RevokedAt = &v
	}
	return r
}

// MemoryStore is test/prototype only. Production needs durable transactional CAS.
type MemoryStore struct {
	mu   sync.Mutex
	rows map[string]Request
}

func NewMemoryStore() *MemoryStore { return &MemoryStore{rows: map[string]Request{}} }
func (m *MemoryStore) Create(r Request) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.rows[r.ID]; ok {
		return ErrConflict
	}
	m.rows[r.ID] = clone(r)
	return nil
}
func (m *MemoryStore) Get(id string) (Request, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	r, ok := m.rows[id]
	if !ok {
		return Request{}, ErrNotFound
	}
	return clone(r), nil
}
func (m *MemoryStore) CompareAndSwap(id string, expected Status, next Request) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	r, ok := m.rows[id]
	if !ok {
		return ErrNotFound
	}
	if r.Status != expected {
		return ErrConflict
	}
	if next.ID != id {
		return ErrInvalidInput
	}
	m.rows[id] = clone(next)
	return nil
}
