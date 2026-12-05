package enrollment

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"filippo.io/edwards25519"
)

var (
	ErrNotFound            = errors.New("enrollment request not found")
	ErrConflict            = errors.New("enrollment request state conflict")
	ErrExpired             = errors.New("enrollment request expired")
	ErrFingerprintMismatch = errors.New("device key fingerprint mismatch")
	ErrInvalidToken        = errors.New("invalid enrollment token")
	ErrInvalidSignature    = errors.New("invalid enrollment signature")
	ErrInvalidInput        = errors.New("invalid enrollment input")
	ErrCleanupFailed       = errors.New("substrate cleanup failed")
	// ErrSetupKeyBindingUnknown means a bind could not be verified. The caller must
	// reconcile that key ID, not delete it as a losing candidate or proceed with it.
	ErrSetupKeyBindingUnknown = errors.New("setup key binding outcome could not be verified")
)

type Status string

// Lifecycle: PENDING -> APPROVED -> PROVISIONING -> ACTIVE, plus the terminal states
// REJECTED, EXPIRED and REVOKED.
const (
	StatusPending      Status = "PENDING"
	StatusApproved     Status = "APPROVED"
	StatusProvisioning Status = "PROVISIONING"
	StatusActive       Status = "ACTIVE"
	StatusRejected     Status = "REJECTED"
	StatusExpired      Status = "EXPIRED"
	StatusRevoked      Status = "REVOKED"

	// StatusLegacyReconciliation preserves historical references, not authorization
	// or trusted substrate IDs. No automated enrollment operation acts on it.
	StatusLegacyReconciliation Status = "LEGACY_RECONCILIATION"
)

type Request struct {
	ID                   string                      `json:"id"`
	DeviceID             string                      `json:"device_id"`
	Label                string                      `json:"label"`
	Region               string                      `json:"region"`
	OS                   string                      `json:"os"`
	DevicePublicKey      [ed25519.PublicKeySize]byte `json:"device_public_key"`
	DeviceKeyFingerprint string                      `json:"device_key_fingerprint"`
	RequestedRoles       []string                    `json:"requested_roles"`
	ApprovedRoles        []string                    `json:"approved_roles,omitempty"`
	Status               Status                      `json:"status"`
	CreatedAt            time.Time                   `json:"created_at"`
	ExpiresAt            time.Time                   `json:"expires_at"`
	ApprovedAt           *time.Time                  `json:"approved_at,omitempty"`
	ApprovedBy           string                      `json:"approved_by,omitempty"`
	ConsumedAt           *time.Time                  `json:"consumed_at,omitempty"`
	ActivatedAt          *time.Time                  `json:"activated_at,omitempty"`
	RejectedAt           *time.Time                  `json:"rejected_at,omitempty"`
	RejectedBy           string                      `json:"rejected_by,omitempty"`
	RevokedAt            *time.Time                  `json:"revoked_at,omitempty"`
	RevokedBy            string                      `json:"revoked_by,omitempty"`
	SubstrateSetupKeyID  string                      `json:"substrate_setup_key_id,omitempty"`
	SubstratePeerID      string                      `json:"substrate_peer_id,omitempty"`
	SubstrateCleanedAt   *time.Time                  `json:"substrate_cleaned_at,omitempty"`
	TokenHash            [32]byte                    `json:"-"`
}
type Input struct {
	DeviceID, Label, Region, OS string
	DevicePublicKey             []byte
	RequestedRoles              []string
	TTL                         time.Duration
}
type Ticket struct {
	Request Request `json:"request"`
	Token   string  `json:"token"`
}

// Store persists enrollment requests. Create, CompareAndSwap and BindSetupKey must be
// atomic across processes in every production implementation.
type Store interface {
	Create(Request) error
	// Get reads authoritative state, including any binding preserved by CompareAndSwap.
	Get(string) (Request, error)
	CompareAndSwap(id string, expected Status, next Request) error
	// BindSetupKey records keyID on the request in status expected that has no setup key
	// yet. The first key recorded wins, the same key again is a no-op even after a status
	// change, and CompareAndSwap never changes a binding. ErrConflict means the store
	// confirmed that this key lost the conditional bind; read or write failures must not
	// be reported as a conflict.
	BindSetupKey(id string, expected Status, keyID string) error
}

// Lister is a store that also lists every request: the oldest first, two created at the same
// instant by ID, each the authoritative state as Get reads it. It is kept apart from Store: the
// lifecycle of a request never needs it, so a store used only for the lifecycle does not have
// to have it.
//
// The requests are one state of the store, and a row that Get refuses is an error and never a
// request left out. On a database, List is ReadCurrent: it refuses a database that is not one
// Init leaves alone, so there is no listing of a store that skips what the reader checks. A
// reader that uses requests as evidence hands them to reconcile.Check from ReadCurrent or from
// here, and from nowhere else: Check takes a slice and cannot see where it came from.
type Lister interface {
	Store

	List() ([]Request, error)
}

var (
	_ Lister = (*MemoryStore)(nil)
	_ Lister = (*SQLiteStore)(nil)
)

// Cleaner removes the substrate resources that the orchestrator created while provisioning
// a request. It runs after the request has reached a terminal state, it may run more than
// once and concurrently for the same request, so it must be idempotent, and it has to
// bound the duration of its own calls.
type Cleaner interface {
	Cleanup(Request) error
}

type Option func(*Service)

// WithCleaner sets the hook that removes substrate resources when a request ends.
func WithCleaner(c Cleaner) Option { return func(s *Service) { s.cleaner = c } }

type Service struct {
	store   Store
	cleaner Cleaner
}

func NewService(store Store, opts ...Option) (*Service, error) {
	if store == nil {
		return nil, fmt.Errorf("%w: store required", ErrInvalidInput)
	}
	s := &Service{store: store}
	for _, opt := range opts {
		opt(s)
	}
	return s, nil
}

// idPattern is the charset accepted for identifiers that come from a device or from the
// substrate: they end up in owner-facing lists, audit records and substrate URLs.
var idPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)

var inverseCofactor = func() *edwards25519.Scalar {
	eight := [32]byte{8}
	cofactor, err := edwards25519.NewScalar().SetCanonicalBytes(eight[:])
	if err != nil {
		panic("invalid Ed25519 cofactor")
	}
	return edwards25519.NewScalar().Invert(cofactor)
}()

func validDevicePublicKey(key []byte) bool {
	// SetBytes accepts non-canonical encodings, so require its canonical round trip.
	point, err := new(edwards25519.Point).SetBytes(key)
	if err != nil || !bytes.Equal(key, point.Bytes()) {
		return false
	}
	// Multiplying by the cofactor removes the small-order component. Undoing
	// it in the prime-order subgroup must recover this exact nonidentity point.
	cleared := new(edwards25519.Point).MultByCofactor(point)
	return cleared.Equal(edwards25519.NewIdentityPoint()) != 1 &&
		new(edwards25519.Point).ScalarMult(inverseCofactor, cleared).Equal(point) == 1
}

func validEnrollmentTTL(d time.Duration) bool {
	return d >= time.Minute && d <= 24*time.Hour
}

// requireNow refuses the one time that is no time. The service records the time its caller
// hands it, and a reader takes a stored time as evidence only when it is set; handed the zero
// time, the service would write a record that no reader takes.
func requireNow(now time.Time) error {
	if now.IsZero() {
		return fmt.Errorf("%w: the current time is required, and the zero time is not one", ErrInvalidInput)
	}
	return nil
}

func (s *Service) Issue(in Input, now time.Time) (Ticket, error) {
	if err := requireNow(now); err != nil {
		return Ticket{}, err
	}
	if !idPattern.MatchString(in.DeviceID) {
		return Ticket{}, fmt.Errorf("%w: device ID must match %s", ErrInvalidInput, idPattern)
	}
	if strings.TrimSpace(in.Label) == "" || strings.TrimSpace(in.Region) == "" || strings.TrimSpace(in.OS) == "" {
		return Ticket{}, fmt.Errorf("%w: label, region and OS required", ErrInvalidInput)
	}
	var key [ed25519.PublicKeySize]byte
	if len(in.DevicePublicKey) != len(key) {
		return Ticket{}, fmt.Errorf("%w: 32-byte Ed25519 public key required", ErrInvalidInput)
	}
	copy(key[:], in.DevicePublicKey)
	if !validDevicePublicKey(key[:]) {
		return Ticket{}, fmt.Errorf("%w: invalid Ed25519 device public key", ErrInvalidInput)
	}
	if !validEnrollmentTTL(in.TTL) {
		return Ticket{}, fmt.Errorf("%w: TTL must be 1 minute to 24 hours", ErrInvalidInput)
	}
	roles, err := normalizeRoles(in.RequestedRoles)
	if err != nil {
		return Ticket{}, err
	}
	if !slices.Contains(roles, "PEER") {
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
	kh := sha256.Sum256(key[:])
	req := Request{ID: id, DeviceID: in.DeviceID, Label: strings.TrimSpace(in.Label), Region: strings.TrimSpace(in.Region), OS: strings.TrimSpace(in.OS), DevicePublicKey: key, DeviceKeyFingerprint: hex.EncodeToString(kh[:]), RequestedRoles: roles, Status: StatusPending, CreatedAt: now.UTC(), ExpiresAt: now.Add(in.TTL).UTC(), TokenHash: sha256.Sum256([]byte(token))}
	if err = s.store.Create(req); err != nil {
		return Ticket{}, err
	}
	return Ticket{Request: clone(req), Token: token}, nil
}

// ConsumeMessage returns the bytes a joining device signs to prove that it holds the
// private key bound to its request. The token hash ties the signature to this request's
// one-time token, which Consume redeems exactly once.
//
// The message is the same for every attempt on a request, so a captured (token, signature)
// pair can be replayed until the first successful Consume; a fresh server nonce per attempt
// would close that window.
func ConsumeMessage(requestID, token string) []byte {
	sum := sha256.Sum256([]byte(token))
	return []byte("mrsn-enroll-v1\x00" + requestID + "\x00" + hex.EncodeToString(sum[:]))
}

// Approve grants only the mandatory PEER role by default. Additional privileged roles
// require an explicit ApproveWithRoles call by an authorized owner.
func (s *Service) Approve(id, fingerprint, actor string, now time.Time) (Request, error) {
	return s.ApproveWithRoles(id, fingerprint, actor, []string{"PEER"}, now)
}
func (s *Service) ApproveWithRoles(id, fingerprint, actor string, approvedRoles []string, now time.Time) (Request, error) {
	actor, err := actorID(actor)
	if err != nil {
		return Request{}, err
	}
	if err := requireNow(now); err != nil {
		return Request{}, err
	}
	roles, err := normalizeRoles(approvedRoles)
	if err != nil {
		return Request{}, err
	}
	if !slices.Contains(roles, "PEER") {
		return Request{}, fmt.Errorf("%w: PEER role approval is mandatory", ErrInvalidInput)
	}
	r, err := s.store.Get(id)
	if err != nil {
		return Request{}, err
	}
	if err = s.expireIfDue(r, now); err != nil {
		return Request{}, err
	}
	if r.Status == StatusExpired {
		return Request{}, ErrExpired
	}
	if r.Status != StatusPending && r.Status != StatusApproved {
		return Request{}, ErrConflict
	}
	got := strings.ToLower(strings.TrimSpace(fingerprint))
	if len(got) != len(r.DeviceKeyFingerprint) || subtle.ConstantTimeCompare([]byte(got), []byte(r.DeviceKeyFingerprint)) != 1 {
		return Request{}, ErrFingerprintMismatch
	}
	for _, role := range roles {
		if !slices.Contains(r.RequestedRoles, role) {
			return Request{}, fmt.Errorf("%w: role %s was not requested", ErrInvalidInput, role)
		}
	}
	approved := func(cur Request) bool { return cur.Status == StatusApproved && sameRoles(cur.ApprovedRoles, roles) }
	if approved(r) {
		return r, nil // a repeated approval keeps the first approver and time on record
	}
	t := now.UTC()
	r.Status = StatusApproved
	r.ApprovedAt, r.ApprovedBy, r.ApprovedRoles = &t, actor, roles
	return s.apply(id, StatusPending, r, approved)
}

func (s *Service) Reject(id, actor string, now time.Time) (Request, error) {
	actor, err := actorID(actor)
	if err != nil {
		return Request{}, err
	}
	if err := requireNow(now); err != nil {
		return Request{}, err
	}
	r, err := s.store.Get(id)
	if err != nil {
		return Request{}, err
	}
	rejected := func(cur Request) bool { return cur.Status == StatusRejected }
	if !rejected(r) {
		if r.Status != StatusPending {
			return Request{}, ErrConflict
		}
		t := now.UTC()
		r.Status = StatusRejected
		r.RejectedAt, r.RejectedBy = &t, actor
		notYetCleaned(&r)
		if r, err = s.apply(id, StatusPending, r, rejected); err != nil {
			return Request{}, err
		}
	}
	return s.cleanup(r, now)
}

// Consume redeems the one-time token. The caller must prove that it holds the private
// key bound to the request: the token alone, or the token plus the public key, is not enough.
func (s *Service) Consume(id, token string, signature []byte, now time.Time) (Request, error) {
	if token == "" {
		return Request{}, fmt.Errorf("%w: token required", ErrInvalidInput)
	}
	if err := requireNow(now); err != nil {
		return Request{}, err
	}
	r, err := s.store.Get(id)
	if err != nil {
		return Request{}, err
	}
	if err = s.expireIfDue(r, now); err != nil {
		return Request{}, err
	}
	if r.Status == StatusExpired {
		return Request{}, ErrExpired
	}
	if r.Status != StatusApproved {
		return Request{}, ErrConflict
	}
	got := sha256.Sum256([]byte(token))
	if subtle.ConstantTimeCompare(got[:], r.TokenHash[:]) != 1 {
		return Request{}, ErrInvalidToken
	}
	key := r.DevicePublicKey[:]
	if !validDevicePublicKey(key) {
		return Request{}, fmt.Errorf("%w: invalid stored Ed25519 device public key", ErrInvalidInput)
	}
	fingerprint := sha256.Sum256(key)
	if subtle.ConstantTimeCompare([]byte(hex.EncodeToString(fingerprint[:])), []byte(r.DeviceKeyFingerprint)) != 1 {
		return Request{}, ErrFingerprintMismatch
	}
	if !ed25519.Verify(ed25519.PublicKey(key), ConsumeMessage(id, token), signature) {
		return Request{}, ErrInvalidSignature
	}
	t := now.UTC()
	r.Status = StatusProvisioning
	r.ConsumedAt = &t
	if err = s.store.CompareAndSwap(id, StatusApproved, r); err != nil {
		return Request{}, err
	}
	return clone(r), nil
}

// SetSetupKey records the setup key so cleanup can find it. Only ErrConflict from the
// conditional bind confirms that the candidate lost. On ErrSetupKeyBindingUnknown,
// retain the candidate ID for reconciliation and retry with that same ID. On success,
// the returned record can already be beyond PROVISIONING; do not proceed in that case.
func (s *Service) SetSetupKey(id, keyID string) (Request, error) {
	if !idPattern.MatchString(keyID) {
		return Request{}, fmt.Errorf("%w: invalid substrate setup key ID", ErrInvalidInput)
	}
	if err := s.store.BindSetupKey(id, StatusProvisioning, keyID); err != nil {
		if errors.Is(err, ErrConflict) || errors.Is(err, ErrNotFound) {
			return Request{}, err
		}
		return Request{}, fmt.Errorf("%w: bind setup key: %w", ErrSetupKeyBindingUnknown, err)
	}
	r, err := s.store.Get(id)
	if err != nil {
		// A read error must never look like a losing write, even if it uses the same sentinel.
		if errors.Is(err, ErrConflict) || errors.Is(err, ErrNotFound) {
			return Request{}, fmt.Errorf("%w: read after bind: %v", ErrSetupKeyBindingUnknown, err)
		}
		return Request{}, fmt.Errorf("%w: read after bind: %w", ErrSetupKeyBindingUnknown, err)
	}
	if r.ID != id || r.SubstrateSetupKeyID != keyID {
		return Request{}, fmt.Errorf("%w: stored binding does not match the successful write", ErrSetupKeyBindingUnknown)
	}
	switch r.Status {
	case StatusProvisioning, StatusActive, StatusRevoked:
		return r, nil
	case StatusLegacyReconciliation:
		return Request{}, fmt.Errorf("%w: legacy request requires owner-assisted reconciliation", ErrSetupKeyBindingUnknown)
	default:
		return Request{}, fmt.Errorf("%w: unexpected state for a recorded binding", ErrSetupKeyBindingUnknown)
	}
}

// MarkActive commits the observed peer only after the orchestrator verifies key removal
// and the approved peer effects. The orchestrator supplies the peer ID, never the device.
func (s *Service) MarkActive(id, peerID string, now time.Time) (Request, error) {
	if !idPattern.MatchString(peerID) {
		return Request{}, fmt.Errorf("%w: invalid substrate peer ID", ErrInvalidInput)
	}
	if err := requireNow(now); err != nil {
		return Request{}, err
	}
	r, err := s.store.Get(id)
	if err != nil {
		return Request{}, err
	}
	boundKeyID := r.SubstrateSetupKeyID
	if !idPattern.MatchString(boundKeyID) {
		return Request{}, ErrConflict
	}
	active := func(cur Request) bool {
		return cur.Status == StatusActive && cur.SubstratePeerID == peerID && cur.SubstrateSetupKeyID == boundKeyID
	}
	if !active(r) {
		if r.Status != StatusProvisioning {
			return Request{}, ErrConflict
		}
		t := now.UTC()
		r.Status = StatusActive
		r.SubstratePeerID, r.ActivatedAt = peerID, &t
		if r, err = s.apply(id, StatusProvisioning, r, active); err != nil {
			return Request{}, err
		}
	}
	return r, nil
}

// Expire moves a PENDING or APPROVED request that has passed its deadline to EXPIRED.
// Approve and Consume apply the same transition themselves, so a request nobody sweeps
// still cannot stay unfinished once it is touched.
func (s *Service) Expire(id string, now time.Time) (Request, error) {
	if err := requireNow(now); err != nil {
		return Request{}, err
	}
	r, err := s.store.Get(id)
	if err != nil {
		return Request{}, err
	}
	return s.expire(r, now)
}
func (s *Service) expire(r Request, now time.Time) (Request, error) {
	expired := func(cur Request) bool { return cur.Status == StatusExpired }
	if !expired(r) {
		if !due(r, now) {
			return Request{}, ErrConflict
		}
		from := r.Status
		r.Status = StatusExpired
		notYetCleaned(&r)
		var err error
		if r, err = s.apply(r.ID, from, r, expired); err != nil {
			return Request{}, err
		}
	}
	return s.cleanup(r, now)
}
func (s *Service) expireIfDue(r Request, now time.Time) error {
	if !due(r, now) {
		return nil
	}
	_, err := s.expire(r, now)
	if errors.Is(err, ErrCleanupFailed) {
		return fmt.Errorf("%w: %w", ErrExpired, err) // the request did expire; only its cleanup failed
	}
	if err != nil {
		return err
	}
	return ErrExpired
}

// due reports whether an unfinished request has passed its deadline.
func due(r Request, now time.Time) bool {
	return (r.Status == StatusPending || r.Status == StatusApproved) && !now.Before(r.ExpiresAt)
}

// Revoke withdraws an approval and removes the request's substrate resources.
func (s *Service) Revoke(id, actor string, now time.Time) (Request, error) {
	actor, err := actorID(actor)
	if err != nil {
		return Request{}, err
	}
	if err := requireNow(now); err != nil {
		return Request{}, err
	}
	r, err := s.store.Get(id)
	if err != nil {
		return Request{}, err
	}
	revoked := func(cur Request) bool { return cur.Status == StatusRevoked }
	if !revoked(r) {
		if r.Status != StatusApproved && r.Status != StatusProvisioning && r.Status != StatusActive {
			return Request{}, ErrConflict
		}
		from := r.Status
		t := now.UTC()
		r.Status = StatusRevoked
		r.RevokedAt, r.RevokedBy = &t, actor
		notYetCleaned(&r)
		if r, err = s.apply(id, from, r, revoked); err != nil {
			return Request{}, err
		}
	}
	return s.cleanup(r, now)
}

// notYetCleaned drops a cleanup time from a request that is about to end. A request that has
// not ended has never been cleaned up. A time a damaged row carried would make the cleanup that
// follows the transition return at once, and leave the substrate resources in place.
func notYetCleaned(r *Request) { r.SubstrateCleanedAt = nil }

// Cleanup runs the substrate cleanup for a REJECTED, EXPIRED or REVOKED request again and
// records when it last succeeded.
func (s *Service) Cleanup(id string, now time.Time) (Request, error) {
	if err := requireNow(now); err != nil {
		return Request{}, err
	}
	r, err := s.store.Get(id)
	if err != nil {
		return Request{}, err
	}
	if r.Status != StatusRejected && r.Status != StatusExpired && r.Status != StatusRevoked {
		return Request{}, ErrConflict
	}
	if s.cleaner == nil {
		return Request{}, fmt.Errorf("%w: no substrate cleaner is configured", ErrCleanupFailed)
	}
	return s.runCleaner(r, now)
}

// cleanup runs the cleaner for a terminal request unless an earlier run already succeeded,
// so repeating a transition retries a cleanup that failed. Without a cleaner it fails only
// when the request references substrate resources: that is the case in which silence
// would leave a live setup key or peer behind.
func (s *Service) cleanup(r Request, now time.Time) (Request, error) {
	if r.SubstrateCleanedAt != nil {
		return r, nil
	}
	if s.cleaner == nil {
		if r.SubstrateSetupKeyID == "" && r.SubstratePeerID == "" {
			return r, nil
		}
		return Request{}, fmt.Errorf("%w: request %s is %s but no substrate cleaner is configured", ErrCleanupFailed, r.ID, r.Status)
	}
	return s.runCleaner(r, now)
}

func (s *Service) runCleaner(r Request, now time.Time) (Request, error) {
	if err := s.cleaner.Cleanup(clone(r)); err != nil {
		return Request{}, fmt.Errorf("%w: request %s is %s: %v", ErrCleanupFailed, r.ID, r.Status, err)
	}
	t := now.UTC()
	r.SubstrateCleanedAt = &t
	// If recording the success fails, the caller sees an error and the next retry simply
	// runs the idempotent cleaner again.
	if err := s.store.CompareAndSwap(r.ID, r.Status, r); err != nil {
		return Request{}, err
	}
	return clone(r), nil
}

// apply commits next from the status it was read in. A repeat that lost a race to the
// same transition gets the stored request instead of ErrConflict; done tells whether a
// stored request already reflects the transition. Consume must not use apply: only one
// caller may ever redeem the token.
func (s *Service) apply(id string, from Status, next Request, done func(Request) bool) (Request, error) {
	err := s.store.CompareAndSwap(id, from, next)
	if err == nil {
		// A first setup-key bind can win between Revoke's initial read and its CAS
		// without changing status. After the terminal CAS no first bind can succeed,
		// so only the stored row is safe to use for deciding what to clean up.
		if from == StatusProvisioning && next.Status == StatusRevoked {
			cur, readErr := s.store.Get(id)
			if readErr != nil {
				return Request{}, fmt.Errorf("read revoked request before cleanup: %w", readErr)
			}
			if !done(cur) {
				return Request{}, fmt.Errorf("%w: expected a revoked request before cleanup", ErrConflict)
			}
			return cur, nil
		}
		return clone(next), nil
	}
	if cur, getErr := s.store.Get(id); getErr == nil && done(cur) {
		return cur, nil
	}
	return Request{}, err
}

func actorID(actor string) (string, error) {
	actor = strings.TrimSpace(actor)
	if actor == "" {
		return "", fmt.Errorf("%w: actor required", ErrInvalidInput)
	}
	return actor, nil
}
func sameRoles(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for _, role := range b {
		if !slices.Contains(a, role) {
			return false
		}
	}
	return true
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

// InvalidRecord is the refusal of a stored request that is not one the lifecycle could have
// written. It says which request it is about and what is wrong with it, apart from the text, so
// that a reader can show the reason next to the request. It is an ErrInvalidInput.
type InvalidRecord struct {
	Request string
	Device  string
	Reason  string
}

func (e *InvalidRecord) Error() string {
	return fmt.Sprintf("%s: request %s of device %s: %s", ErrInvalidInput, strconv.Quote(e.Request), strconv.Quote(e.Device), e.Reason)
}

func (e *InvalidRecord) Unwrap() error { return ErrInvalidInput }

// ValidRecord reports whether r is a record the lifecycle could have written. It is for a
// reader that uses stored requests as evidence, and must not be answered by a record nobody
// wrote through the service. It reads nothing and changes nothing.
//
// A status nothing knows is refused. A request that ended, or that the migration put in
// quarantine, is judged by its status alone: it authorizes nothing, and the migration keeps such
// records as it finds them. A request that is pending, approved, provisioning or active has to
// carry the device, the key and the roles the issue bound it to, and no evidence beyond what
// its status has reached: an approval has an approver, roles that were all requested, and a
// time before the deadline; a redemption has a time before the deadline; an activation has a
// time, a bound setup key and a committed peer; the request was issued at a time. Nothing that
// ends a request, or that cleans up after it, has touched it: no rejection, no revocation and
// no cleanup time.
//
// What is refused on a live record is what the service never writes, and the migration ends a
// record for. One thing is held against none: the actor of a transition the request never
// reached, when no time says the transition happened. It is inert, and the migration keeps such
// a row, which the service then takes on, to ACTIVE among the rest, with the actor on it.
//
// A time counts only when it is set. The service refuses the zero time, so no record it writes
// carries one. A live record that carries one was written through a caller that handed the
// service no time before it refused: the reader names it, and the request can be ended through
// the service, after which the reader takes the store again.
//
// The times of two transitions are not compared with each other. The service takes each from
// its caller and holds it to the deadline alone, so a service on two hosts, or one whose clock
// stepped back, can leave an approval stored as earlier than the issue, or a redemption
// earlier than the approval. That is a record the lifecycle wrote.
func ValidRecord(r Request) error {
	invalid := func(what string) error {
		return &InvalidRecord{Request: r.ID, Device: r.DeviceID, Reason: what}
	}
	switch r.Status {
	case StatusRejected, StatusExpired, StatusRevoked, StatusLegacyReconciliation:
		return nil
	case StatusPending, StatusApproved, StatusProvisioning, StatusActive:
	default:
		return invalid("unknown status " + strconv.Quote(string(r.Status)))
	}
	if strings.TrimSpace(r.ID) == "" {
		return invalid("request ID is blank")
	}
	if !idPattern.MatchString(r.DeviceID) {
		return invalid("device ID " + strconv.Quote(r.DeviceID) + " does not match " + idPattern.String())
	}
	if !validDevicePublicKey(r.DevicePublicKey[:]) || r.DeviceKeyFingerprint != fmt.Sprintf("%x", sha256.Sum256(r.DevicePublicKey[:])) {
		return invalid("device key or fingerprint is not the one the issue bound")
	}
	if !validStoredRoles(r.RequestedRoles) {
		return invalid("requested roles are not the ones the issue records")
	}
	if r.CreatedAt.IsZero() {
		return invalid("request is issued at no time")
	}
	if !validEnrollmentTTL(r.ExpiresAt.Sub(r.CreatedAt)) {
		return invalid("lifetime is not one the issue allows")
	}
	ended := r.RejectedAt != nil || r.RevokedAt != nil || r.SubstrateCleanedAt != nil
	approval := approvalEvidence(r)
	redeemed := beforeDeadline(r.ConsumedAt, r.ExpiresAt)
	switch r.Status {
	case StatusPending:
		if ended || r.ApprovedAt != nil || r.ApprovedBy != "" || len(r.ApprovedRoles) != 0 || r.ConsumedAt != nil || r.ActivatedAt != nil ||
			r.SubstrateSetupKeyID != "" || r.SubstratePeerID != "" {
			return invalid("PENDING request carries evidence of a transition it has not reached")
		}
	case StatusApproved:
		if !approval {
			return invalid("approval is not evidence the service records")
		}
		if ended || r.ConsumedAt != nil || r.ActivatedAt != nil || r.SubstrateSetupKeyID != "" || r.SubstratePeerID != "" {
			return invalid("APPROVED request carries evidence of a transition it has not reached")
		}
	case StatusProvisioning:
		if !approval {
			return invalid("approval is not evidence the service records")
		}
		if !redeemed {
			return invalid("redemption is not evidence the service records")
		}
		if ended || r.ActivatedAt != nil || r.SubstratePeerID != "" {
			return invalid("PROVISIONING request carries evidence of a transition it has not reached")
		}
		if r.SubstrateSetupKeyID != "" && !idPattern.MatchString(r.SubstrateSetupKeyID) {
			return invalid("PROVISIONING request carries a setup key the service never bound")
		}
	case StatusActive:
		if !approval {
			return invalid("approval is not evidence the service records")
		}
		if !redeemed {
			return invalid("redemption is not evidence the service records")
		}
		if r.ActivatedAt == nil || r.ActivatedAt.IsZero() || !idPattern.MatchString(r.SubstrateSetupKeyID) || !idPattern.MatchString(r.SubstratePeerID) {
			return invalid("activation is not evidence the service records")
		}
		if ended {
			return invalid("ACTIVE request carries evidence of a transition that ends it")
		}
	}
	return nil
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
	for _, t := range []**time.Time{&r.ApprovedAt, &r.ConsumedAt, &r.ActivatedAt, &r.RejectedAt, &r.RevokedAt, &r.SubstrateCleanedAt} {
		if *t != nil {
			v := **t
			*t = &v
		}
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
func (m *MemoryStore) List() ([]Request, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]Request, 0, len(m.rows))
	for _, r := range m.rows {
		out = append(out, clone(r))
	}
	slices.SortFunc(out, func(a, b Request) int {
		if c := a.CreatedAt.Compare(b.CreatedAt); c != 0 {
			return c
		}
		return strings.Compare(a.ID, b.ID)
	})
	return out, nil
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
	next.SubstrateSetupKeyID = r.SubstrateSetupKeyID // only BindSetupKey changes it
	m.rows[id] = clone(next)
	return nil
}
func (m *MemoryStore) BindSetupKey(id string, expected Status, keyID string) error {
	if keyID == "" {
		return ErrInvalidInput
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	r, ok := m.rows[id]
	if !ok {
		return ErrNotFound
	}
	if r.SubstrateSetupKeyID == keyID {
		return nil
	}
	if r.SubstrateSetupKeyID != "" || r.Status != expected {
		return ErrConflict
	}
	r.SubstrateSetupKeyID = keyID
	m.rows[id] = r
	return nil
}
