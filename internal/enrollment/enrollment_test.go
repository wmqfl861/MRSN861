package enrollment

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"filippo.io/edwards25519"
)

const (
	owner  = "owner-passkey-1"
	device = "6f1c0d3e-1111-4a62-9d8e-0b1f2c3d4e5f"
)

func testNow() time.Time { return time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC) }

// testKey is the device key pair shared by every test; the seed is fixed so results are deterministic.
func testKey() (ed25519.PublicKey, ed25519.PrivateKey) {
	priv := ed25519.NewKeyFromSeed([]byte("0123456789abcdef0123456789abcdef"))
	pub, _ := priv.Public().(ed25519.PublicKey)
	return pub, priv
}

func testInput() Input {
	pub, _ := testKey()
	return Input{DeviceID: device, Label: "cn-dynamic-01", Region: "MAINLAND_CHINA", OS: "Ubuntu 24 LTS", DevicePublicKey: []byte(pub), RequestedRoles: []string{"peer"}, TTL: 10 * time.Minute}
}

// issueAndApprove issues a request and approves it the way the owner does.
func issueAndApprove(t *testing.T, s *Service) (Ticket, time.Time) {
	t.Helper()
	now := testNow()
	ticket, err := s.Issue(testInput(), now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.Approve(ticket.Request.ID, ticket.Request.DeviceKeyFingerprint, owner, now); err != nil {
		t.Fatal(err)
	}
	return ticket, now
}

func consumeSignature(id, token string) []byte {
	_, priv := testKey()
	return ed25519.Sign(priv, ConsumeMessage(id, token))
}

func TestIssueBindsDeviceIdentityAndKey(t *testing.T) {
	s, _ := NewService(NewMemoryStore())
	now := testNow()
	ticket, err := s.Issue(testInput(), now)
	if err != nil {
		t.Fatal(err)
	}
	r := ticket.Request
	pub, _ := testKey()
	sum := sha256.Sum256(pub)
	if r.Status != StatusPending || r.ID == "" {
		t.Fatalf("%+v", r)
	}
	if r.DeviceID != device || r.DevicePublicKey != [ed25519.PublicKeySize]byte(pub) {
		t.Fatalf("device identity or key not bound at issue: %+v", r)
	}
	if r.DeviceKeyFingerprint != hex.EncodeToString(sum[:]) {
		t.Fatalf("fingerprint = %q", r.DeviceKeyFingerprint)
	}
	if !r.ExpiresAt.Equal(now.Add(10*time.Minute)) || !r.CreatedAt.Equal(now) {
		t.Fatalf("times = %v .. %v", r.CreatedAt, r.ExpiresAt)
	}
	if ticket.Token == "" || r.TokenHash != sha256.Sum256([]byte(ticket.Token)) {
		t.Fatal("ticket must carry the raw token once and store its hash")
	}
}

func TestIssueRejectsInvalidInput(t *testing.T) {
	s, _ := NewService(NewMemoryStore())
	pub, _ := testKey()
	for _, tc := range []struct {
		name   string
		mutate func(*Input)
	}{
		{"missing device ID", func(in *Input) { in.DeviceID = " " }},
		{"device ID with unsafe characters", func(in *Input) { in.DeviceID = "device;1" }},
		{"device ID longer than 128 characters", func(in *Input) { in.DeviceID = strings.Repeat("a", 129) }},
		{"missing label", func(in *Input) { in.Label = "" }},
		{"missing region", func(in *Input) { in.Region = " " }},
		{"missing OS", func(in *Input) { in.OS = "" }},
		{"31-byte public key", func(in *Input) { in.DevicePublicKey = pub[:31] }},
		{"33-byte public key", func(in *Input) { in.DevicePublicKey = append(append([]byte(nil), pub...), 0) }},
		{"missing public key", func(in *Input) { in.DevicePublicKey = nil }},
		{"TTL under one minute", func(in *Input) { in.TTL = 59 * time.Second }},
		{"TTL over 24 hours", func(in *Input) { in.TTL = 24*time.Hour + time.Second }},
	} {
		in := testInput()
		tc.mutate(&in)
		if _, err := s.Issue(in, testNow()); !errors.Is(err, ErrInvalidInput) {
			t.Errorf("%s: got %v", tc.name, err)
		}
	}
}

// Point encodings only; no test attempts to produce a proof for a rejected key.
var invalidDeviceKeyEncodings = []struct{ name, hex string }{
	{"off curve (y = 2)", "0200000000000000000000000000000000000000000000000000000000000000"},
	{"noncanonical field element (y = p + 3)", "f0ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"},
	{"noncanonical sign of zero", "0100000000000000000000000000000000000000000000000000000000000080"},
	{"identity", "0100000000000000000000000000000000000000000000000000000000000000"},
	{"order four", "0000000000000000000000000000000000000000000000000000000000000000"},
	{"order eight", "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85"},
}

func decodeKeyFixture(t *testing.T, encoded string) []byte {
	t.Helper()
	key, err := hex.DecodeString(encoded)
	if err != nil || len(key) != ed25519.PublicKeySize {
		t.Fatalf("invalid public key fixture: length = %d, error = %v", len(key), err)
	}
	return key
}

func TestIssueValidatesDeviceKeyEncoding(t *testing.T) {
	t.Run("RFC 8032 section 7.1 public key", func(t *testing.T) {
		s, _ := NewService(NewMemoryStore())
		in := testInput()
		in.DevicePublicKey = decodeKeyFixture(t, "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
		got, err := s.Issue(in, testNow())
		if err != nil || got.Request.Status != StatusPending || got.Request.DevicePublicKey != [ed25519.PublicKeySize]byte(in.DevicePublicKey) {
			t.Fatalf("Issue: %+v, %v", got.Request, err)
		}
	})
	for _, tc := range invalidDeviceKeyEncodings {
		t.Run(tc.name, func(t *testing.T) {
			s, _ := NewService(NewMemoryStore())
			in := testInput()
			in.DevicePublicKey = decodeKeyFixture(t, tc.hex)
			got, err := s.Issue(in, testNow())
			if !errors.Is(err, ErrInvalidInput) || got.Request.ID != "" || got.Token != "" {
				t.Fatalf("Issue accepted invalid public key: request ID = %q, error = %v", got.Request.ID, err)
			}
		})
	}
}

func TestIssueRequiresDeviceKeyInPrimeOrderSubgroup(t *testing.T) {
	// Use the same cofactor invariant as the dependency's point tests. The
	// point is used only for input validation, not to produce a signature.
	torsion, err := new(edwards25519.Point).SetBytes(make([]byte, ed25519.PublicKeySize))
	if err != nil {
		t.Fatal(err)
	}
	mixed := new(edwards25519.Point).Add(edwards25519.NewGeneratorPoint(), torsion)
	in := testInput()
	in.DevicePublicKey = mixed.Bytes()
	s, _ := NewService(NewMemoryStore())
	if ticket, err := s.Issue(in, testNow()); !errors.Is(err, ErrInvalidInput) || ticket.Token != "" {
		t.Fatalf("Issue accepted a point outside the prime-order subgroup: %v", err)
	}
}

func TestConsumeRechecksStoredDeviceKey(t *testing.T) {
	for _, tc := range invalidDeviceKeyEncodings {
		t.Run(tc.name, func(t *testing.T) {
			key := decodeKeyFixture(t, tc.hex)
			sum := sha256.Sum256(key)
			assertConsumeRejectsStoredKey(t, func(r *Request) {
				copy(r.DevicePublicKey[:], key)
				r.DeviceKeyFingerprint = hex.EncodeToString(sum[:]) // matching fingerprint is not sufficient
			}, ErrInvalidInput)
		})
	}
}

func TestConsumeRechecksApprovalFingerprint(t *testing.T) {
	assertConsumeRejectsStoredKey(t, func(r *Request) {
		r.DeviceKeyFingerprint = strings.Repeat("0", 64)
	}, ErrFingerprintMismatch)
}

func assertConsumeRejectsStoredKey(t *testing.T, alter func(*Request), want error) {
	t.Helper()
	store := NewMemoryStore()
	s, _ := NewService(store)
	ticket, now := issueAndApprove(t, s)
	r, err := store.Get(ticket.Request.ID)
	if err != nil {
		t.Fatal(err)
	}
	alter(&r)
	if err := store.CompareAndSwap(r.ID, StatusApproved, r); err != nil {
		t.Fatal(err)
	}
	// A missing signature is enough to check that the stored key is rejected before verification.
	got, err := s.Consume(r.ID, ticket.Token, nil, now)
	if !errors.Is(err, want) || got.ID != "" {
		t.Fatalf("Consume: request ID = %q, error = %v, want %v", got.ID, err, want)
	}
	stored, err := store.Get(r.ID)
	if err != nil || stored.Status != StatusApproved || stored.ConsumedAt != nil {
		t.Fatalf("failed Consume changed the stored request: %+v, %v", stored, err)
	}
}

func TestFingerprintApproval(t *testing.T) {
	s, _ := NewService(NewMemoryStore())
	now := testNow()
	ticket, err := s.Issue(testInput(), now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.Approve(ticket.Request.ID, "00", owner, now); !errors.Is(err, ErrFingerprintMismatch) {
		t.Fatalf("got %v", err)
	}
	got, err := s.Approve(ticket.Request.ID, ticket.Request.DeviceKeyFingerprint, owner, now)
	if err != nil || got.Status != StatusApproved {
		t.Fatalf("%+v %v", got, err)
	}
}

func TestApprovalRecordsApprover(t *testing.T) {
	store := NewMemoryStore()
	s, _ := NewService(store)
	now := testNow()
	ticket, _ := s.Issue(testInput(), now)
	for _, actor := range []string{"", "   "} {
		if _, err := s.Approve(ticket.Request.ID, ticket.Request.DeviceKeyFingerprint, actor, now); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("actor %q: got %v", actor, err)
		}
	}
	if stored, _ := store.Get(ticket.Request.ID); stored.Status != StatusPending || stored.ApprovedBy != "" {
		t.Fatalf("rejected approval changed the request: %+v", stored)
	}
	got, err := s.Approve(ticket.Request.ID, ticket.Request.DeviceKeyFingerprint, " "+owner+" ", now)
	if err != nil {
		t.Fatal(err)
	}
	if got.ApprovedBy != owner || got.ApprovedAt == nil || !got.ApprovedAt.Equal(now) {
		t.Fatalf("approver not recorded: %+v", got)
	}
	if stored, _ := store.Get(ticket.Request.ID); stored.ApprovedBy != owner {
		t.Fatalf("stored approver = %q", stored.ApprovedBy)
	}
}

func TestOneTimeTokenAndHashNotSerialized(t *testing.T) {
	s, _ := NewService(NewMemoryStore())
	ticket, now := issueAndApprove(t, s)
	b, err := json.Marshal(ticket.Request)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "TokenHash") || strings.Contains(string(b), ticket.Token) {
		t.Fatal("token or token hash leaked in JSON")
	}
	if !strings.Contains(string(b), "device_public_key") {
		t.Fatal("the device public key must be persisted: Consume verifies against it")
	}
	got, err := s.Consume(ticket.Request.ID, ticket.Token, consumeSignature(ticket.Request.ID, ticket.Token), now)
	if err != nil || got.Status != StatusProvisioning {
		t.Fatalf("%+v %v", got, err)
	}
	if _, err = s.Consume(ticket.Request.ID, ticket.Token, consumeSignature(ticket.Request.ID, ticket.Token), now); !errors.Is(err, ErrConflict) {
		t.Fatalf("second consume: got %v", err)
	}
}

// CR-05: the bearer token plus the device PUBLIC key used to be everything Consume needed.
func TestConsumeRequiresDeviceSignature(t *testing.T) {
	store := NewMemoryStore()
	s, _ := NewService(store)
	ticket, now := issueAndApprove(t, s)
	id, token := ticket.Request.ID, ticket.Token
	impostor := ed25519.NewKeyFromSeed([]byte("ffffffffffffffffffffffffffffffff"))
	other, err := s.Issue(testInput(), now)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		sig  []byte
	}{
		{"missing signature", nil},
		{"empty signature", []byte{}},
		{"truncated signature", consumeSignature(id, token)[:63]},
		{"zero signature", make([]byte, ed25519.SignatureSize)},
		{"signature by another key", ed25519.Sign(impostor, ConsumeMessage(id, token))},
		{"signature for another request", consumeSignature(other.Request.ID, token)},
		{"signature over another token", consumeSignature(id, "wrong")},
	} {
		got, err := s.Consume(id, token, tc.sig, now)
		if !errors.Is(err, ErrInvalidSignature) {
			t.Errorf("%s: got %v", tc.name, err)
		}
		if got.Status != "" {
			t.Errorf("%s: got %+v", tc.name, got)
		}
		if stored, _ := store.Get(id); stored.Status != StatusApproved {
			t.Errorf("%s: failed consume changed the state to %s", tc.name, stored.Status)
		}
	}
	got, err := s.Consume(id, token, consumeSignature(id, token), now)
	if err != nil || got.Status != StatusProvisioning || got.ConsumedAt == nil || !got.ConsumedAt.Equal(now) {
		t.Fatalf("%+v %v", got, err)
	}
	if got.SubstratePeerID != "" || got.DeviceID != device {
		t.Fatalf("Consume must bind neither a peer ID nor a new device ID: %+v", got)
	}
}

func TestConsumeMessageIsBoundToRequestAndToken(t *testing.T) {
	sum := sha256.Sum256([]byte("token-1"))
	want := "mrsn-enroll-v1\x00req-1\x00" + hex.EncodeToString(sum[:])
	if got := string(ConsumeMessage("req-1", "token-1")); got != want {
		t.Fatalf("got %q", got)
	}
	for _, other := range [][2]string{{"req-2", "token-1"}, {"req-1", "token-2"}} {
		if string(ConsumeMessage(other[0], other[1])) == want {
			t.Fatalf("message for %v collides with %q", other, want)
		}
	}
}

func TestWrongTokenCannotConsume(t *testing.T) {
	store := NewMemoryStore()
	s, _ := NewService(store)
	ticket, now := issueAndApprove(t, s)
	// A valid signature does not help without the token: the message covers the token hash.
	_, err := s.Consume(ticket.Request.ID, "wrong", consumeSignature(ticket.Request.ID, "wrong"), now)
	if !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("got %v", err)
	}
	if stored, _ := store.Get(ticket.Request.ID); stored.Status != StatusApproved {
		t.Fatalf("state changed to %s", stored.Status)
	}
}

func TestConcurrentConsumeOnlyOneWins(t *testing.T) {
	s, _ := NewService(NewMemoryStore())
	ticket, now := issueAndApprove(t, s)
	sig := consumeSignature(ticket.Request.ID, ticket.Token)
	var wg sync.WaitGroup
	var mu sync.Mutex
	success := 0
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := s.Consume(ticket.Request.ID, ticket.Token, sig, now); err == nil {
				mu.Lock()
				success++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if success != 1 {
		t.Fatalf("success=%d", success)
	}
}

func TestRoles(t *testing.T) {
	s, _ := NewService(NewMemoryStore())
	in := testInput()
	in.RequestedRoles = []string{"ROOT"}
	if _, err := s.Issue(in, testNow()); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("got %v", err)
	}
	in.RequestedRoles = []string{"EGRESS"}
	if _, err := s.Issue(in, testNow()); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("PEER required: %v", err)
	}
}

func TestApprovalDoesNotGrantUnapprovedPrivilegedRoles(t *testing.T) {
	s, _ := NewService(NewMemoryStore())
	in := testInput()
	in.RequestedRoles = []string{"PEER", "EGRESS", "RELAY"}
	ticket, err := s.Issue(in, testNow())
	if err != nil {
		t.Fatal(err)
	}
	approved, err := s.Approve(ticket.Request.ID, ticket.Request.DeviceKeyFingerprint, owner, testNow())
	if err != nil {
		t.Fatal(err)
	}
	if len(approved.ApprovedRoles) != 1 || approved.ApprovedRoles[0] != "PEER" {
		t.Fatalf("unexpected default grants: %v", approved.ApprovedRoles)
	}
}

func TestAdditionalRoleRequiresExplicitApprovalAndRequest(t *testing.T) {
	s, _ := NewService(NewMemoryStore())
	in := testInput()
	in.RequestedRoles = []string{"PEER", "EGRESS"}
	ticket, err := s.Issue(in, testNow())
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.ApproveWithRoles(ticket.Request.ID, ticket.Request.DeviceKeyFingerprint, owner, []string{"PEER", "RELAY"}, testNow()); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("unrequested role should fail: %v", err)
	}
	approved, err := s.ApproveWithRoles(ticket.Request.ID, ticket.Request.DeviceKeyFingerprint, owner, []string{"peer", "egress"}, testNow())
	if err != nil {
		t.Fatal(err)
	}
	if len(approved.ApprovedRoles) != 2 {
		t.Fatalf("expected explicit PEER+EGRESS grants, got %v", approved.ApprovedRoles)
	}
}

func TestApprovalRequiresPeerRole(t *testing.T) {
	s, _ := NewService(NewMemoryStore())
	in := testInput()
	in.RequestedRoles = []string{"PEER", "EGRESS"}
	ticket, err := s.Issue(in, testNow())
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.ApproveWithRoles(ticket.Request.ID, ticket.Request.DeviceKeyFingerprint, owner, []string{"EGRESS"}, testNow()); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("PEER approval required: %v", err)
	}
}
