package enrollment

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"testing"
	"time"
)

// consumeMessage is what the joining device signs. It binds the request and the token,
// and Consume is single-use, so a captured signature cannot be replayed for another request.
func consumeMessage(requestID string, tokenHash [32]byte) []byte {
	return []byte("mrsn-enroll-v1\x00" + requestID + "\x00" + hex.EncodeToString(tokenHash[:]))
}

// verifyPossession is the check Consume lacks today. The request must store the
// Ed25519 public key itself (exactly 32 bytes), not only its fingerprint.
func verifyPossession(devicePublicKey ed25519.PublicKey, requestID string, tokenHash [32]byte, signature []byte) bool {
	return len(devicePublicKey) == ed25519.PublicKeySize && ed25519.Verify(devicePublicKey, consumeMessage(requestID, tokenHash), signature)
}

func TestFix_ProofOfPossession(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	_, attackerPriv, _ := ed25519.GenerateKey(rand.Reader)
	var th [32]byte
	th[0] = 7
	good := ed25519.Sign(priv, consumeMessage("req-1", th))
	if !verifyPossession(pub, "req-1", th, good) {
		t.Fatal("valid signature rejected")
	}
	if verifyPossession(pub, "req-2", th, good) {
		t.Fatal("signature accepted for another request")
	}
	if verifyPossession(pub, "req-1", th, ed25519.Sign(attackerPriv, consumeMessage("req-1", th))) {
		t.Fatal("signature from another key accepted")
	}
	if verifyPossession(pub[:31], "req-1", th, good) {
		t.Fatal("short key accepted")
	}
}

// storedTime is a fixed-width UTC layout: for such strings, text order equals time order,
// which the (status, expires_at) index and any "expired before X" query rely on.
const storedTime = "2006-01-02T15:04:05.000000000Z"

func TestFix_FixedWidthTimestampSortsChronologically(t *testing.T) {
	base := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	earlier, later := base.Format(storedTime), base.Add(500*time.Millisecond).Format(storedTime)
	if !(earlier < later) {
		t.Fatalf("%s should sort before %s", earlier, later)
	}
	back, err := time.Parse(storedTime, later)
	if err != nil || !back.Equal(base.Add(500*time.Millisecond)) {
		t.Fatalf("round trip: %v %v", back, err)
	}
}
