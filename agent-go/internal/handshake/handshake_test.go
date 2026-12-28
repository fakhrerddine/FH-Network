package handshake

import (
	"bytes"
	"encoding/binary"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/fakhrerddine/FH-Network/agent-go/internal/identity"
)

func newTestIdentities(t *testing.T) (*identity.Identity, *identity.Identity) {
	t.Helper()

	initiator, err := identity.Generate()
	if err != nil {
		t.Fatal(err)
	}

	responder, err := identity.Generate()
	if err != nil {
		t.Fatal(err)
	}

	return initiator, responder
}

func newTestChallenge(t *testing.T, a, b *identity.Identity) Challenge {
	t.Helper()

	challenge, err := NewChallenge(a.NodeID(), b.NodeID())
	if err != nil {
		t.Fatal(err)
	}

	return challenge
}

func TestNewChallenge(t *testing.T) {
	a, b := newTestIdentities(t)

	first := newTestChallenge(t, a, b)
	second := newTestChallenge(t, a, b)

	if first.Nonce == second.Nonce {
		t.Fatal("challenges should have unique nonces")
	}

	if first.Initiator != a.NodeID() {
		t.Fatal("incorrect initiator")
	}

	if first.Responder != b.NodeID() {
		t.Fatal("incorrect responder")
	}

	if first.CreatedAt.IsZero() {
		t.Fatal("challenge timestamp should not be zero")
	}
}

func TestNewChallengeRejectsInvalidIDs(t *testing.T) {
	if _, err := NewChallenge("", "responder"); !errors.Is(err, ErrInvalidChallenge) {
		t.Fatal("empty initiator should be rejected")
	}

	if _, err := NewChallenge("initiator", ""); !errors.Is(err, ErrInvalidChallenge) {
		t.Fatal("empty responder should be rejected")
	}

	if _, err := NewChallenge("same", "same"); !errors.Is(err, ErrInvalidChallenge) {
		t.Fatal("identical identities should be rejected")
	}
}

func TestNewVerifierRejectsInvalidTTL(t *testing.T) {
	if _, err := NewVerifier(0); err == nil {
		t.Fatal("zero TTL should be rejected")
	}

	if _, err := NewVerifier(-time.Second); err == nil {
		t.Fatal("negative TTL should be rejected")
	}
}

func TestSignAndVerifyChallenge(t *testing.T) {
	a, b := newTestIdentities(t)
	challenge := newTestChallenge(t, a, b)

	response, err := SignChallenge(b, challenge)
	if err != nil {
		t.Fatal(err)
	}

	verifier, err := NewVerifier(DefaultTTL)
	if err != nil {
		t.Fatal(err)
	}

	if err := verifier.Verify(challenge, response, b.NodeID()); err != nil {
		t.Fatalf("valid response rejected: %v", err)
	}
}

func TestVerifyRejectsReplay(t *testing.T) {
	a, b := newTestIdentities(t)
	challenge := newTestChallenge(t, a, b)

	response, err := SignChallenge(b, challenge)
	if err != nil {
		t.Fatal(err)
	}

	verifier, err := NewVerifier(DefaultTTL)
	if err != nil {
		t.Fatal(err)
	}

	if err := verifier.Verify(challenge, response, b.NodeID()); err != nil {
		t.Fatal(err)
	}

	if err := verifier.Verify(challenge, response, b.NodeID()); !errors.Is(err, ErrReplay) {
		t.Fatalf("expected replay rejection, got: %v", err)
	}
}

func TestVerifyRejectsInvalidSignature(t *testing.T) {
	a, b := newTestIdentities(t)
	challenge := newTestChallenge(t, a, b)

	response, err := SignChallenge(b, challenge)
	if err != nil {
		t.Fatal(err)
	}

	response.Signature[0] ^= 0xff

	verifier, err := NewVerifier(DefaultTTL)
	if err != nil {
		t.Fatal(err)
	}

	if err := verifier.Verify(challenge, response, b.NodeID()); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("expected invalid signature rejection, got: %v", err)
	}
}

func TestVerifyRejectsIdentityMismatch(t *testing.T) {
	a, b := newTestIdentities(t)
	challenge := newTestChallenge(t, a, b)

	response, err := SignChallenge(b, challenge)
	if err != nil {
		t.Fatal(err)
	}

	verifier, err := NewVerifier(DefaultTTL)
	if err != nil {
		t.Fatal(err)
	}

	if err := verifier.Verify(challenge, response, a.NodeID()); !errors.Is(err, ErrIdentityMismatch) {
		t.Fatalf("expected identity mismatch, got: %v", err)
	}
}

func TestSignChallengeRejectsWrongIdentity(t *testing.T) {
	a, b := newTestIdentities(t)
	challenge := newTestChallenge(t, a, b)

	_, err := SignChallenge(a, challenge)
	if !errors.Is(err, ErrIdentityMismatch) {
		t.Fatalf("expected identity mismatch, got: %v", err)
	}
}

func TestVerifyRejectsExpiredChallenge(t *testing.T) {
	a, b := newTestIdentities(t)

	challenge := newTestChallenge(t, a, b)
	challenge.CreatedAt = time.Now().UTC().Add(-5 * time.Minute)

	response, err := SignChallenge(b, challenge)
	if err != nil {
		t.Fatal(err)
	}

	verifier, err := NewVerifier(time.Minute)
	if err != nil {
		t.Fatal(err)
	}

	if err := verifier.Verify(challenge, response, b.NodeID()); !errors.Is(err, ErrExpiredChallenge) {
		t.Fatalf("expected expired challenge rejection, got: %v", err)
	}
}

func TestVerifyRejectsModifiedChallenge(t *testing.T) {
	a, b := newTestIdentities(t)
	challenge := newTestChallenge(t, a, b)

	response, err := SignChallenge(b, challenge)
	if err != nil {
		t.Fatal(err)
	}

	challenge.Initiator = "modified-initiator"

	verifier, err := NewVerifier(DefaultTTL)
	if err != nil {
		t.Fatal(err)
	}

	if err := verifier.Verify(challenge, response, b.NodeID()); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("expected modified challenge rejection, got: %v", err)
	}
}

func TestVerifyRejectsPublicKeyMismatch(t *testing.T) {
	a, b := newTestIdentities(t)
	_, other := newTestIdentities(t)

	challenge := newTestChallenge(t, a, b)

	response, err := SignChallenge(b, challenge)
	if err != nil {
		t.Fatal(err)
	}

	response.PublicKey = other.PublicKey()

	verifier, err := NewVerifier(DefaultTTL)
	if err != nil {
		t.Fatal(err)
	}

	if err := verifier.Verify(challenge, response, b.NodeID()); !errors.Is(err, ErrIdentityMismatch) {
		t.Fatalf("expected public key mismatch, got: %v", err)
	}
}

// TestChallengeDigest will be restored from the original test.
func TestSignChallengeRejectsZeroNonce(t *testing.T) {
	_, responder := newTestIdentities(t)

	challenge := Challenge{
		Initiator: "initiator",
		Responder: responder.NodeID(),
		CreatedAt: time.Now().UTC(),
	}

	_, err := SignChallenge(responder, challenge)
	if !errors.Is(err, ErrInvalidChallenge) {
		t.Fatalf("expected invalid challenge, got: %v", err)
	}
}

func TestVerifyRejectsFutureChallenge(t *testing.T) {
	initiator, responder := newTestIdentities(t)
	challenge := newTestChallenge(t, initiator, responder)
	challenge.CreatedAt = time.Now().UTC().Add(MaxClockSkew + time.Minute)

	response, err := SignChallenge(responder, challenge)
	if err != nil {
		t.Fatal(err)
	}

	verifier, err := NewVerifier(DefaultTTL)
	if err != nil {
		t.Fatal(err)
	}

	err = verifier.Verify(challenge, response, responder.NodeID())
	if !errors.Is(err, ErrInvalidChallenge) {
		t.Fatalf("expected future challenge rejection, got: %v", err)
	}
}
func TestVerifyRejectsCapacityExceeded(t *testing.T) {
	initiator, responder := newTestIdentities(t)

	verifier, err := NewVerifier(DefaultTTL)
	if err != nil {
		t.Fatal(err)
	}

	// Fill the tracking map to its configured capacity.
	for i := 0; i < MaxTrackedChallenges; i++ {
		var nonce [NonceSize]byte
		binary.BigEndian.PutUint64(nonce[:8], uint64(i+1))
		verifier.used[nonce] = time.Now().Add(DefaultTTL)
	}

	challenge := newTestChallenge(t, initiator, responder)
	response, err := SignChallenge(responder, challenge)
	if err != nil {
		t.Fatal(err)
	}

	err = verifier.Verify(challenge, response, responder.NodeID())
	if !errors.Is(err, ErrVerifierCapacity) {
		t.Fatalf("expected capacity error, got: %v", err)
	}
}

func TestVerifyConcurrentReplay(t *testing.T) {
	initiator, responder := newTestIdentities(t)
	challenge := newTestChallenge(t, initiator, responder)

	response, err := SignChallenge(responder, challenge)
	if err != nil {
		t.Fatal(err)
	}

	verifier, err := NewVerifier(DefaultTTL)
	if err != nil {
		t.Fatal(err)
	}

	const workers = 10

	var wg sync.WaitGroup
	var mu sync.Mutex
	successes := 0
	replays := 0

	for i := 0; i < workers; i++ {
		wg.Add(1)

		go func() {
			defer wg.Done()

			err := verifier.Verify(challenge, response, responder.NodeID())

			mu.Lock()
			defer mu.Unlock()

			if err == nil {
				successes++
			} else if errors.Is(err, ErrReplay) {
				replays++
			} else {
				t.Errorf("unexpected verification result: %v", err)
			}
		}()
	}

	wg.Wait()

	if successes != 1 {
		t.Fatalf("expected exactly one success, got %d", successes)
	}

	if replays != workers-1 {
		t.Fatalf("expected %d replay rejections, got %d", workers-1, replays)
	}
}
func TestChallengeDigest(t *testing.T) {
	a, b := newTestIdentities(t)
	challenge := newTestChallenge(t, a, b)

	first, err := ChallengeDigest(challenge)
	if err != nil {
		t.Fatal(err)
	}

	second, err := ChallengeDigest(challenge)
	if err != nil {
		t.Fatal(err)
	}

	if !bytes.Equal(first[:], second[:]) {
		t.Fatal("same challenge should produce the same digest")
	}

	challenge.Nonce[0] ^= 0xff

	third, err := ChallengeDigest(challenge)
	if err != nil {
		t.Fatal(err)
	}

	if bytes.Equal(first[:], third[:]) {
		t.Fatal("modified challenge should produce a different digest")
	}
}
