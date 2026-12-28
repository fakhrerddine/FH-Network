package handshake

import (
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/fakhrerddine/FH-Network/agent-go/internal/identity"
)

func newMutualTestIdentities(t *testing.T) (*identity.Identity, *identity.Identity) {
	t.Helper()

	a, err := identity.Generate()
	if err != nil {
		t.Fatal(err)
	}

	b, err := identity.Generate()
	if err != nil {
		t.Fatal(err)
	}

	return a, b
}

func newMutualTestFlow(t *testing.T) (
	*identity.Identity,
	*identity.Identity,
	MutualHello,
	MutualChallenge,
	InitiatorProof,
) {
	t.Helper()

	a, b := newMutualTestIdentities(t)

	hello, err := NewMutualHello(a, b)
	if err != nil {
		t.Fatal(err)
	}

	challenge, err := CreateMutualChallenge(b, hello)
	if err != nil {
		t.Fatal(err)
	}

	proof, err := CreateInitiatorProof(a, challenge, b.NodeID())
	if err != nil {
		t.Fatal(err)
	}

	return a, b, hello, challenge, proof
}

func TestMutualAuthenticationCompleteFlow(t *testing.T) {
	a, b, _, challenge, proof := newMutualTestFlow(t)

	verifier, err := NewMutualVerifier(MutualDefaultTTL)
	if err != nil {
		t.Fatal(err)
	}

	ack, err := CreateMutualAck(
		b,
		verifier,
		challenge,
		proof,
		a.NodeID(),
	)
	if err != nil {
		t.Fatalf("ack creation failed: %v", err)
	}

	if err := VerifyMutualAck(
		challenge,
		proof,
		ack,
		a.NodeID(),
		b.NodeID(),
	); err != nil {
		t.Fatalf("ack verification failed: %v", err)
	}
}

func TestMutualReplayRejected(t *testing.T) {
	a, b, _, challenge, proof := newMutualTestFlow(t)

	verifier, err := NewMutualVerifier(MutualDefaultTTL)
	if err != nil {
		t.Fatal(err)
	}

	if err := verifier.VerifyInitiator(
		challenge, proof, a.NodeID(), b.NodeID(),
	); err != nil {
		t.Fatal(err)
	}

	err = verifier.VerifyInitiator(
		challenge, proof, a.NodeID(), b.NodeID(),
	)

	if !errors.Is(err, ErrMutualReplay) {
		t.Fatalf("expected replay error, got %v", err)
	}
}

func TestMutualWrongExpectedResponder(t *testing.T) {
	a, b, _, challenge, _ := newMutualTestFlow(t)

	err := VerifyMutualChallenge(
		challenge,
		a.NodeID(),
		"untrusted-responder",
	)

	if !errors.Is(err, ErrMutualIdentity) {
		t.Fatalf("expected identity error, got %v", err)
	}

	_ = b
}

func TestMutualWrongExpectedInitiator(t *testing.T) {
	a, b, _, challenge, proof := newMutualTestFlow(t)

	verifier, err := NewMutualVerifier(MutualDefaultTTL)
	if err != nil {
		t.Fatal(err)
	}

	err = verifier.VerifyInitiator(
		challenge,
		proof,
		"untrusted-initiator",
		b.NodeID(),
	)

	if !errors.Is(err, ErrMutualIdentity) {
		t.Fatalf("expected identity error, got %v", err)
	}

	_ = a
}

func TestMutualTamperedNonceRejected(t *testing.T) {
	a, b, _, challenge, proof := newMutualTestFlow(t)

	challenge.NonceB[0] ^= 0xff

	err := VerifyMutualChallenge(
		challenge,
		a.NodeID(),
		b.NodeID(),
	)

	if err == nil {
		t.Fatal("expected tampered challenge to be rejected")
	}

	_ = proof
}

func TestMutualExpiredHelloRejected(t *testing.T) {
	a, b := newMutualTestIdentities(t)

	hello, err := NewMutualHello(a, b)
	if err != nil {
		t.Fatal(err)
	}

	hello.CreatedAt = time.Now().Add(-MutualDefaultTTL - time.Minute)

	_, err = CreateMutualChallenge(b, hello)

	if !errors.Is(err, ErrMutualExpired) {
		t.Fatalf("expected expired error, got %v", err)
	}
}

func TestMutualFutureHelloRejected(t *testing.T) {
	a, b := newMutualTestIdentities(t)

	hello, err := NewMutualHello(a, b)
	if err != nil {
		t.Fatal(err)
	}

	hello.CreatedAt = time.Now().Add(MaxClockSkew + time.Minute)

	_, err = CreateMutualChallenge(b, hello)

	if !errors.Is(err, ErrMutualInvalidMessage) {
		t.Fatalf("expected invalid message error, got %v", err)
	}
}

func TestMutualAckTamperingRejected(t *testing.T) {

	a, b, _, challenge, proof := newMutualTestFlow(t)

	verifier, err := NewMutualVerifier(MutualDefaultTTL)
	if err != nil {
		t.Fatal(err)
	}

	ack, err := CreateMutualAck(
		b,
		verifier,
		challenge,
		proof,
		a.NodeID(),
	)
	if err != nil {
		t.Fatal(err)
	}

	ack.Proof[0] ^= 0xff

	err = VerifyMutualAck(
		challenge,
		proof,
		ack,
		a.NodeID(),
		b.NodeID(),
	)

	if !errors.Is(err, ErrMutualSignature) {
		t.Fatalf("expected signature error, got %v", err)
	}
}
func TestMutualAckVerifierRejectsReplay(t *testing.T) {
	a, b, _, challenge, proof := newMutualTestFlow(t)

	initiatorVerifier, err := NewMutualVerifier(MutualDefaultTTL)
	if err != nil {
		t.Fatal(err)
	}

	ack, err := CreateMutualAck(
		b,
		initiatorVerifier,
		challenge,
		proof,
		a.NodeID(),
	)
	if err != nil {
		t.Fatal(err)
	}

	ackVerifier, err := NewMutualAckVerifier(MutualDefaultTTL)
	if err != nil {
		t.Fatal(err)
	}

	if err := ackVerifier.VerifyAndConsume(
		challenge, proof, ack, a.NodeID(), b.NodeID(),
	); err != nil {
		t.Fatalf("first ACK verification failed: %v", err)
	}

	err = ackVerifier.VerifyAndConsume(
		challenge, proof, ack, a.NodeID(), b.NodeID(),
	)
	if !errors.Is(err, ErrMutualReplay) {
		t.Fatalf("expected ErrMutualReplay, got %v", err)
	}
}

func TestMutualAckVerifierRejectsInvalidAckWithoutConsuming(t *testing.T) {
	a, b, _, challenge, proof := newMutualTestFlow(t)

	initiatorVerifier, err := NewMutualVerifier(MutualDefaultTTL)
	if err != nil {
		t.Fatal(err)
	}

	ack, err := CreateMutualAck(
		b, initiatorVerifier, challenge, proof, a.NodeID(),
	)
	if err != nil {
		t.Fatal(err)
	}

	ackVerifier, err := NewMutualAckVerifier(MutualDefaultTTL)
	if err != nil {
		t.Fatal(err)
	}

	ack.Proof[0] ^= 0xff

	err = ackVerifier.VerifyAndConsume(
		challenge, proof, ack, a.NodeID(), b.NodeID(),
	)
	if !errors.Is(err, ErrMutualSignature) {
		t.Fatalf("expected ErrMutualSignature, got %v", err)
	}

	ack.Proof[0] ^= 0xff

	if err := ackVerifier.VerifyAndConsume(
		challenge, proof, ack, a.NodeID(), b.NodeID(),
	); err != nil {
		t.Fatalf("valid ACK was rejected after invalid attempt: %v", err)
	}
}

func TestMutualAckVerifierConcurrentReplay(t *testing.T) {
	a, b, _, challenge, proof := newMutualTestFlow(t)

	initiatorVerifier, err := NewMutualVerifier(MutualDefaultTTL)
	if err != nil {
		t.Fatal(err)
	}

	ack, err := CreateMutualAck(
		b, initiatorVerifier, challenge, proof, a.NodeID(),
	)
	if err != nil {
		t.Fatal(err)
	}

	ackVerifier, err := NewMutualAckVerifier(MutualDefaultTTL)
	if err != nil {
		t.Fatal(err)
	}

	const attempts = 10

	var wg sync.WaitGroup
	results := make(chan error, attempts)

	for i := 0; i < attempts; i++ {
		wg.Add(1)

		go func() {
			defer wg.Done()

			results <- ackVerifier.VerifyAndConsume(
				challenge, proof, ack, a.NodeID(), b.NodeID(),
			)
		}()
	}

	wg.Wait()
	close(results)

	successes := 0
	replays := 0

	for err := range results {
		switch {
		case err == nil:
			successes++
		case errors.Is(err, ErrMutualReplay):
			replays++
		default:
			t.Fatalf("unexpected verification result: %v", err)
		}
	}

	if successes != 1 || replays != attempts-1 {
		t.Fatalf("expected 1 success and %d replays; got %d successes and %d replays",
			attempts-1, successes, replays)
	}
}
