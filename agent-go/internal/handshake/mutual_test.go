package handshake

import (
	"errors"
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
