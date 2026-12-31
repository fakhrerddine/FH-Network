package securechannel

import (
	"bytes"
	"errors"
	"testing"

	"github.com/fakhrerddine/FH-Network/agent-go/internal/identity"
)

func testIdentities(t *testing.T) (*identity.Identity, *identity.Identity) {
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

func connectedSessions(t *testing.T) (*Session, *Session) {
	t.Helper()
	a, b := testIdentities(t)
	initiator, offer, err := NewInitiator(a, b.NodeID())
	if err != nil {
		t.Fatal(err)
	}
	responder, response, err := Accept(b, offer, a.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	initiated, err := initiator.Complete(response, b.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	return initiated, responder
}
func TestNewInitiatorReturnsIndependentOffer(t *testing.T) {
	a, b := testIdentities(t)

	initiator, offer, err := NewInitiator(a, b.NodeID())
	if err != nil {
		t.Fatal(err)
	}

	originalEphemeral := append([]byte(nil), initiator.offer.EphemeralKey...)
	originalSignature := append([]byte(nil), initiator.offer.Signature...)

	offer.EphemeralKey[0] ^= 0xff
	offer.Signature[0] ^= 0xff

	if !bytes.Equal(initiator.offer.EphemeralKey, originalEphemeral) {
		t.Fatal("returned offer shares its ephemeral key with the internal offer")
	}

	if !bytes.Equal(initiator.offer.Signature, originalSignature) {
		t.Fatal("returned offer shares its signature with the internal offer")
	}
}
func TestBidirectionalEncryptedExchange(t *testing.T) {
	a, b := connectedSessions(t)
	defer a.Close()
	defer b.Close()

	one, err := a.Encrypt([]byte("message from A"), []byte("test-context"))
	if err != nil {
		t.Fatal(err)
	}
	got, err := b.Decrypt(one, []byte("test-context"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, []byte("message from A")) {
		t.Fatalf("unexpected plaintext %q", got)
	}

	two, err := b.Encrypt([]byte("reply from B"), nil)
	if err != nil {
		t.Fatal(err)
	}
	got, err = a.Decrypt(two, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, []byte("reply from B")) {
		t.Fatalf("unexpected reply %q", got)
	}
}

func TestReplayAndOutOfOrderFramesRejected(t *testing.T) {
	a, b := connectedSessions(t)
	defer a.Close()
	defer b.Close()

	first, _ := a.Encrypt([]byte("one"), nil)
	second, _ := a.Encrypt([]byte("two"), nil)

	if _, err := b.Decrypt(second, nil); !errors.Is(err, ErrSequence) {
		t.Fatalf("expected sequence error, got %v", err)
	}
	if _, err := b.Decrypt(first, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Decrypt(first, nil); !errors.Is(err, ErrSequence) {
		t.Fatalf("expected replay rejection, got %v", err)
	}
}

func TestTamper9yMnTm4NSzvG9rrwjM2ec8xZgh1cafXH8(t *testing.T) {
	a, b := connectedSessions(t)
	defer a.Close()
	defer b.Close()

	frame, err := a.Encrypt([]byte("secret"), []byte("header"))
	if err != nil {
		t.Fatal(err)
	}

	frame.Ciphertext[0] ^= 0x80
	if _, err := b.Decrypt(frame, []byte("header")); err == nil {
		t.Fatal("tampered ciphertext accepted")
	}

	frame.Ciphertext[0] ^= 0x80
	if _, err := b.Decrypt(frame, []byte("wrong")); err == nil {
		t.Fatal("wrong AAD accepted")
	}

	if _, err := b.Decrypt(frame, []byte("header")); err != nil {
		t.Fatalf("valid frame rejected after invalid attempts: %v", err)
	}
}

func TestOffer9yMnTm4NSzvG9rrwjM2ec8xZgh1cafXH8(t *testing.T) {
	a, b := testIdentities(t)

	_, offer, err := NewInitiator(a, b.NodeID())
	if err != nil {
		t.Fatal(err)
	}

	offer.EphemeralKey[0] ^= 1
	if _, _, err := Accept(b, offer, a.PublicKey()); !errors.Is(err, ErrSignature) {
		t.Fatalf("expected offer signature error, got %v", err)
	}

	i, offer, err := NewInitiator(a, b.NodeID())
	if err != nil {
		t.Fatal(err)
	}

	_, response, err := Accept(b, offer, a.PublicKey())
	if err != nil {
		t.Fatal(err)
	}

	response.ResponderEphemeral[0] ^= 1
	if _, err := i.Complete(response, b.PublicKey()); !errors.Is(err, ErrSignature) {
		t.Fatalf("expected response signature error, got %v", err)
	}
}

func TestWrongPeerKeyRejected(t *testing.T) {
	a, b := testIdentities(t)

	_, offer, err := NewInitiator(a, b.NodeID())
	if err != nil {
		t.Fatal(err)
	}

	other, _ := identity.Generate()
	if _, _, err := Accept(b, offer, other.PublicKey()); !errors.Is(err, ErrPeerIdentity) {
		t.Fatalf("expected peer identity error, got %v", err)
	}
}

func TestInitiatorCannotCompleteTwice(t *testing.T) {
	a, b := testIdentities(t)

	i, offer, err := NewInitiator(a, b.NodeID())
	if err != nil {
		t.Fatal(err)
	}

	_, response, err := Accept(b, offer, a.PublicKey())
	if err != nil {
		t.Fatal(err)
	}

	if _, err := i.Complete(response, b.PublicKey()); err != nil {
		t.Fatal(err)
	}
	if _, err := i.Complete(response, b.PublicKey()); !errors.Is(err, ErrClosed) {
		t.Fatalf("expected closed error, got %v", err)
	}
}

func TestMessageSizeLimitAndClose(t *testing.T) {
	a, b := connectedSessions(t)
	defer b.Close()

	if _, err := a.Encrypt(make([]byte, MaxMessageSize+1), nil); !errors.Is(err, ErrMessageTooLarge) {
		t.Fatalf("expected size error, got %v", err)
	}

	a.Close()
	if _, err := a.Encrypt([]byte("x"), nil); !errors.Is(err, ErrClosed) {
		t.Fatalf("expected closed error, got %v", err)
	}
}
