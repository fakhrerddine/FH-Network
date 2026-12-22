package identity

import (
	"bytes"
	"testing"
)

func TestGenerateIdentity(t *testing.T) {
	id, err := Generate()
	if err != nil {
		t.Fatal(err)
	}

	if id.NodeID() == "" {
		t.Fatal("NodeID should not be empty")
	}

	if len(id.PublicKey()) == 0 {
		t.Fatal("public key should not be empty")
	}
}

func TestSignAndVerify(t *testing.T) {
	id, err := Generate()
	if err != nil {
		t.Fatal(err)
	}

	message := []byte("FH Network identity test")

	signature, err := id.Sign(message)
	if err != nil {
		t.Fatal(err)
	}

	if !Verify(id.PublicKey(), message, signature) {
		t.Fatal("valid signature was rejected")
	}

	if Verify(id.PublicKey(), []byte("different message"), signature) {
		t.Fatal("invalid message was accepted")
	}
}

func TestPublicKeyReturnsCopy(t *testing.T) {
	id, err := Generate()
	if err != nil {
		t.Fatal(err)
	}

	first := id.PublicKey()
	first[0] ^= 0xff

	second := id.PublicKey()

	if bytes.Equal(first, second) {
		t.Fatal("public key should be returned as a copy")
	}
}

func TestNodeIDRejectsInvalidKey(t *testing.T) {
	_, err := NodeIDFromPublicKey([]byte("invalid"))
	if err == nil {
		t.Fatal("invalid public key should be rejected")
	}
}
