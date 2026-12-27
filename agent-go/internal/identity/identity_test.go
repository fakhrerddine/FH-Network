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
func TestVerifyRejectsInvalidLengths(t *testing.T) {
	if Verify([]byte("short"), []byte("message"), []byte("signature")) {
		t.Fatal("invalid public key should be rejected")
	}

	id, err := Generate()
	if err != nil {
		t.Fatal(err)
	}

	if Verify(id.PublicKey(), []byte("message"), []byte("short")) {
		t.Fatal("invalid signature should be rejected")
	}
}

func TestNilIdentity(t *testing.T) {
	var id *Identity

	if id.NodeID() != "" {
		t.Fatal("nil identity should return empty NodeID")
	}

	if id.PublicKey() != nil {
		t.Fatal("nil identity should return nil public key")
	}

	if _, err := id.Sign([]byte("message")); err == nil {
		t.Fatal("nil identity should not sign messages")
	}
}

func TestGenerateUniqueIdentities(t *testing.T) {
	first, err := Generate()
	if err != nil {
		t.Fatal(err)
	}

	second, err := Generate()
	if err != nil {
		t.Fatal(err)
	}

	if first.NodeID() == second.NodeID() {
		t.Fatal("independent identities should have different NodeIDs")
	}
}
