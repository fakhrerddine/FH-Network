//go:build windows

package identity

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSaveAndLoadIdentity(t *testing.T) {
	original, err := Generate()
	if err != nil {
		t.Fatal(err)
	}

	path := filepath.Join(t.TempDir(), "identity.fhid")

	if err := SaveIdentity(path, original); err != nil {
		t.Fatalf("SaveIdentity failed: %v", err)
	}

	restored, err := LoadIdentity(path)
	if err != nil {
		t.Fatalf("LoadIdentity failed: %v", err)
	}

	if original.NodeID() != restored.NodeID() {
		t.Fatal("NodeID changed after restoring identity")
	}

	if string(original.PublicKey()) != string(restored.PublicKey()) {
		t.Fatal("public key changed after restoring identity")
	}

	message := []byte("FH Network persistence test")

	signature, err := restored.Sign(message)
	if err != nil {
		t.Fatal(err)
	}

	if !Verify(original.PublicKey(), message, signature) {
		t.Fatal("restored identity signature verification failed")
	}
}

func TestSaveIdentityRefusesOverwrite(t *testing.T) {
	first, err := Generate()
	if err != nil {
		t.Fatal(err)
	}

	second, err := Generate()
	if err != nil {
		t.Fatal(err)
	}

	path := filepath.Join(t.TempDir(), "identity.fhid")

	if err := SaveIdentity(path, first); err != nil {
		t.Fatal(err)
	}

	if err := SaveIdentity(path, second); err == nil {
		t.Fatal("SaveIdentity must refuse to overwrite an existing identity")
	}

	restored, err := LoadIdentity(path)
	if err != nil {
		t.Fatal(err)
	}

	if restored.NodeID() != first.NodeID() {
		t.Fatal("existing identity was unexpectedly replaced")
	}
}

func TestLoadIdentityRejectsCorruptedFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "corrupted.fhid")

	if err := os.WriteFile(path, []byte("INVALID-DATA"), 0600); err != nil {
		t.Fatal(err)
	}

	if _, err := LoadIdentity(path); err == nil {
		t.Fatal("corrupted identity file should be rejected")
	}
}

func TestLoadIdentityRejectsMissingFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "missing.fhid")

	if _, err := LoadIdentity(path); err == nil {
		t.Fatal("missing identity file should return an error")
	}
}

func TestSaveIdentityRejectsNil(t *testing.T) {
	path := filepath.Join(t.TempDir(), "identity.fhid")

	if err := SaveIdentity(path, nil); err == nil {
		t.Fatal("nil identity should be rejected")
	}
}
