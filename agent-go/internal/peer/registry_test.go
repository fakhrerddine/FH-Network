package peer

import (
	"errors"
	"testing"

	"github.com/fakhrerddine/FH-Network/agent-go/internal/identity"
)

func newTestIdentity(t *testing.T) *identity.Identity {
	t.Helper()

	id, err := identity.Generate()
	if err != nil {
		t.Fatalf("Generate identity: %v", err)
	}

	return id
}

func TestNewRegistryRejectsInvalidNodeID(t *testing.T) {
	tests := []struct {
		name   string
		nodeID string
	}{
		{name: "empty", nodeID: ""},
		{name: "short", nodeID: "abcd"},
		{name: "uppercase", nodeID: "AAAAAAXALFSI6ETIZJH2N5CFT2CFOKPFDVDTZUVR7Q3L26UG74SWYGMY6X7MA46Q"},
		{name: "invalid hex", nodeID: "zzzzzzzzzzzzzzzzzzzz4x5U5QpXi4pNnDK9hpmZnV1gYNw78Ns1NWn5KtK5sksc"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := NewRegistry(tt.nodeID)
			if !errors.Is(err, ErrInvalidNodeID) {
				t.Fatalf("expected ErrInvalidNodeID, got %v", err)
			}
		})
	}
}

func TestNewRegistryCreatesEmptyRegistry(t *testing.T) {
	local := newTestIdentity(t)

	registry, err := NewRegistry(local.NodeID())
	if err != nil {
		t.Fatalf("NewRegistry: %v", err)
	}

	if registry.Count() != 0 {
		t.Fatalf("expected empty registry, got %d peers", registry.Count())
	}

	if len(registry.List()) != 0 {
		t.Fatal("expected empty peer list")
	}
}

func TestAddTrustedAndGet(t *testing.T) {
	local := newTestIdentity(t)
	remote := newTestIdentity(t)

	registry, err := NewRegistry(local.NodeID())
	if err != nil {
		t.Fatal(err)
	}

	if err := registry.AddTrusted(remote.NodeID(), remote.PublicKey()); err != nil {
		t.Fatalf("AddTrusted: %v", err)
	}

	got, exists := registry.Get(remote.NodeID())
	if !exists {
		t.Fatal("expected peer to exist")
	}

	if got.NodeID != remote.NodeID() {
		t.Fatalf("NodeID mismatch: got %q", got.NodeID)
	}

	if string(got.PublicKey) != string(remote.PublicKey()) {
		t.Fatal("public key mismatch")
	}

	if got.AddedAt.IsZero() {
		t.Fatal("AddedAt must not be zero")
	}

	if registry.Count() != 1 {
		t.Fatalf("expected count 1, got %d", registry.Count())
	}
}

func TestAddTrustedRejectsMismatchedPublicKey(t *testing.T) {
	local := newTestIdentity(t)
	remote := newTestIdentity(t)
	other := newTestIdentity(t)

	registry, err := NewRegistry(local.NodeID())
	if err != nil {
		t.Fatal(err)
	}

	err = registry.AddTrusted(remote.NodeID(), other.PublicKey())
	if !errors.Is(err, ErrInvalidPublicKey) {
		t.Fatalf("expected ErrInvalidPublicKey, got %v", err)
	}

	if registry.Count() != 0 {
		t.Fatal("mismatched key must not be registered")
	}
}

func TestAddTrustedRejectsInvalidPublicKey(t *testing.T) {
	local := newTestIdentity(t)

	registry, err := NewRegistry(local.NodeID())
	if err != nil {
		t.Fatal(err)
	}

	err = registry.AddTrusted(
		"aaaaaaaaaaaaaaaaaaaa4x5U5QpXi4pNnDK9hpmZnV1gYNw78Ns1NWn5KtK5sksc",
		[]byte("invalid-public-key"),
	)

	if !errors.Is(err, ErrInvalidPublicKey) {
		t.Fatalf("expected ErrInvalidPublicKey, got %v", err)
	}

	if registry.Count() != 0 {
		t.Fatal("invalid public key must not be registered")
	}
}

func TestAddTrustedRejectsSelf(t *testing.T) {
	local := newTestIdentity(t)

	registry, err := NewRegistry(local.NodeID())
	if err != nil {
		t.Fatal(err)
	}

	err = registry.AddTrusted(local.NodeID(), local.PublicKey())
	if !errors.Is(err, ErrSelfPeer) {
		t.Fatalf("expected ErrSelfPeer, got %v", err)
	}
}

func TestAddTrustedRejectsDuplicateWithoutReplacement(t *testing.T) {
	local := newTestIdentity(t)
	remote := newTestIdentity(t)

	registry, err := NewRegistry(local.NodeID())
	if err != nil {
		t.Fatal(err)
	}

	if err := registry.AddTrusted(remote.NodeID(), remote.PublicKey()); err != nil {
		t.Fatal(err)
	}

	err = registry.AddTrusted(remote.NodeID(), remote.PublicKey())
	if !errors.Is(err, ErrPeerExists) {
		t.Fatalf("expected ErrPeerExists, got %v", err)
	}

	got, exists := registry.Get(remote.NodeID())
	if !exists {
		t.Fatal("peer disappeared after duplicate registration")
	}

	if string(got.PublicKey) != string(remote.PublicKey()) {
		t.Fatal("duplicate registration changed stored public key")
	}
}

func TestGetReturnsFalseForMissingPeer(t *testing.T) {
	local := newTestIdentity(t)

	registry, err := NewRegistry(local.NodeID())
	if err != nil {
		t.Fatal(err)
	}

	_, exists := registry.Get(
		"aaaaaaaaaaaaaaaaaaaa4x5U5QpXi4pNnDK9hpmZnV1gYNw78Ns1NWn5KtK5sksc",
	)

	if exists {
		t.Fatal("expected missing peer to return false")
	}
}

func TestGetReturnsDefensiveCopy(t *testing.T) {
	local := newTestIdentity(t)
	remote := newTestIdentity(t)

	registry, err := NewRegistry(local.NodeID())
	if err != nil {
		t.Fatal(err)
	}

	if err := registry.AddTrusted(remote.NodeID(), remote.PublicKey()); err != nil {
		t.Fatal(err)
	}

	got, exists := registry.Get(remote.NodeID())
	if !exists {
		t.Fatal("expected peer to exist")
	}

	got.PublicKey[0] ^= 0xff

	again, exists := registry.Get(remote.NodeID())
	if !exists {
		t.Fatal("peer disappeared")
	}

	if string(again.PublicKey) != string(remote.PublicKey()) {
		t.Fatal("modifying returned peer changed registry data")
	}
}

func TestListAndRemove(t *testing.T) {
	local := newTestIdentity(t)
	first := newTestIdentity(t)
	second := newTestIdentity(t)

	registry, err := NewRegistry(local.NodeID())
	if err != nil {
		t.Fatal(err)
	}

	if err := registry.AddTrusted(second.NodeID(), second.PublicKey()); err != nil {
		t.Fatal(err)
	}

	if err := registry.AddTrusted(first.NodeID(), first.PublicKey()); err != nil {
		t.Fatal(err)
	}

	peers := registry.List()
	if len(peers) != 2 {
		t.Fatalf("expected 2 peers, got %d", len(peers))
	}

	if peers[0].NodeID > peers[1].NodeID {
		t.Fatal("List must return peers sorted by NodeID")
	}

	if registry.Count() != 2 {
		t.Fatalf("expected count 2, got %d", registry.Count())
	}

	if err := registry.Remove(first.NodeID()); err != nil {
		t.Fatalf("Remove: %v", err)
	}

	if registry.Count() != 1 {
		t.Fatalf("expected count 1 after removal, got %d", registry.Count())
	}

	_, exists := registry.Get(first.NodeID())
	if exists {
		t.Fatal("removed peer still exists")
	}

	if err := registry.Remove(first.NodeID()); !errors.Is(err, ErrPeerNotFound) {
		t.Fatalf("expected ErrPeerNotFound, got %v", err)
	}
}

func TestListReturnsDefensiveCopies(t *testing.T) {
	local := newTestIdentity(t)
	remote := newTestIdentity(t)

	registry, err := NewRegistry(local.NodeID())
	if err != nil {
		t.Fatal(err)
	}

	if err := registry.AddTrusted(remote.NodeID(), remote.PublicKey()); err != nil {
		t.Fatal(err)
	}

	peers := registry.List()
	peers[0].PublicKey[0] ^= 0xff

	again, exists := registry.Get(remote.NodeID())
	if !exists {
		t.Fatal("peer disappeared")
	}

	if string(again.PublicKey) != string(remote.PublicKey()) {
		t.Fatal("modifying List result changed registry data")
	}
}
