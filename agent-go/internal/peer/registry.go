package peer

import (
	"encoding/hex"
	"errors"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/fakhrerddine/FH-Network/agent-go/internal/identity"
)

var (
	ErrInvalidNodeID    = errors.New("invalid peer NodeID")
	ErrInvalidPublicKey = errors.New("invalid peer public key")
	ErrSelfPeer         = errors.New("local node cannot be registered as a peer")
	ErrPeerExists       = errors.New("peer is already registered")
	ErrPeerNotFound     = errors.New("peer not found")
)

// Peer represents a trusted remote device.
// PublicKey is always returned as a defensive copy.
type Peer struct {
	NodeID    string    `json:"node_id"`
	PublicKey []byte    `json:"public_key"`
	AddedAt   time.Time `json:"added_at"`
}

// Registry stores explicitly approved trusted peers.
// Call AddTrusted only after the human operator has approved the device.
type Registry struct {
	mu          sync.RWMutex
	localNodeID string
	peers       map[string]Peer
}

// NewRegistry creates an empty registry for the local FH node.
func NewRegistry(localNodeID string) (*Registry, error) {
	if !validNodeID(localNodeID) {
		return nil, ErrInvalidNodeID
	}

	return &Registry{
		localNodeID: localNodeID,
		peers:       make(map[string]Peer),
	}, nil
}

// AddTrusted registers a peer after explicit human approval.
// It never replaces an existing peer or its public key.
func (r *Registry) AddTrusted(nodeID string, publicKey []byte) error {
	if r == nil {
		return errors.New("peer registry is not initialized")
	}

	if len(publicKey) == 0 {
		return ErrInvalidPublicKey
	}

	derivedNodeID, err := identity.NodeIDFromPublicKey(publicKey)
	if err != nil {
		return ErrInvalidPublicKey
	}

	if !validNodeID(nodeID) {
		return ErrInvalidNodeID
	}

	if derivedNodeID != nodeID {
		return ErrInvalidPublicKey
	}

	if nodeID == r.localNodeID {
		return ErrSelfPeer
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	if _, exists := r.peers[nodeID]; exists {
		return ErrPeerExists
	}

	r.peers[nodeID] = Peer{
		NodeID:    nodeID,
		PublicKey: append([]byte(nil), publicKey...),
		AddedAt:   time.Now().UTC(),
	}

	return nil
}

// Get returns a peer using a defensive copy of its public key.
func (r *Registry) Get(nodeID string) (Peer, bool) {
	if r == nil {
		return Peer{}, false
	}

	r.mu.RLock()
	defer r.mu.RUnlock()

	p, exists := r.peers[nodeID]
	if !exists {
		return Peer{}, false
	}

	return clonePeer(p), true
}

// List returns all trusted peers in deterministic NodeID order.
func (r *Registry) List() []Peer {
	if r == nil {
		return nil
	}

	r.mu.RLock()
	defer r.mu.RUnlock()

	result := make([]Peer, 0, len(r.peers))
	for _, p := range r.peers {
		result = append(result, clonePeer(p))
	}

	sort.Slice(result, func(i, j int) bool {
		return result[i].NodeID < result[j].NodeID
	})

	return result
}

// Remove deletes a trusted peer.
// The caller must obtain human approval before invoking this operation.
func (r *Registry) Remove(nodeID string) error {
	if r == nil {
		return errors.New("peer registry is not initialized")
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	if _, exists := r.peers[nodeID]; !exists {
		return ErrPeerNotFound
	}

	delete(r.peers, nodeID)
	return nil
}

// Count returns the number of trusted peers.
func (r *Registry) Count() int {
	if r == nil {
		return 0
	}

	r.mu.RLock()
	defer r.mu.RUnlock()

	return len(r.peers)
}

func validNodeID(nodeID string) bool {
	if len(nodeID) != 64 || strings.ToLower(nodeID) != nodeID {
		return false
	}

	decoded, err := hex.DecodeString(nodeID)
	return err == nil && len(decoded) == 32
}

func clonePeer(p Peer) Peer {
	p.PublicKey = append([]byte(nil), p.PublicKey...)
	return p
}
