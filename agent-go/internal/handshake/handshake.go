package handshake

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"sync"
	"time"

	"github.com/fakhrerddine/FH-Network/agent-go/internal/identity"
)

const (
	NonceSize            = 32
	DefaultTTL           = 2 * time.Minute
	MaxClockSkew         = 30 * time.Second
	MaxTrackedChallenges = 10000
	MaxIdentityLength    = 256
	protocolLabel        = "FH-NETWORK-PEER-HANDSHAKE-V1\x00"
)

var (
	ErrInvalidChallenge = errors.New("invalid challenge")
	ErrExpiredChallenge = errors.New("challenge expired")
	ErrReplay           = errors.New("challenge already used")
	ErrInvalidSignature = errors.New("invalid signature")
	ErrIdentityMismatch = errors.New("identity mismatch")
	ErrVerifierCapacity = errors.New("verifier challenge capacity reached")
)

type Challenge struct {
	Nonce     [NonceSize]byte
	Initiator string
	Responder string
	CreatedAt time.Time
}

type Response struct {
	NodeID    string
	PublicKey []byte
	Signature []byte
}

type Verifier struct {
	mu   sync.Mutex
	used map[[NonceSize]byte]time.Time
	ttl  time.Duration
	now  func() time.Time
}

func NewVerifier(ttl time.Duration) (*Verifier, error) {
	if ttl <= 0 {
		return nil, errors.New("TTL must be positive")
	}

	return &Verifier{
		used: make(map[[NonceSize]byte]time.Time),
		ttl:  ttl,
		now:  time.Now,
	}, nil
}

func NewChallenge(initiator, responder string) (Challenge, error) {
	var challenge Challenge

	if !validIdentityPair(initiator, responder) {
		return challenge, ErrInvalidChallenge
	}

	if _, err := rand.Read(challenge.Nonce[:]); err != nil {
		return challenge, err
	}

	challenge.Initiator = initiator
	challenge.Responder = responder
	challenge.CreatedAt = time.Now().UTC()

	return challenge, nil
}

func validIdentityPair(initiator, responder string) bool {
	return initiator != "" &&
		responder != "" &&
		initiator != responder &&
		len(initiator) <= MaxIdentityLength &&
		len(responder) <= MaxIdentityLength
}

func isZeroNonce(nonce [NonceSize]byte) bool {
	var zero [NonceSize]byte
	return nonce == zero
}

func (c Challenge) signingPayload() ([]byte, error) {
	if !validIdentityPair(c.Initiator, c.Responder) ||
		c.CreatedAt.IsZero() ||
		isZeroNonce(c.Nonce) {
		return nil, ErrInvalidChallenge
	}

	created := c.CreatedAt.UTC().UnixNano()

	payload := make(
		[]byte,
		0,
		len(protocolLabel)+NonceSize+8+len(c.Initiator)+len(c.Responder)+8,
	)

	payload = append(payload, []byte(protocolLabel)...)
	payload = append(payload, c.Nonce[:]...)

	var length [4]byte

	binary.BigEndian.PutUint32(length[:], uint32(len(c.Initiator)))
	payload = append(payload, length[:]...)
	payload = append(payload, c.Initiator...)

	binary.BigEndian.PutUint32(length[:], uint32(len(c.Responder)))
	payload = append(payload, length[:]...)
	payload = append(payload, c.Responder...)

	var timestamp [8]byte
	binary.BigEndian.PutUint64(timestamp[:], uint64(created))
	payload = append(payload, timestamp[:]...)

	return payload, nil
}

func SignChallenge(id *identity.Identity, challenge Challenge) (Response, error) {
	var response Response

	if id == nil {
		return response, errors.New("identity is required")
	}

	if id.NodeID() == "" || id.NodeID() != challenge.Responder {
		return response, ErrIdentityMismatch
	}

	payload, err := challenge.signingPayload()
	if err != nil {
		return response, err
	}

	signature, err := id.Sign(payload)
	if err != nil {
		return response, err
	}

	response.NodeID = id.NodeID()
	response.PublicKey = id.PublicKey()
	response.Signature = signature

	return response, nil
}

func (v *Verifier) Verify(
	challenge Challenge,
	response Response,
	expectedResponder string,
) error {
	if v == nil {
		return errors.New("verifier is required")
	}

	if expectedResponder == "" ||
		challenge.Responder != expectedResponder ||
		response.NodeID != expectedResponder {
		return ErrIdentityMismatch
	}

	payload, err := challenge.signingPayload()
	if err != nil {
		return err
	}

	if len(response.PublicKey) != ed25519.PublicKeySize ||
		len(response.Signature) != ed25519.SignatureSize {
		return ErrInvalidSignature
	}

	nodeID, err := identity.NodeIDFromPublicKey(response.PublicKey)
	if err != nil || nodeID != expectedResponder {
		return ErrIdentityMismatch
	}

	// Reject challenges outside the allowed time window
	// before performing signature verification.
	now := v.now().UTC()
	created := challenge.CreatedAt.UTC()

	if created.After(now.Add(MaxClockSkew)) {
		return ErrInvalidChallenge
	}

	if !now.Before(created.Add(v.ttl)) {
		return ErrExpiredChallenge
	}

	if !identity.Verify(response.PublicKey, payload, response.Signature) {
		return ErrInvalidSignature
	}

	v.mu.Lock()
	defer v.mu.Unlock()

	// Recheck time after signature verification.
	now = v.now().UTC()

	if created.After(now.Add(MaxClockSkew)) {
		return ErrInvalidChallenge
	}

	if !now.Before(created.Add(v.ttl)) {
		return ErrExpiredChallenge
	}

	// Remove expired entries before checking capacity.
	for nonce, expiry := range v.used {
		if !now.Before(expiry) {
			delete(v.used, nonce)
		}
	}

	if _, exists := v.used[challenge.Nonce]; exists {
		return ErrReplay
	}

	if len(v.used) >= MaxTrackedChallenges {
		return ErrVerifierCapacity
	}

	v.used[challenge.Nonce] = created.Add(v.ttl)

	return nil
}

// ChallengeDigest returns a stable digest for diagnostics.
// It does not reveal or replace the original nonce.
func ChallengeDigest(challenge Challenge) ([sha256.Size]byte, error) {
	payload, err := challenge.signingPayload()
	if err != nil {
		return [sha256.Size]byte{}, err
	}

	return sha256.Sum256(payload), nil
}
