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
	MutualProtocolVersion uint16 = 1
	MutualNonceSize              = 32
	MutualDefaultTTL             = 2 * time.Minute
)

const mutualProtocolLabel = "FH-NETWORK-MUTUAL-AUTH-V1\x00"

var (
	ErrMutualInvalidMessage = errors.New("invalid mutual authentication message")
	ErrMutualExpired        = errors.New("mutual authentication expired")
	ErrMutualReplay         = errors.New("mutual authentication replay detected")
	ErrMutualIdentity       = errors.New("mutual authentication identity mismatch")
	ErrMutualSignature      = errors.New("invalid mutual authentication signature")
	ErrMutualCapacity       = errors.New("mutual authentication capacity reached")
)

type MutualHello struct {
	Version   uint16
	Initiator string
	Responder string
	NonceA    [MutualNonceSize]byte
	CreatedAt time.Time
}

type MutualChallenge struct {
	Hello  MutualHello
	NonceB [MutualNonceSize]byte
	NodeID string
	PubKey []byte
	Proof  []byte
}

type InitiatorProof struct {
	NodeID string
	PubKey []byte
	Proof  []byte
}

type MutualAck struct {
	NodeID string
	PubKey []byte
	Proof  []byte
}

type mutualSession struct {
	createdAt time.Time
}

type MutualVerifier struct {
	mu   sync.Mutex
	used map[[sha256.Size]byte]mutualSession
	ttl  time.Duration
	now  func() time.Time
}

func NewMutualVerifier(ttl time.Duration) (*MutualVerifier, error) {
	if ttl <= 0 {
		return nil, errors.New("TTL must be positive")
	}

	return &MutualVerifier{
		used: make(map[[sha256.Size]byte]mutualSession),
		ttl:  ttl,
		now:  time.Now,
	}, nil
}

func NewMutualHello(
	initiator, responder *identity.Identity,
) (MutualHello, error) {
	var hello MutualHello

	if initiator == nil || responder == nil {
		return hello, ErrMutualIdentity
	}

	if initiator.NodeID() == "" ||
		responder.NodeID() == "" ||
		initiator.NodeID() == responder.NodeID() {
		return hello, ErrMutualIdentity
	}

	hello.Version = MutualProtocolVersion
	hello.Initiator = initiator.NodeID()
	hello.Responder = responder.NodeID()
	hello.CreatedAt = time.Now().UTC()

	if _, err := rand.Read(hello.NonceA[:]); err != nil {
		return MutualHello{}, err
	}

	return hello, nil
}

func validMutualHello(h MutualHello) bool {
	return h.Version == MutualProtocolVersion &&
		validIdentityPair(h.Initiator, h.Responder) &&
		!h.CreatedAt.IsZero() &&
		h.NonceA != [MutualNonceSize]byte{}
}

func validateMutualTime(created time.Time, ttl time.Duration, now time.Time) error {
	if created.IsZero() || ttl <= 0 {
		return ErrMutualInvalidMessage
	}

	created = created.UTC()
	now = now.UTC()

	if created.After(now.Add(MaxClockSkew)) {
		return ErrMutualInvalidMessage
	}

	if !now.Before(created.Add(ttl)) {
		return ErrMutualExpired
	}

	return nil
}

func mutualTranscript(
	h MutualHello,
	nonceB [MutualNonceSize]byte,
) ([]byte, error) {
	if !validMutualHello(h) ||
		nonceB == [MutualNonceSize]byte{} {
		return nil, ErrMutualInvalidMessage
	}

	payload := make([]byte, 0, 512)
	payload = append(payload, []byte(mutualProtocolLabel)...)

	var version [2]byte
	binary.BigEndian.PutUint16(version[:], h.Version)
	payload = append(payload, version[:]...)

	appendString := func(value string) {
		var length [4]byte
		binary.BigEndian.PutUint32(length[:], uint32(len(value)))
		payload = append(payload, length[:]...)
		payload = append(payload, value...)
	}

	appendString("INITIATOR")
	appendString(h.Initiator)

	appendString("RESPONDER")
	appendString(h.Responder)

	payload = append(payload, h.NonceA[:]...)
	payload = append(payload, nonceB[:]...)

	var timestamp [8]byte
	binary.BigEndian.PutUint64(
		timestamp[:],
		uint64(h.CreatedAt.UTC().UnixNano()),
	)
	payload = append(payload, timestamp[:]...)

	return payload, nil
}

func transcriptForRole(transcript []byte, role string) []byte {
	payload := make([]byte, 0, len(transcript)+len(role)+64)
	payload = append(payload, []byte(mutualProtocolLabel)...)

	var length [4]byte
	binary.BigEndian.PutUint32(length[:], uint32(len(role)))
	payload = append(payload, length[:]...)
	payload = append(payload, role...)
	payload = append(payload, transcript...)

	return payload
}

func mutualAckPayload(
	transcript []byte,
	initiatorProof []byte,
) []byte {
	proofHash := sha256.Sum256(initiatorProof)

	payload := transcriptForRole(transcript, "RESPONDER-ACK")
	payload = append(payload, proofHash[:]...)

	return payload
}

func CreateMutualChallenge(
	responder *identity.Identity,
	hello MutualHello,
) (MutualChallenge, error) {
	var result MutualChallenge

	if responder == nil {
		return result, ErrMutualIdentity
	}

	if !validMutualHello(hello) ||
		responder.NodeID() != hello.Responder {
		return result, ErrMutualIdentity
	}

	if err := validateMutualTime(
		hello.CreatedAt,
		MutualDefaultTTL,
		time.Now(),
	); err != nil {
		return result, err
	}

	var nonceB [MutualNonceSize]byte
	if _, err := rand.Read(nonceB[:]); err != nil {
		return result, err
	}

	transcript, err := mutualTranscript(hello, nonceB)
	if err != nil {
		return result, err
	}

	proof, err := responder.Sign(
		transcriptForRole(transcript, "RESPONDER-PROOF"),
	)
	if err != nil {
		return result, err
	}

	return MutualChallenge{
		Hello:  hello,
		NonceB: nonceB,
		NodeID: responder.NodeID(),
		PubKey: responder.PublicKey(),
		Proof:  proof,
	}, nil
}

func VerifyMutualChallenge(
	challenge MutualChallenge,
	expectedInitiator string,
	expectedResponder string,
) error {
	if expectedInitiator == "" ||
		expectedResponder == "" ||
		expectedInitiator == expectedResponder {
		return ErrMutualIdentity
	}

	if challenge.Hello.Initiator != expectedInitiator ||
		challenge.Hello.Responder != expectedResponder ||
		challenge.NodeID != expectedResponder {
		return ErrMutualIdentity
	}

	if !validMutualHello(challenge.Hello) {
		return ErrMutualInvalidMessage
	}

	if err := validateMutualTime(
		challenge.Hello.CreatedAt,
		MutualDefaultTTL,
		time.Now(),
	); err != nil {
		return err
	}

	if len(challenge.PubKey) != ed25519.PublicKeySize ||
		len(challenge.Proof) != ed25519.SignatureSize {
		return ErrMutualSignature
	}

	nodeID, err := identity.NodeIDFromPublicKey(challenge.PubKey)
	if err != nil || nodeID != expectedResponder {
		return ErrMutualIdentity
	}

	transcript, err := mutualTranscript(
		challenge.Hello,
		challenge.NonceB,
	)
	if err != nil {
		return err
	}

	if !identity.Verify(
		challenge.PubKey,
		transcriptForRole(transcript, "RESPONDER-PROOF"),
		challenge.Proof,
	) {
		return ErrMutualSignature
	}

	return nil
}

func CreateInitiatorProof(
	initiator *identity.Identity,
	challenge MutualChallenge,
	expectedResponder string,
) (InitiatorProof, error) {
	var result InitiatorProof

	if initiator == nil {
		return result, ErrMutualIdentity
	}

	if err := VerifyMutualChallenge(
		challenge,
		initiator.NodeID(),
		expectedResponder,
	); err != nil {
		return result, err
	}

	transcript, err := mutualTranscript(
		challenge.Hello,
		challenge.NonceB,
	)
	if err != nil {
		return result, err
	}

	proof, err := initiator.Sign(
		transcriptForRole(transcript, "INITIATOR-PROOF"),
	)
	if err != nil {
		return result, err
	}

	return InitiatorProof{
		NodeID: initiator.NodeID(),
		PubKey: initiator.PublicKey(),
		Proof:  proof,
	}, nil
}

func verifyInitiatorProof(
	challenge MutualChallenge,
	proof InitiatorProof,
	expectedInitiator string,
	expectedResponder string,
) ([]byte, error) {
	if err := VerifyMutualChallenge(
		challenge,
		expectedInitiator,
		expectedResponder,
	); err != nil {
		return nil, err
	}

	if proof.NodeID != expectedInitiator {
		return nil, ErrMutualIdentity
	}

	if len(proof.PubKey) != ed25519.PublicKeySize ||
		len(proof.Proof) != ed25519.SignatureSize {
		return nil, ErrMutualSignature
	}

	nodeID, err := identity.NodeIDFromPublicKey(proof.PubKey)
	if err != nil || nodeID != expectedInitiator {
		return nil, ErrMutualIdentity
	}

	transcript, err := mutualTranscript(
		challenge.Hello,
		challenge.NonceB,
	)
	if err != nil {
		return nil, err
	}

	if !identity.Verify(
		proof.PubKey,
		transcriptForRole(transcript, "INITIATOR-PROOF"),
		proof.Proof,
	) {
		return nil, ErrMutualSignature
	}

	return transcript, nil
}

func (v *MutualVerifier) VerifyInitiator(
	challenge MutualChallenge,
	proof InitiatorProof,
	expectedInitiator string,
	expectedResponder string,
) error {
	if v == nil {
		return errors.New("mutual verifier is required")
	}

	transcript, err := verifyInitiatorProof(
		challenge,
		proof,
		expectedInitiator,
		expectedResponder,
	)
	if err != nil {
		return err
	}

	digest := sha256.Sum256(transcript)

	v.mu.Lock()
	defer v.mu.Unlock()

	now := v.now().UTC()
	created := challenge.Hello.CreatedAt.UTC()

	if err := validateMutualTime(created, v.ttl, now); err != nil {
		return err
	}

	for key, session := range v.used {
		if !now.Before(session.createdAt.Add(v.ttl)) {
			delete(v.used, key)
		}
	}

	if _, exists := v.used[digest]; exists {
		return ErrMutualReplay
	}

	if len(v.used) >= MaxTrackedChallenges {
		return ErrMutualCapacity
	}

	v.used[digest] = mutualSession{
		createdAt: created,
	}

	return nil
}

func CreateMutualAck(
	responder *identity.Identity,
	verifier *MutualVerifier,
	challenge MutualChallenge,
	proof InitiatorProof,
	expectedInitiator string,
) (MutualAck, error) {
	var result MutualAck

	if responder == nil || verifier == nil {
		return result, ErrMutualIdentity
	}

	if responder.NodeID() != challenge.Hello.Responder {
		return result, ErrMutualIdentity
	}

	transcript, err := verifyInitiatorProof(
		challenge,
		proof,
		expectedInitiator,
		responder.NodeID(),
	)
	if err != nil {
		return result, err
	}

	if err := verifier.VerifyInitiator(
		challenge,
		proof,
		expectedInitiator,
		responder.NodeID(),
	); err != nil {
		return result, err
	}

	payload := mutualAckPayload(transcript, proof.Proof)

	signature, err := responder.Sign(payload)
	if err != nil {
		return result, err
	}

	return MutualAck{
		NodeID: responder.NodeID(),
		PubKey: responder.PublicKey(),
		Proof:  signature,
	}, nil
}
func VerifyMutualAck(
	challenge MutualChallenge,
	initiatorProof InitiatorProof,
	ack MutualAck,
	expectedInitiator string,
	expectedResponder string,
) error {
	transcript, err := verifyInitiatorProof(
		challenge,
		initiatorProof,
		expectedInitiator,
		expectedResponder,
	)
	if err != nil {
		return err
	}

	if ack.NodeID != expectedResponder {
		return ErrMutualIdentity
	}

	if len(ack.PubKey) != ed25519.PublicKeySize ||
		len(ack.Proof) != ed25519.SignatureSize {
		return ErrMutualSignature
	}

	nodeID, err := identity.NodeIDFromPublicKey(ack.PubKey)
	if err != nil || nodeID != expectedResponder {
		return ErrMutualIdentity
	}

	payload := mutualAckPayload(transcript, initiatorProof.Proof)

	if !identity.Verify(ack.PubKey, payload, ack.Proof) {
		return ErrMutualSignature
	}

	return nil
}

// MutualAckVerifier prevents a valid mutual ACK from being consumed twice.
type MutualAckVerifier struct {
	mu   sync.Mutex
	used map[[sha256.Size]byte]time.Time
	ttl  time.Duration
	now  func() time.Time
}

// NewMutualAckVerifier creates a stateful ACK verifier.
func NewMutualAckVerifier(ttl time.Duration) (*MutualAckVerifier, error) {
	if ttl <= 0 {
		return nil, errors.New("TTL must be positive")
	}

	return &MutualAckVerifier{
		used: make(map[[sha256.Size]byte]time.Time),
		ttl:  ttl,
		now:  time.Now,
	}, nil
}

// VerifyAndConsume verifies an ACK and accepts its session only once.
func (v *MutualAckVerifier) VerifyAndConsume(
	challenge MutualChallenge,
	initiatorProof InitiatorProof,
	ack MutualAck,
	expectedInitiator string,
	expectedResponder string,
) error {
	if v == nil || v.ttl <= 0 || v.now == nil {
		return ErrMutualInvalidMessage
	}

	if err := VerifyMutualAck(
		challenge,
		initiatorProof,
		ack,
		expectedInitiator,
		expectedResponder,
	); err != nil {
		return err
	}

	transcript, err := mutualTranscript(
		challenge.Hello,
		challenge.NonceB,
	)
	if err != nil {
		return err
	}

	proofHash := sha256.Sum256(initiatorProof.Proof)

	digestInput := make([]byte, 0, len(transcript)+len(proofHash)+32)
	digestInput = append(digestInput, []byte(mutualProtocolLabel)...)
	digestInput = append(digestInput, []byte("ACK-REPLAY")...)
	digestInput = append(digestInput, transcript...)
	digestInput = append(digestInput, proofHash[:]...)

	digest := sha256.Sum256(digestInput)

	v.mu.Lock()
	defer v.mu.Unlock()

	now := v.now()
	expiresAt := challenge.Hello.CreatedAt.Add(v.ttl)

	if !now.Before(expiresAt) {
		return ErrMutualExpired
	}

	if v.used == nil {
		v.used = make(map[[sha256.Size]byte]time.Time)
	}

	for key, expiry := range v.used {
		if !now.Before(expiry) {
			delete(v.used, key)
		}
	}

	if _, exists := v.used[digest]; exists {
		return ErrMutualReplay
	}

	if len(v.used) >= MaxTrackedChallenges {
		return ErrMutualCapacity
	}

	v.used[digest] = expiresAt

	return nil
}
