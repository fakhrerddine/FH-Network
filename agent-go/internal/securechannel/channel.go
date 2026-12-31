package securechannel

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/fakhrerddine/FH-Network/agent-go/internal/identity"
)

const (
	ProtocolVersion uint16 = 1
	NonceSize              = 32
	MaxMessageSize         = 4 << 20
	DefaultOfferTTL        = 2 * time.Minute
)

const protocolLabel = "FH-NETWORK-SECURE-CHANNEL-V1\x00"

var (
	ErrInvalidOffer    = errors.New("invalid secure-channel offer")
	ErrExpiredOffer    = errors.New("secure-channel offer expired")
	ErrPeerIdentity    = errors.New("secure-channel peer identity mismatch")
	ErrSignature       = errors.New("secure-channel signature verification failed")
	ErrSequence        = errors.New("secure-channel frame sequence invalid")
	ErrMessageTooLarge = errors.New("secure-channel message exceeds limit")
	ErrClosed          = errors.New("secure-channel session closed")
)

type Offer struct {
	Version      uint16
	Initiator    string
	Responder    string
	EphemeralKey []byte
	Nonce        [NonceSize]byte
	CreatedAt    time.Time
	Signature    []byte
}

type Response struct {
	Version            uint16
	Initiator          string
	Responder          string
	InitiatorEphemeral []byte
	ResponderEphemeral []byte
	OfferNonce         [NonceSize]byte
	Nonce              [NonceSize]byte
	CreatedAt          time.Time
	Signature          []byte
}

type Initiator struct {
	local   *identity.Identity
	peerID  string
	private *ecdh.PrivateKey
	offer   Offer
	used    bool
	mu      sync.Mutex
}

type Frame struct {
	Sequence   uint64
	Ciphertext []byte
}

type Session struct {
	mu         sync.Mutex
	send       cipher.AEAD
	recv       cipher.AEAD
	sendPrefix [4]byte
	recvPrefix [4]byte
	sendSeq    uint64
	recvSeq    uint64
	closed     bool
}

func appendField(dst []byte, value []byte) []byte {
	var n [4]byte
	binary.BigEndian.PutUint32(n[:], uint32(len(value)))
	dst = append(dst, n[:]...)
	return append(dst, value...)
}

func offerPayload(o Offer) ([]byte, error) {
	if o.Version != ProtocolVersion || o.Initiator == "" || o.Responder == "" ||
		o.Initiator == o.Responder || len(o.EphemeralKey) != 32 ||
		o.Nonce == [NonceSize]byte{} || o.CreatedAt.IsZero() {
		return nil, ErrInvalidOffer
	}
	b := append([]byte(nil), []byte(protocolLabel)...)
	var v [2]byte
	binary.BigEndian.PutUint16(v[:], o.Version)
	b = append(b, v[:]...)
	b = appendField(b, []byte("OFFER"))
	b = appendField(b, []byte(o.Initiator))
	b = appendField(b, []byte(o.Responder))
	b = appendField(b, o.EphemeralKey)
	b = append(b, o.Nonce[:]...)
	var ts [8]byte
	binary.BigEndian.PutUint64(ts[:], uint64(o.CreatedAt.UTC().UnixNano()))
	return append(b, ts[:]...), nil
}

func responsePayload(r Response) ([]byte, error) {
	if r.Version != ProtocolVersion || r.Initiator == "" || r.Responder == "" ||
		r.Initiator == r.Responder || len(r.InitiatorEphemeral) != 32 ||
		len(r.ResponderEphemeral) != 32 || r.OfferNonce == [NonceSize]byte{} ||
		r.Nonce == [NonceSize]byte{} || r.CreatedAt.IsZero() {
		return nil, ErrInvalidOffer
	}
	b := append([]byte(nil), []byte(protocolLabel)...)
	var v [2]byte
	binary.BigEndian.PutUint16(v[:], r.Version)
	b = append(b, v[:]...)
	b = appendField(b, []byte("RESPONSE"))
	b = appendField(b, []byte(r.Initiator))
	b = appendField(b, []byte(r.Responder))
	b = appendField(b, r.InitiatorEphemeral)
	b = appendField(b, r.ResponderEphemeral)
	b = append(b, r.OfferNonce[:]...)
	b = append(b, r.Nonce[:]...)
	var ts [8]byte
	binary.BigEndian.PutUint64(ts[:], uint64(r.CreatedAt.UTC().UnixNano()))
	return append(b, ts[:]...), nil
}

func cloneOffer(o Offer) Offer {
	o.EphemeralKey = append([]byte(nil), o.EphemeralKey...)
	o.Signature = append([]byte(nil), o.Signature...)
	return o
}

func NewInitiator(local *identity.Identity, peerID string) (*Initiator, Offer, error) {
	if local == nil || local.NodeID() == "" || peerID == "" || peerID == local.NodeID() {
		return nil, Offer{}, ErrPeerIdentity
	}
	curve := ecdh.X25519()
	private, err := curve.GenerateKey(rand.Reader)
	if err != nil {
		return nil, Offer{}, fmt.Errorf("generate ephemeral X25519 key: %w", err)
	}
	o := Offer{Version: ProtocolVersion, Initiator: local.NodeID(), Responder: peerID,
		EphemeralKey: append([]byte(nil), private.PublicKey().Bytes()...), CreatedAt: time.Now().UTC()}
	if _, err := rand.Read(o.Nonce[:]); err != nil {
		return nil, Offer{}, err
	}
	payload, err := offerPayload(o)
	if err != nil {
		return nil, Offer{}, err
	}
	o.Signature, err = local.Sign(payload)
	if err != nil {
		return nil, Offer{}, err
	}
	storedOffer := cloneOffer(o)
	returnedOffer := cloneOffer(o)
	return &Initiator{local: local, peerID: peerID, private: private, offer: storedOffer}, returnedOffer, nil
}

func verifyOffer(o Offer, expectedInitiator, expectedResponder string, now time.Time) error {
	if o.Initiator != expectedInitiator || o.Responder != expectedResponder ||
		expectedInitiator == "" || expectedResponder == "" || expectedInitiator == expectedResponder {
		return ErrPeerIdentity
	}
	if len(o.Signature) != 64 {
		return ErrSignature
	}
	if o.CreatedAt.IsZero() || o.CreatedAt.After(now.Add(30*time.Second)) {
		return ErrInvalidOffer
	}
	if !now.Before(o.CreatedAt.Add(DefaultOfferTTL)) {
		return ErrExpiredOffer
	}
	if len(o.EphemeralKey) != 32 || o.Nonce == [NonceSize]byte{} {
		return ErrInvalidOffer
	}
	// The initiator's public key is carried separately by the authenticated peer directory.
	return nil
}

// Accept verifies the signed offer against the previously trusted initiator public key.
func Accept(responder *identity.Identity, offer Offer, initiatorPublicKey []byte) (*Session, Response, error) {
	if responder == nil {
		return nil, Response{}, ErrPeerIdentity
	}
	if err := verifyOffer(offer, offer.Initiator, responder.NodeID(), time.Now()); err != nil {
		return nil, Response{}, err
	}
	derivedID, err := identity.NodeIDFromPublicKey(initiatorPublicKey)
	if err != nil || derivedID != offer.Initiator {
		return nil, Response{}, ErrPeerIdentity
	}
	payload, err := offerPayload(offer)
	if err != nil {
		return nil, Response{}, err
	}
	if !identity.Verify(initiatorPublicKey, payload, offer.Signature) {
		return nil, Response{}, ErrSignature
	}

	curve := ecdh.X25519()
	peerEphemeral, err := curve.NewPublicKey(offer.EphemeralKey)
	if err != nil {
		return nil, Response{}, ErrInvalidOffer
	}
	private, err := curve.GenerateKey(rand.Reader)
	if err != nil {
		return nil, Response{}, err
	}
	shared, err := private.ECDH(peerEphemeral)
	if err != nil {
		return nil, Response{}, err
	}
	defer clear(shared)

	r := Response{Version: ProtocolVersion, Initiator: offer.Initiator, Responder: offer.Responder,
		InitiatorEphemeral: append([]byte(nil), offer.EphemeralKey...),
		ResponderEphemeral: append([]byte(nil), private.PublicKey().Bytes()...),
		OfferNonce:         offer.Nonce, CreatedAt: time.Now().UTC()}
	if _, err := rand.Read(r.Nonce[:]); err != nil {
		return nil, Response{}, err
	}
	transcript, err := responsePayload(r)
	if err != nil {
		return nil, Response{}, err
	}
	r.Signature, err = responder.Sign(transcript)
	if err != nil {
		return nil, Response{}, err
	}
	session, err := newSession(shared, transcript, false)
	if err != nil {
		return nil, Response{}, err
	}
	return session, r, nil
}

func (i *Initiator) Complete(response Response, responderPublicKey []byte) (*Session, error) {
	if i == nil {
		return nil, ErrInvalidOffer
	}
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.used {
		return nil, ErrClosed
	}
	if response.Initiator != i.local.NodeID() || response.Responder != i.peerID ||
		response.Version != ProtocolVersion || response.OfferNonce != i.offer.Nonce ||
		!equalBytes(response.InitiatorEphemeral, i.offer.EphemeralKey) {
		return nil, ErrPeerIdentity
	}
	peerID, err := identity.NodeIDFromPublicKey(responderPublicKey)
	if err != nil || peerID != i.peerID {
		return nil, ErrPeerIdentity
	}
	payload, err := responsePayload(response)
	if err != nil {
		return nil, err
	}
	if len(response.Signature) != 64 || !identity.Verify(responderPublicKey, payload, response.Signature) {
		return nil, ErrSignature
	}
	now := time.Now()
	if response.CreatedAt.IsZero() || response.CreatedAt.After(now.Add(30*time.Second)) ||
		!now.Before(response.CreatedAt.Add(DefaultOfferTTL)) ||
		!now.Before(i.offer.CreatedAt.Add(DefaultOfferTTL)) {
		return nil, ErrExpiredOffer
	}
	curve := ecdh.X25519()
	peerEphemeral, err := curve.NewPublicKey(response.ResponderEphemeral)
	if err != nil {
		return nil, ErrInvalidOffer
	}
	shared, err := i.private.ECDH(peerEphemeral)
	if err != nil {
		return nil, err
	}
	defer clear(shared)
	session, err := newSession(shared, payload, true)
	if err != nil {
		return nil, err
	}
	i.used = true
	return session, nil
}

func equalBytes(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	var diff byte
	for n := range a {
		diff |= a[n] ^ b[n]
	}
	return diff == 0
}

func hkdfExpand(secret, salt, info []byte, length int) []byte {
	extract := hmac.New(sha256.New, salt)
	_, _ = extract.Write(secret)
	prk := extract.Sum(nil)
	defer clear(prk)
	out := make([]byte, 0, length)
	var previous []byte
	for counter := byte(1); len(out) < length; counter++ {
		m := hmac.New(sha256.New, prk)
		_, _ = m.Write(previous)
		_, _ = m.Write(info)
		_, _ = m.Write([]byte{counter})
		previous = m.Sum(nil)
		out = append(out, previous...)
	}
	clear(previous)
	return out[:length]
}

func newSession(shared, transcript []byte, initiator bool) (*Session, error) {
	salt := sha256.Sum256(transcript)
	material := hkdfExpand(shared, salt[:], []byte(protocolLabel+"KEYS"), 72)
	defer clear(material)
	blockA, err := aes.NewCipher(material[:32])
	if err != nil {
		return nil, err
	}
	blockB, err := aes.NewCipher(material[32:64])
	if err != nil {
		return nil, err
	}
	aeadA, err := cipher.NewGCM(blockA)
	if err != nil {
		return nil, err
	}
	aeadB, err := cipher.NewGCM(blockB)
	if err != nil {
		return nil, err
	}
	s := &Session{}
	if initiator {
		s.send, s.recv = aeadA, aeadB
		copy(s.sendPrefix[:], material[64:68])
		copy(s.recvPrefix[:], material[68:72])
	} else {
		s.send, s.recv = aeadB, aeadA
		copy(s.sendPrefix[:], material[68:72])
		copy(s.recvPrefix[:], material[64:68])
	}
	return s, nil
}

func frameNonce(prefix [4]byte, sequence uint64) []byte {
	n := make([]byte, 12)
	copy(n[:4], prefix[:])
	binary.BigEndian.PutUint64(n[4:], sequence)
	return n
}

func frameAAD(sequence uint64, aad []byte) []byte {
	out := make([]byte, 8, 8+len(aad))
	binary.BigEndian.PutUint64(out, sequence)
	return append(out, aad...)
}

// Encrypt seals one message. Frames must be delivered in order for this session.
func (s *Session) Encrypt(plaintext, aad []byte) (Frame, error) {
	if s == nil {
		return Frame{}, ErrClosed
	}
	if len(plaintext) > MaxMessageSize {
		return Frame{}, ErrMessageTooLarge
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return Frame{}, ErrClosed
	}
	if s.sendSeq == ^uint64(0) {
		s.closed = true
		return Frame{}, ErrSequence
	}
	seq := s.sendSeq
	ciphertext := s.send.Seal(nil, frameNonce(s.sendPrefix, seq), plaintext, frameAAD(seq, aad))
	s.sendSeq++
	return Frame{Sequence: seq, Ciphertext: ciphertext}, nil
}

// Decrypt authenticates a frame and rejects replayed or out-of-order sequence numbers.
func (s *Session) Decrypt(frame Frame, aad []byte) ([]byte, error) {
	if s == nil {
		return nil, ErrClosed
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.recv == nil {
		return nil, ErrClosed
	}
	if len(frame.Ciphertext) > MaxMessageSize+s.recv.Overhead() {
		return nil, ErrMessageTooLarge
	}
	if frame.Sequence != s.recvSeq || s.recvSeq == ^uint64(0) {
		return nil, ErrSequence
	}
	plain, err := s.recv.Open(nil, frameNonce(s.recvPrefix, frame.Sequence), frame.Ciphertext, frameAAD(frame.Sequence, aad))
	if err != nil {
		return nil, errors.New("secure-channel authentication failed")
	}
	s.recvSeq++
	return plain, nil
}

func (s *Session) Close() {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
	s.send, s.recv = nil, nil
	clear(s.sendPrefix[:])
	clear(s.recvPrefix[:])
}
