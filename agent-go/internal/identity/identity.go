package identity

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
)

const signatureContext = "FH-NETWORK-IDENTITY-V1\x00"

type Identity struct {
	privateKey ed25519.PrivateKey
	publicKey  ed25519.PublicKey
	nodeID     string
}

func Generate() (*Identity, error) {
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}

	nodeID, err := NodeIDFromPublicKey(publicKey)
	if err != nil {
		return nil, err
	}

	return &Identity{
		privateKey: privateKey,
		publicKey:  publicKey,
		nodeID:     nodeID,
	}, nil
}

func NodeIDFromPublicKey(publicKey []byte) (string, error) {
	if len(publicKey) != ed25519.PublicKeySize {
		return "", errors.New("invalid Ed25519 public key")
	}

	sum := sha256.Sum256(publicKey)
	return hex.EncodeToString(sum[:]), nil
}

func (i *Identity) NodeID() string {
	if i == nil {
		return ""
	}
	return i.nodeID
}

func (i *Identity) PublicKey() []byte {
	if i == nil {
		return nil
	}
	return append([]byte(nil), i.publicKey...)
}

func (i *Identity) Sign(message []byte) ([]byte, error) {
	if i == nil || len(i.privateKey) != ed25519.PrivateKeySize {
		return nil, errors.New("identity is not initialized")
	}

	payload := append([]byte(signatureContext), message...)
	return ed25519.Sign(i.privateKey, payload), nil
}

func Verify(publicKey, message, signature []byte) bool {
	if len(publicKey) != ed25519.PublicKeySize {
		return false
	}
	if len(signature) != ed25519.SignatureSize {
		return false
	}

	payload := append([]byte(signatureContext), message...)
	return ed25519.Verify(ed25519.PublicKey(publicKey), payload, signature)
}
