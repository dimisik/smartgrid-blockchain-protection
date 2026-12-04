// Package crypto implements per-relay asymmetric identity keys (ECDSA P-256),
// hybrid ECDH + AES-256-GCM payload encryption, SHA-256 digital signatures,
// and Merkle trees with light-client inclusion proofs (Section III-B of the paper).
package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
)

// Identity represents a smart grid relay, DER, or substation cryptographic identity.
type Identity struct {
	NodeID     string
	PrivateKey *ecdsa.PrivateKey
	PublicKey  *ecdsa.PublicKey
}

// NewIdentity generates a fresh ECDSA P-256 keypair for a relay or substation node.
func NewIdentity(nodeID string) (*Identity, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	return &Identity{
		NodeID:     nodeID,
		PrivateKey: priv,
		PublicKey:  &priv.PublicKey,
	}, nil
}

// Sign computes a SHA-256 digest of data and signs it using the node's private key.
func (id *Identity) Sign(data []byte) ([]byte, error) {
	digest := sha256.Sum256(data)
	return ecdsa.SignASN1(rand.Reader, id.PrivateKey, digest[:])
}

// Verify checks an ASN.1 ECDSA signature over the SHA-256 digest of data.
func Verify(pub *ecdsa.PublicKey, data, sig []byte) bool {
	if pub == nil || len(sig) == 0 {
		return false
	}
	digest := sha256.Sum256(data)
	return ecdsa.VerifyASN1(pub, digest[:], sig)
}

// deriveSharedKey computes a 32-byte AES-256 key via P-256 ECDH + SHA-256 KDF.
func deriveSharedKey(priv *ecdsa.PrivateKey, peerPub *ecdsa.PublicKey) ([]byte, error) {
	if priv == nil || peerPub == nil {
		return nil, errors.New("missing key for ECDH")
	}
	x, _ := peerPub.Curve.ScalarMult(peerPub.X, peerPub.Y, priv.D.Bytes())
	if x == nil {
		return nil, errors.New("invalid ECDH point multiplication")
	}
	// Pad P-256 X-coordinate to fixed 32-byte big-endian representation before KDF
	padded := make([]byte, 32)
	xb := x.Bytes()
	copy(padded[32-len(xb):], xb)
	k := sha256.Sum256(padded)
	return k[:], nil
}

// EncryptFor encrypts plaintext for recipientPub using ephemeral-static ECDH + AES-256-GCM.
// Returns (ephemeralPubBytes, nonce, ciphertext).
func EncryptFor(recipientPub *ecdsa.PublicKey, plaintext []byte) ([]byte, []byte, []byte, error) {
	eph, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, nil, err
	}
	key, err := deriveSharedKey(eph, recipientPub)
	if err != nil {
		return nil, nil, nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, nil, nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, nil, nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, nil, nil, err
	}
	ct := gcm.Seal(nil, nonce, plaintext, nil)
	ephPubBytes := elliptic.Marshal(elliptic.P256(), eph.PublicKey.X, eph.PublicKey.Y)
	return ephPubBytes, nonce, ct, nil
}

// DecryptWith decrypts ciphertext encrypted via EncryptFor using the recipient's private key.
func (id *Identity) DecryptWith(ephPubBytes, nonce, ciphertext []byte) ([]byte, error) {
	x, y := elliptic.Unmarshal(elliptic.P256(), ephPubBytes)
	if x == nil {
		return nil, errors.New("invalid ephemeral public key")
	}
	ephPub := &ecdsa.PublicKey{Curve: elliptic.P256(), X: x, Y: y}
	key, err := deriveSharedKey(id.PrivateKey, ephPub)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return gcm.Open(nil, nonce, ciphertext, nil)
}

// HashHex returns the lowercase hex-encoded SHA-256 digest of data.
func HashHex(data []byte) string {
	h := sha256.Sum256(data)
	return hex.EncodeToString(h[:])
}
