// Package ledger implements signed/encrypted smart grid relay transactions,
// cryptographic blocks with Merkle roots, full-client ledgers, and light-client header stores.
package ledger

import (
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/dimisik/smartgrid-blockchain-protection/pkg/crypto"
)

// TxType identifies the smart grid protection data exchange purpose.
type TxType string

const (
	TxMeasurement  TxType = "MEASUREMENT"   // Real-time DER/relay measurement (e.g., active power, fault current)
	TxRelaySetting TxType = "RELAY_SETTING" // Substation APPMS -> Relay setting group update
	TxSidechainFwd TxType = "SIDECHAIN_FWD" // Leader forwarding verified sidechain block summary to Mainchain
)

// RelayMeasurementPayload carries telemetry sent from a DER/relay to the substation APPMS.
type RelayMeasurementPayload struct {
	DeviceID      string  `json:"device_id"`
	SimTimeSec    float64 `json:"sim_time_sec"`
	ActivePowerMW float64 `json:"active_power_mw"`
	BreakerClosed bool    `json:"breaker_closed"`
}

// RelaySettingPayload carries an adaptive protection setting group command from APPMS.
type RelaySettingPayload struct {
	TargetRelayID string  `json:"target_relay_id"`
	SettingGroup  int     `json:"setting_group"`
	PickupAmps    float64 `json:"pickup_amps"`
	TimeDial      float64 `json:"time_dial"`
	Reason        string  `json:"reason"`
}

// Transaction is an authenticated, encrypted data exchange unit on a sidechain or mainchain.
// Follows Section III-B-1: payload is encrypted for Receiver, and header + payload hash is
// signed by Sender's private key.
type Transaction struct {
	ID            string `json:"id"`
	Type          TxType `json:"type"`
	ChainID       string `json:"chain_id"`
	SenderID      string `json:"sender_id"`
	ReceiverID    string `json:"receiver_id"`
	TimestampUnix int64  `json:"timestamp_unix"`
	// Encrypted payload fields (ECDH + AES-256-GCM)
	EphemeralPub []byte `json:"ephemeral_pub"`
	Nonce        []byte `json:"nonce"`
	Ciphertext   []byte `json:"ciphertext"`
	// Integrity & authenticity
	PayloadHash string `json:"payload_hash"` // SHA-256 of ciphertext
	Signature   []byte `json:"signature"`    // Sender ECDSA signature over signingBytes()
}

// signingBytes returns the canonical byte representation signed by SenderID.
func (tx *Transaction) signingBytes() []byte {
	raw := fmt.Sprintf("%s|%s|%s|%s|%d|%s",
		tx.Type, tx.ChainID, tx.SenderID, tx.ReceiverID, tx.TimestampUnix, tx.PayloadHash)
	return []byte(raw)
}

// HashBytes returns the raw 32-byte SHA-256 hash of the transaction (used as Merkle leaf).
func (tx *Transaction) HashBytes() []byte {
	b, _ := json.Marshal(tx)
	sum := sha256.Sum256(b)
	return sum[:]
}

// NewEncryptedTransaction encrypts payload for receiverPub and signs the transaction with sender.
func NewEncryptedTransaction(
	txType TxType,
	chainID string,
	sender *crypto.Identity,
	receiverID string,
	receiverPub *ecdsa.PublicKey,
	payloadObj interface{},
) (*Transaction, error) {
	plaintext, err := json.Marshal(payloadObj)
	if err != nil {
		return nil, err
	}
	ephPub, nonce, ct, err := crypto.EncryptFor(receiverPub, plaintext)
	if err != nil {
		return nil, err
	}
	tx := &Transaction{
		Type:          txType,
		ChainID:       chainID,
		SenderID:      sender.NodeID,
		ReceiverID:    receiverID,
		TimestampUnix: time.Now().UnixNano(),
		EphemeralPub:  ephPub,
		Nonce:         nonce,
		Ciphertext:    ct,
		PayloadHash:   crypto.HashHex(ct),
	}
	sig, err := sender.Sign(tx.signingBytes())
	if err != nil {
		return nil, err
	}
	tx.Signature = sig
	tx.ID = crypto.HashHex(tx.signingBytes())[:16]
	return tx, nil
}

// VerifyIntegrity validates both the payload hash and the sender's ECDSA digital signature.
func (tx *Transaction) VerifyIntegrity(senderPub *ecdsa.PublicKey) error {
	if tx == nil {
		return errors.New("nil transaction")
	}
	if crypto.HashHex(tx.Ciphertext) != tx.PayloadHash {
		return errors.New("payload hash mismatch: ciphertext tampered")
	}
	if !crypto.Verify(senderPub, tx.signingBytes(), tx.Signature) {
		return errors.New("invalid sender signature: authentication failed")
	}
	return nil
}

// DecryptPayload verifies sender signature and decrypts the ciphertext with receiver's private key.
func (tx *Transaction) DecryptPayload(senderPub *ecdsa.PublicKey, receiver *crypto.Identity, out interface{}) error {
	if err := tx.VerifyIntegrity(senderPub); err != nil {
		return err
	}
	plaintext, err := receiver.DecryptWith(tx.EphemeralPub, tx.Nonce, tx.Ciphertext)
	if err != nil {
		return fmt.Errorf("decryption failed: %w", err)
	}
	return json.Unmarshal(plaintext, out)
}
