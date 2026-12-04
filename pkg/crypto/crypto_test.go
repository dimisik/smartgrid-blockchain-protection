package crypto

import (
	"bytes"
	"crypto/sha256"
	"testing"
)

func TestEncryptSignAndTamperDetection(t *testing.T) {
	sender, err := NewIdentity("DER1")
	if err != nil {
		t.Fatalf("NewIdentity sender: %v", err)
	}
	receiver, err := NewIdentity("SUB1")
	if err != nil {
		t.Fatalf("NewIdentity receiver: %v", err)
	}

	msg := []byte(`{"device":"DER1","active_power_mw":0.4}`)
	eph, nonce, ct, err := EncryptFor(receiver.PublicKey, msg)
	if err != nil {
		t.Fatalf("EncryptFor: %v", err)
	}
	dec, err := receiver.DecryptWith(eph, nonce, ct)
	if err != nil {
		t.Fatalf("DecryptWith: %v", err)
	}
	if !bytes.Equal(dec, msg) {
		t.Fatalf("decrypted mismatch: got %q, want %q", dec, msg)
	}

	sig, err := sender.Sign(ct)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if !Verify(sender.PublicKey, ct, sig) {
		t.Fatal("expected valid signature")
	}

	// Tamper ciphertext -> both signature and AES-GCM decryption must fail
	ct[0] ^= 0x01
	if Verify(sender.PublicKey, ct, sig) {
		t.Fatal("tampered ciphertext should fail signature verification")
	}
	if _, err := receiver.DecryptWith(eph, nonce, ct); err == nil {
		t.Fatal("tampered ciphertext should fail AES-GCM authentication")
	}
}

func TestMerkleTreeAndLightClientProof(t *testing.T) {
	items := []string{"tx0", "tx1", "tx2", "tx3", "tx4"}
	leaves := make([][]byte, len(items))
	for i, s := range items {
		h := sha256.Sum256([]byte(s))
		leaves[i] = h[:]
	}
	root := ComputeMerkleRoot(leaves)

	for i := range leaves {
		proof := BuildMerkleProof(leaves, i)
		if !VerifyMerkleProof(leaves[i], proof, root) {
			t.Fatalf("Merkle proof failed for leaf %d", i)
		}
	}

	fake := sha256.Sum256([]byte("forged-tx"))
	proof0 := BuildMerkleProof(leaves, 0)
	if VerifyMerkleProof(fake[:], proof0, root) {
		t.Fatal("forged transaction must fail Merkle proof verification")
	}
}
