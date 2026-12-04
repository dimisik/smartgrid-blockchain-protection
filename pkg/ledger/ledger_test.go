package ledger

import (
	"crypto/ecdsa"
	"testing"

	"github.com/dimisik/smartgrid-blockchain-protection/pkg/crypto"
)

func TestTransactionLifecycleAndErrorPaths(t *testing.T) {
	sender, err := crypto.NewIdentity("R11")
	if err != nil {
		t.Fatalf("NewIdentity sender: %v", err)
	}
	receiver, err := crypto.NewIdentity("SUB1")
	if err != nil {
		t.Fatalf("NewIdentity receiver: %v", err)
	}
	bystander, err := crypto.NewIdentity("R22")
	if err != nil {
		t.Fatalf("NewIdentity bystander: %v", err)
	}

	in := RelayMeasurementPayload{
		DeviceID:      "R11",
		SimTimeSec:    2.5,
		ActivePowerMW: 1.75,
		BreakerClosed: true,
	}
	tx, err := NewEncryptedTransaction(TxMeasurement, "sidechain-1", sender, receiver.NodeID, receiver.PublicKey, in)
	if err != nil {
		t.Fatalf("NewEncryptedTransaction: %v", err)
	}

	var out RelayMeasurementPayload
	if err := tx.DecryptPayload(sender.PublicKey, receiver, &out); err != nil {
		t.Fatalf("DecryptPayload failed: %v", err)
	}
	if out != in {
		t.Fatalf("payload mismatch: got %+v, want %+v", out, in)
	}

	// Wrong recipient private key must fail AES-GCM decryption
	var wrongOut RelayMeasurementPayload
	if err := tx.DecryptPayload(sender.PublicKey, bystander, &wrongOut); err == nil {
		t.Fatal("expected decryption with wrong private key to fail")
	}

	// Nil transaction integrity check must fail
	var nilTx *Transaction
	if err := nilTx.VerifyIntegrity(sender.PublicKey); err == nil {
		t.Fatal("expected nil transaction verification to fail")
	}

	// Forged signature must fail verification
	badSigTx := *tx
	badSigTx.Signature = []byte("invalid-der-sig")
	if err := badSigTx.VerifyIntegrity(sender.PublicKey); err == nil {
		t.Fatal("expected invalid signature to fail verification")
	}
}

func TestBlockchainAppendValidationAndTamperChecks(t *testing.T) {
	r1, _ := crypto.NewIdentity("R1")
	r2, _ := crypto.NewIdentity("R2")
	unknown, _ := crypto.NewIdentity("ROGUE")
	pubs := map[string]*ecdsa.PublicKey{
		r1.NodeID: r1.PublicKey,
		r2.NodeID: r2.PublicKey,
	}

	bc := NewBlockchain("sidechain-1")
	if bc.Height() != 1 || bc.Tip().Header.Index != 0 {
		t.Fatalf("unexpected genesis state: height=%d index=%d", bc.Height(), bc.Tip().Header.Index)
	}
	if err := bc.VerifyFullChain(); err != nil {
		t.Fatalf("genesis VerifyFullChain: %v", err)
	}

	tx1, _ := NewEncryptedTransaction(TxMeasurement, "sidechain-1", r1, r2.NodeID, r2.PublicKey,
		RelayMeasurementPayload{DeviceID: "R1", ActivePowerMW: 1.2, BreakerClosed: true})

	// 1. Wrong block index rejected
	badIdx := NewBlock(5, "sidechain-1", bc.Tip().Header.Hash, r1.NodeID, []*Transaction{tx1})
	if err := bc.Append(badIdx, pubs); err == nil {
		t.Fatal("expected wrong block index to fail Append")
	}

	// 2. Broken PrevHash rejected
	badPrev := NewBlock(1, "sidechain-1", "deadbeef", r1.NodeID, []*Transaction{tx1})
	if err := bc.Append(badPrev, pubs); err == nil {
		t.Fatal("expected broken PrevHash to fail Append")
	}

	// 3. Tampered header hash rejected
	badHdr := NewBlock(1, "sidechain-1", bc.Tip().Header.Hash, r1.NodeID, []*Transaction{tx1})
	badHdr.Header.Hash = "0000tampered"
	if err := bc.Append(badHdr, pubs); err == nil {
		t.Fatal("expected tampered header hash to fail Append")
	}

	// 4. Unknown transaction sender rejected
	rogueTx, _ := NewEncryptedTransaction(TxMeasurement, "sidechain-1", unknown, r2.NodeID, r2.PublicKey,
		RelayMeasurementPayload{DeviceID: "ROGUE", ActivePowerMW: 0.0, BreakerClosed: false})
	rogueBlk := NewBlock(1, "sidechain-1", bc.Tip().Header.Hash, r1.NodeID, []*Transaction{rogueTx})
	if err := bc.Append(rogueBlk, pubs); err == nil {
		t.Fatal("expected unknown sender block to fail Append")
	}

	// 5. Tampered MerkleRoot (recomputed header hash over wrong root) rejected
	badMerkle := NewBlock(1, "sidechain-1", bc.Tip().Header.Hash, r1.NodeID, []*Transaction{tx1})
	badMerkle.Header.MerkleRoot = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
	badMerkle.Header.Hash = badMerkle.Header.ComputeHash()
	if err := bc.Append(badMerkle, pubs); err == nil {
		t.Fatal("expected MerkleRoot mismatch to fail Append")
	}

	// 6. Valid block succeeds
	goodBlk := NewBlock(1, "sidechain-1", bc.Tip().Header.Hash, r1.NodeID, []*Transaction{tx1})
	if err := bc.Append(goodBlk, pubs); err != nil {
		t.Fatalf("valid block Append failed: %v", err)
	}
	if bc.Height() != 2 {
		t.Fatalf("expected height 2, got %d", bc.Height())
	}
}

func TestLightClientHeaderStoreAndOddLeafInclusion(t *testing.T) {
	sub, _ := crypto.NewIdentity("SUB1")
	r11, _ := crypto.NewIdentity("R11")
	pubs := map[string]*ecdsa.PublicKey{sub.NodeID: sub.PublicKey}

	mc := NewBlockchain("mainchain")
	lc := NewLightClientStore("mainchain", mc.Tip().Header)

	// Create 3 transactions (odd count exercises Merkle duplicate-last-leaf padding)
	txs := make([]*Transaction, 3)
	leaves := make([][]byte, 3)
	for i := 0; i < 3; i++ {
		tx, err := NewEncryptedTransaction(TxRelaySetting, "mainchain", sub, r11.NodeID, r11.PublicKey,
			RelaySettingPayload{TargetRelayID: "R11", SettingGroup: i + 1, PickupAmps: 300, TimeDial: 0.25})
		if err != nil {
			t.Fatalf("NewEncryptedTransaction %d: %v", i, err)
		}
		txs[i] = tx
		leaves[i] = tx.HashBytes()
	}

	blk := NewBlock(1, "mainchain", mc.Tip().Header.Hash, sub.NodeID, txs)
	if err := mc.Append(blk, pubs); err != nil {
		t.Fatalf("mc.Append: %v", err)
	}

	// Reject out-of-order header on LightClientStore
	badHdr := blk.Header
	badHdr.Index = 99
	if err := lc.AppendHeader(badHdr); err == nil {
		t.Fatal("expected out-of-order header to fail AppendHeader")
	}

	if err := lc.AppendHeader(blk.Header); err != nil {
		t.Fatalf("lc.AppendHeader: %v", err)
	}

	for i, tx := range txs {
		proof := crypto.BuildMerkleProof(leaves, i)
		if !lc.VerifyTxInclusion(1, tx, proof) {
			t.Fatalf("VerifyTxInclusion failed for tx %d", i)
		}
	}
	if lc.VerifyTxInclusion(99, txs[0], nil) {
		t.Fatal("expected out-of-range blockIndex to return false")
	}
}
