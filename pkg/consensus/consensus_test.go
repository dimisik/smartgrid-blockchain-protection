package consensus

import (
	"fmt"
	"testing"

	"github.com/dimisik/smartgrid-blockchain-protection/pkg/crypto"
	"github.com/dimisik/smartgrid-blockchain-protection/pkg/ledger"
)

func newTestCluster(t *testing.T, n int) (*PBFTCluster, []*crypto.Identity) {
	t.Helper()
	ids := make([]*crypto.Identity, n)
	for i := 0; i < n; i++ {
		id, err := crypto.NewIdentity(fmt.Sprintf("R%d", i+1))
		if err != nil {
			t.Fatalf("NewIdentity: %v", err)
		}
		ids[i] = id
	}
	cluster, err := NewPBFTCluster("test-sc", ids, 0)
	if err != nil {
		t.Fatalf("NewPBFTCluster: %v", err)
	}
	return cluster, ids
}

func TestPBFTByzantineFaultToleranceThreshold(t *testing.T) {
	cluster, ids := newTestCluster(t, 4) // N = 4 -> tolerates m = 1 Byzantine node (quorum = 3)
	tx, err := ledger.NewEncryptedTransaction(
		ledger.TxMeasurement, "test-sc", ids[1], ids[0].NodeID, ids[0].PublicKey,
		ledger.RelayMeasurementPayload{DeviceID: "R2", ActivePowerMW: 1.5, BreakerClosed: true},
	)
	if err != nil {
		t.Fatalf("NewEncryptedTransaction: %v", err)
	}

	// Inject m = 1 Byzantine tampering node -> PBFT MUST still commit with 3/4 honest votes
	cluster.Nodes[3].Fault = ByzantineTamper
	res, err := cluster.ProposeAndCommit([]*ledger.Transaction{tx})
	if err != nil || !res.Committed {
		t.Fatalf("expected commit with m=1 faulty node in N=4, got err=%v", err)
	}
	if res.CommitVotes != 3 {
		t.Fatalf("expected 3 honest commit votes, got %d", res.CommitVotes)
	}

	// Inject m = 2 faulty nodes in N = 4 (violates N >= 3m+1) -> PBFT MUST reject
	cluster.Nodes[2].Fault = ByzantineSilent
	tx2, _ := ledger.NewEncryptedTransaction(
		ledger.TxMeasurement, "test-sc", ids[1], ids[0].NodeID, ids[0].PublicKey,
		ledger.RelayMeasurementPayload{DeviceID: "R2", ActivePowerMW: 0.2, BreakerClosed: true},
	)
	res2, err := cluster.ProposeAndCommit([]*ledger.Transaction{tx2})
	if err == nil || res2.Committed {
		t.Fatal("expected PBFT quorum failure when m=2 in N=4")
	}
}

func TestPBFTRejectsTamperedTransaction(t *testing.T) {
	cluster, ids := newTestCluster(t, 4)
	tx, err := ledger.NewEncryptedTransaction(
		ledger.TxMeasurement, "test-sc", ids[1], ids[0].NodeID, ids[0].PublicKey,
		ledger.RelayMeasurementPayload{DeviceID: "R2", ActivePowerMW: 1.5, BreakerClosed: true},
	)
	if err != nil {
		t.Fatalf("NewEncryptedTransaction: %v", err)
	}
	// Tamper ciphertext in flight -> all honest PBFT validators must reject PREPARE
	tx.Ciphertext[0] ^= 0xFF
	res, err := cluster.ProposeAndCommit([]*ledger.Transaction{tx})
	if err == nil || res.Committed {
		t.Fatal("expected PBFT to reject block containing tampered transaction")
	}
}

func TestPoWMiningAppendsValidBlock(t *testing.T) {
	chain := ledger.NewBlockchain("pow-test")
	res, err := MineBlockPoW(chain, "SUB1", nil, 2)
	if err != nil {
		t.Fatalf("MineBlockPoW: %v", err)
	}
	if res.Block.Header.Hash[:2] != "00" {
		t.Fatalf("expected hash prefix 00, got %s", res.Block.Header.Hash)
	}
	if err := chain.VerifyFullChain(); err != nil {
		t.Fatalf("VerifyFullChain failed: %v", err)
	}
}

func TestNewPBFTClusterRejectsTooFewNodes(t *testing.T) {
	ids := make([]*crypto.Identity, 3)
	for i := range ids {
		ids[i], _ = crypto.NewIdentity(fmt.Sprintf("R%d", i+1))
	}
	if _, err := NewPBFTCluster("too-small", ids, 0); err == nil {
		t.Fatal("expected error when creating PBFT cluster with <4 nodes")
	}
}

func BenchmarkPBFT4Nodes(b *testing.B) {
	ids := make([]*crypto.Identity, 4)
	for i := range ids {
		ids[i], _ = crypto.NewIdentity(fmt.Sprintf("R%d", i+1))
	}
	cluster, _ := NewPBFTCluster("bench-sc", ids, 0)
	tx, _ := ledger.NewEncryptedTransaction(
		ledger.TxMeasurement, "bench-sc", ids[1], ids[0].NodeID, ids[0].PublicKey,
		ledger.RelayMeasurementPayload{DeviceID: "R2", ActivePowerMW: 1.5, BreakerClosed: true},
	)
	batch := []*ledger.Transaction{tx}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := cluster.ProposeAndCommit(batch); err != nil {
			b.Fatal(err)
		}
	}
}
