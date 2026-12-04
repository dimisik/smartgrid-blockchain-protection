// Command gridchain-bench runs real Go benchmarks of the smart grid blockchain engines:
//  1. PBFT Scalability vs. Number of Relays N = 4..16 (Fig. 7 — O(N^2) consensus overhead)
//  2. PBFT Throughput & Latency vs. Block Batch Size (Fig. 6)
//  3. PBFT vs. Proof-of-Work (PoW) Consensus Comparison (Fig. 8)
package main

import (
	"encoding/json"
	"fmt"
	"log"
	"sync"
	"time"

	"github.com/dimisik/smartgrid-blockchain-protection/pkg/consensus"
	"github.com/dimisik/smartgrid-blockchain-protection/pkg/crypto"
	"github.com/dimisik/smartgrid-blockchain-protection/pkg/ledger"
)

func makeBatch(chainID string, sender, receiver *crypto.Identity, batchSize int) []*ledger.Transaction {
	txs := make([]*ledger.Transaction, batchSize)
	for i := 0; i < batchSize; i++ {
		tx, err := ledger.NewEncryptedTransaction(
			ledger.TxMeasurement, chainID, sender, receiver.NodeID, receiver.PublicKey,
			ledger.RelayMeasurementPayload{DeviceID: sender.NodeID, SimTimeSec: float64(i), ActivePowerMW: 1.8, BreakerClosed: true},
		)
		if err != nil {
			log.Fatal(err)
		}
		txs[i] = tx
	}
	return txs
}

func main() {
	fmt.Println("=== Smart Grid Blockchain Real Go Benchmarks (PBFT Scalability & PBFT vs PoW) ===")

	// 1. Scalability vs. Number of Relays (Fig. 7)
	fmt.Println("\n[Benchmark 1] PBFT Scalability vs. Number of Relays (batch=10 txs/block, 5 rounds)")
	fmt.Println("| Relays (N) | Quorum | P2P Msgs/Block | Avg Latency (ms) | Throughput (tx/sec) |")
	fmt.Println("| :---: | :---: | :---: | :---: | :---: |")
	for _, n := range []int{4, 7, 10, 13, 16} {
		ids := make([]*crypto.Identity, n)
		for i := 0; i < n; i++ {
			id, _ := crypto.NewIdentity(fmt.Sprintf("R%d", i+1))
			ids[i] = id
		}
		cluster, err := consensus.NewPBFTCluster(fmt.Sprintf("sc-n%d", n), ids, 0)
		if err != nil {
			log.Fatal(err)
		}
		const rounds = 5
		const batch = 10
		var totalDur time.Duration
		var msgs int
		for r := 0; r < rounds; r++ {
			txs := makeBatch(cluster.ChainID, ids[1], ids[0], batch)
			res, err := cluster.ProposeAndCommit(txs)
			if err != nil {
				log.Fatal(err)
			}
			totalDur += res.Elapsed
			msgs = res.MessagesSent
		}
		avgMs := float64(totalDur.Microseconds()) / float64(rounds) / 1000.0
		tps := float64(rounds*batch) / totalDur.Seconds()
		fmt.Printf("| %d | %d | %d | %.2f | %.1f |\n", n, cluster.Quorum(), msgs, avgMs, tps)
	}

	// 2. PBFT vs. Proof-of-Work Comparison (Fig. 8)
	fmt.Println("\n[Benchmark 2] Real PBFT (N=4) vs. Real SHA-256 PoW (batch=10 txs/block, 3 rounds)")
	fmt.Println("| Consensus | Avg Block Latency (ms) | Throughput (tx/sec) | Notes |")
	fmt.Println("| :--- | :---: | :---: | :--- |")

	ids4 := make([]*crypto.Identity, 4)
	for i := 0; i < 4; i++ {
		id, _ := crypto.NewIdentity(fmt.Sprintf("R%d", i+1))
		ids4[i] = id
	}
	pbftCluster, _ := consensus.NewPBFTCluster("pbft-cmp", ids4, 0)
	var pbftDur time.Duration
	for r := 0; r < 3; r++ {
		txs := makeBatch("pbft-cmp", ids4[1], ids4[0], 10)
		res, _ := pbftCluster.ProposeAndCommit(txs)
		pbftDur += res.Elapsed
	}
	fmt.Printf("| PBFT (N=4, 3-phase) | %.2f | %.1f | Quorum 3/4, low CPU |\n",
		float64(pbftDur.Microseconds())/3000.0, 30.0/pbftDur.Seconds())

	for _, diff := range []int{3, 4} {
		powChain := ledger.NewBlockchain(fmt.Sprintf("pow-d%d", diff))
		var powDur time.Duration
		var totalIters uint64
		for r := 0; r < 3; r++ {
			txs := makeBatch(powChain.ChainID, ids4[1], ids4[0], 10)
			res, err := consensus.MineBlockPoW(powChain, ids4[0].NodeID, txs, diff)
			if err != nil {
				log.Fatal(err)
			}
			powDur += res.Elapsed
			totalIters += res.Iterations
		}
		fmt.Printf("| PoW (SHA-256, %d hex zeros) | %.2f | %.1f | Avg %d hashes/block |\n",
			diff, float64(powDur.Microseconds())/3000.0, 30.0/powDur.Seconds(), totalIters/3)
	}

	// 3. Single Flat Chain (N=16) vs. Multi-Tiered Architecture (4 Parallel Sidechains of N=4 + Mainchain)
	fmt.Println("\n[Benchmark 3] Single Flat Chain (16 Relays) vs. Multi-Tiered Sidechains (4x4 Relays + Mainchain, 40 txs/round x 5 rounds)")
	fmt.Println("| Architecture | Total P2P Msgs/Round | Avg Round Latency (ms) | Aggregate Throughput (tx/sec) | Per-Relay Storage (KB) |")
	fmt.Println("| :--- | :---: | :---: | :---: | :---: |")

	const totalRelays = 16
	const benchRounds = 5
	const txsPerGroup = 10 // 40 total txs per round across 16 relays

	// (a) Single Flat Chain (all 16 relays validate every transaction)
	flatIDs := make([]*crypto.Identity, totalRelays)
	for i := 0; i < totalRelays; i++ {
		id, _ := crypto.NewIdentity(fmt.Sprintf("FlatR%d", i+1))
		flatIDs[i] = id
	}
	flatCluster, _ := consensus.NewPBFTCluster("flat-16", flatIDs, 0)
	var flatDur time.Duration
	var flatMsgs int
	for r := 0; r < benchRounds; r++ {
		txs := makeBatch("flat-16", flatIDs[1], flatIDs[0], txsPerGroup*4)
		res, err := flatCluster.ProposeAndCommit(txs)
		if err != nil {
			log.Fatal(err)
		}
		flatDur += res.Elapsed
		flatMsgs = res.MessagesSent
	}
	flatLedgerBytes, _ := json.Marshal(flatCluster.Nodes[0].Ledger.Blocks)
	fmt.Printf("| Single Flat Chain (N=16) | %d | %.2f | %.1f | %.1f |\n",
		flatMsgs,
		float64(flatDur.Microseconds())/float64(benchRounds)/1000.0,
		float64(benchRounds*txsPerGroup*4)/flatDur.Seconds(),
		float64(len(flatLedgerBytes))/1024.0,
	)

	// (b) Multi-Tiered: 4 parallel Sidechains (N=4 each) + Mainchain (4 Substation nodes)
	subIDs := make([]*crypto.Identity, 4)
	for i := 0; i < 4; i++ {
		id, _ := crypto.NewIdentity(fmt.Sprintf("Sub%d", i+1))
		subIDs[i] = id
	}
	mainCluster, _ := consensus.NewPBFTCluster("mainchain", subIDs, 0)
	scClusters := make([]*consensus.PBFTCluster, 4)
	scIDs := make([][]*crypto.Identity, 4)
	for s := 0; s < 4; s++ {
		ids := make([]*crypto.Identity, 4)
		for i := 0; i < 4; i++ {
			id, _ := crypto.NewIdentity(fmt.Sprintf("SC%d-R%d", s+1, i+1))
			ids[i] = id
		}
		cl, _ := consensus.NewPBFTCluster(fmt.Sprintf("sc-%d", s+1), ids, 0)
		mainCluster.RegisterExternalKey(ids[0].NodeID, ids[0].PublicKey)
		scClusters[s] = cl
		scIDs[s] = ids
	}

	var tieredDur time.Duration
	var tieredMsgs int
	for r := 0; r < benchRounds; r++ {
		t0 := time.Now()
		var wg sync.WaitGroup
		var msgMu sync.Mutex
		roundMsgs := 0
		fwdTxs := make([]*ledger.Transaction, 4)

		for s := 0; s < 4; s++ {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				txs := makeBatch(scClusters[idx].ChainID, scIDs[idx][1], scIDs[idx][0], txsPerGroup)
				res, err := scClusters[idx].ProposeAndCommit(txs)
				if err != nil {
					log.Fatal(err)
				}
				// Leader forwards compact summary TX to Mainchain
				fwd, err := ledger.NewEncryptedTransaction(
					ledger.TxSidechainFwd, "mainchain", scIDs[idx][0], subIDs[0].NodeID, subIDs[0].PublicKey,
					ledger.RelayMeasurementPayload{DeviceID: scIDs[idx][0].NodeID, SimTimeSec: float64(r), ActivePowerMW: 1.8, BreakerClosed: true},
				)
				if err != nil {
					log.Fatal(err)
				}
				fwdTxs[idx] = fwd
				msgMu.Lock()
				roundMsgs += res.MessagesSent
				msgMu.Unlock()
			}(s)
		}
		wg.Wait()

		mRes, err := mainCluster.ProposeAndCommit(fwdTxs)
		if err != nil {
			log.Fatal(err)
		}
		roundMsgs += mRes.MessagesSent
		tieredDur += time.Since(t0)
		tieredMsgs = roundMsgs
	}

	// Regular sidechain relay stores ONLY its local sidechain ledger (1/4 of grid txs)
	scLedgerBytes, _ := json.Marshal(scClusters[0].Nodes[1].Ledger.Blocks)
	fmt.Printf("| Multi-Tiered (4x4 SC + Main) | %d | %.2f | %.1f | %.1f |\n",
		tieredMsgs,
		float64(tieredDur.Microseconds())/float64(benchRounds)/1000.0,
		float64(benchRounds*txsPerGroup*4)/tieredDur.Seconds(),
		float64(len(scLedgerBytes))/1024.0,
	)
}
