// Command gridchain-demo runs the end-to-end Adaptive Protection Platform (APP)
// scenario (Section V, Fig. 4) and live security attack validations (Section IV).
package main

import (
	"fmt"
	"log"
	"time"

	"github.com/dimisik/smartgrid-blockchain-protection/pkg/consensus"
	"github.com/dimisik/smartgrid-blockchain-protection/pkg/crypto"
	"github.com/dimisik/smartgrid-blockchain-protection/pkg/ledger"
	"github.com/dimisik/smartgrid-blockchain-protection/pkg/network"
)

func main() {
	fmt.Println("=== Smart Grid Multi-Tiered Blockchain Adaptive Protection Demo (IEEE CCNC) ===")

	grid, err := network.NewFigure4GridNetwork(1 * time.Millisecond)
	if err != nil {
		log.Fatalf("init grid network: %v", err)
	}

	// 1. Live Figure 4(b) Adaptive Protection Scenario
	events := []ledger.RelayMeasurementPayload{
		{DeviceID: "DER1", SimTimeSec: 1.0, ActivePowerMW: 2.0, BreakerClosed: true},
		{DeviceID: "DER1", SimTimeSec: 3.0, ActivePowerMW: 0.4, BreakerClosed: true}, // Drastic drop -> R11, R12 update
		{DeviceID: "DER2", SimTimeSec: 4.5, ActivePowerMW: 1.9, BreakerClosed: true},
		{DeviceID: "DER2", SimTimeSec: 6.0, ActivePowerMW: 0.3, BreakerClosed: true}, // Drastic drop -> R21, R22 update
	}

	fmt.Println("\n[1] End-to-End Adaptive Protection Workflow (Sidechain PBFT -> Mainchain PBFT -> Merkle Light-Client -> Relay Setting Group)")
	for _, ev := range events {
		t0 := time.Now()
		updates, err := grid.ProcessDERMeasurement(ev)
		if err != nil {
			log.Fatalf("measurement error: %v", err)
		}
		fmt.Printf("  t=%.1fs | %s active power = %.2f MW | end-to-end=%v | setting updates=%d\n",
			ev.SimTimeSec, ev.DeviceID, ev.ActivePowerMW, time.Since(t0).Round(time.Microsecond), len(updates))
		for _, u := range updates {
			fmt.Printf("     -> Relay %-3s updated to Setting Group %d (Pickup=%.0f A, TimeDial=%.2f)\n",
				u.TargetRelayID, u.SettingGroup, u.PickupAmps, u.TimeDial)
		}
	}

	// 2. Security Validation (Section IV)
	fmt.Println("\n[2] Live Security Attack Validation")

	// (a) False Data Injection (ciphertext tampering)
	sc1 := grid.Sidechains["sidechain-1"]
	tx, _ := ledger.NewEncryptedTransaction(
		ledger.TxMeasurement, sc1.ID, sc1.NodesByID["DER1"], sc1.Leader.NodeID, sc1.Leader.PublicKey,
		ledger.RelayMeasurementPayload{DeviceID: "DER1", SimTimeSec: 7.0, ActivePowerMW: 1.5, BreakerClosed: true},
	)
	tx.Ciphertext[0] ^= 0xFF // Tamper payload in transit
	if err := tx.VerifyIntegrity(sc1.NodesByID["DER1"].PublicKey); err != nil {
		fmt.Printf("  [PASS] False Data Injection blocked: %v\n", err)
	}

	// (b) Impersonation / MITM (rogue key claiming to be DER1)
	attacker, _ := crypto.NewIdentity("DER1")
	forgedTx, _ := ledger.NewEncryptedTransaction(
		ledger.TxMeasurement, sc1.ID, attacker, sc1.Leader.NodeID, sc1.Leader.PublicKey,
		ledger.RelayMeasurementPayload{DeviceID: "DER1", SimTimeSec: 8.0, ActivePowerMW: 0.0, BreakerClosed: false},
	)
	if err := forgedTx.VerifyIntegrity(sc1.NodesByID["DER1"].PublicKey); err != nil {
		fmt.Printf("  [PASS] Impersonation / MITM blocked: %v\n", err)
	}

	// (c) Byzantine Relay Node Tolerance (m = 1 faulty node in N = 4 sidechain: N >= 3m + 1)
	sc1.Cluster.Nodes[2].Fault = consensus.ByzantineTamper
	validTx, _ := ledger.NewEncryptedTransaction(
		ledger.TxMeasurement, sc1.ID, sc1.NodesByID["R12"], sc1.Leader.NodeID, sc1.Leader.PublicKey,
		ledger.RelayMeasurementPayload{DeviceID: "R12", SimTimeSec: 9.0, ActivePowerMW: 1.8, BreakerClosed: true},
	)
	res, err := sc1.Cluster.ProposeAndCommit([]*ledger.Transaction{validTx})
	if err == nil && res.Committed {
		fmt.Printf("  [PASS] Byzantine Tolerance (m=1, N=4): PBFT committed with %d/%d honest votes\n", res.CommitVotes, len(sc1.Cluster.Nodes))
	}

	// (d) Full Cryptographic Ledger Integrity Check
	if err := grid.Mainchain.Nodes[0].Ledger.VerifyFullChain(); err == nil {
		fmt.Printf("  [PASS] Mainchain integrity verified (%d blocks, Leader light-client headers=%d)\n",
			grid.Mainchain.Nodes[0].Ledger.Height(), len(sc1.MainchainLightView.Headers))
	}
}
