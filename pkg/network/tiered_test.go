package network

import (
	"testing"

	"github.com/dimisik/smartgrid-blockchain-protection/pkg/ledger"
)

func TestEndToEndFigure4AdaptiveProtectionAndTamperDetection(t *testing.T) {
	grid, err := NewFigure4GridNetwork(0)
	if err != nil {
		t.Fatalf("NewFigure4GridNetwork: %v", err)
	}

	// Normal measurement (no drastic change) -> no setting group change
	upds, err := grid.ProcessDERMeasurement(ledger.RelayMeasurementPayload{
		DeviceID: "DER1", SimTimeSec: 1.0, ActivePowerMW: 1.9, BreakerClosed: true,
	})
	if err != nil {
		t.Fatalf("ProcessDERMeasurement normal: %v", err)
	}
	if len(upds) != 0 {
		t.Fatalf("expected 0 updates for minor change, got %d", len(upds))
	}

	// Drastic DER1 drop at t=3s -> R11 and R12 updated via Sidechain -> Mainchain -> Merkle Light-Client -> Sidechain
	upds, err = grid.ProcessDERMeasurement(ledger.RelayMeasurementPayload{
		DeviceID: "DER1", SimTimeSec: 3.0, ActivePowerMW: 0.4, BreakerClosed: true,
	})
	if err != nil {
		t.Fatalf("ProcessDERMeasurement DER1 drop: %v", err)
	}
	if len(upds) != 2 {
		t.Fatalf("expected 2 relay updates (R11, R12), got %d", len(upds))
	}
	sc1 := grid.Sidechains["sidechain-1"]
	if sc1.RelaySettings["R11"].SettingGroup != 3 || sc1.RelaySettings["R12"].SettingGroup != 3 {
		t.Fatalf("expected R11 & R12 in Setting Group 3, got %+v", sc1.RelaySettings)
	}

	// Drastic DER2 drop at t=6s -> R21 and R22 updated on sidechain-2
	upds2, err := grid.ProcessDERMeasurement(ledger.RelayMeasurementPayload{
		DeviceID: "DER2", SimTimeSec: 6.0, ActivePowerMW: 0.3, BreakerClosed: true,
	})
	if err != nil || len(upds2) != 2 {
		t.Fatalf("ProcessDERMeasurement DER2 drop: err=%v len=%d", err, len(upds2))
	}
	sc2 := grid.Sidechains["sidechain-2"]
	if sc2.RelaySettings["R21"].SettingGroup != 3 || sc2.RelaySettings["R22"].SettingGroup != 3 {
		t.Fatalf("expected R21 & R22 in Setting Group 3, got %+v", sc2.RelaySettings)
	}

	// Unknown device ID must return error cleanly
	if _, err := grid.ProcessDERMeasurement(ledger.RelayMeasurementPayload{DeviceID: "UNKNOWN"}); err == nil {
		t.Fatal("expected error for unknown device")
	}

	// Verify full ledger integrity across Mainchain and both Sidechains
	if err := grid.Mainchain.Nodes[0].Ledger.VerifyFullChain(); err != nil {
		t.Fatalf("mainchain verify failed: %v", err)
	}
	if err := sc1.Cluster.Nodes[0].Ledger.VerifyFullChain(); err != nil {
		t.Fatalf("sidechain-1 verify failed: %v", err)
	}

	// Tamper a historical block on sidechain-1 -> VerifyFullChain MUST detect it immediately
	sc1.Cluster.Nodes[0].Ledger.Blocks[1].Transactions[0].Ciphertext[0] ^= 0xFF
	if err := sc1.Cluster.Nodes[0].Ledger.VerifyFullChain(); err == nil {
		t.Fatal("expected VerifyFullChain to detect historical block tampering")
	}
}

func BenchmarkEndToEndTelemetryMeasurement(b *testing.B) {
	grid, _ := NewFigure4GridNetwork(0)
	m := ledger.RelayMeasurementPayload{
		DeviceID: "DER1", SimTimeSec: 1.0, ActivePowerMW: 2.0, BreakerClosed: true,
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := grid.ProcessDERMeasurement(m); err != nil {
			b.Fatal(err)
		}
	}
}
