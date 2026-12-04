package appms

import (
	"testing"

	"github.com/dimisik/smartgrid-blockchain-protection/pkg/ledger"
)

func TestProtectionManagerThresholdsAndSettingGroups(t *testing.T) {
	pm := NewDefaultAPPMS()
	if len(pm.Relays) != 6 {
		t.Fatalf("expected 6 configured relays, got %d", len(pm.Relays))
	}

	// 1. First observation of a newly added DER registers baseline without updates
	if upds := pm.EvaluateMeasurement(ledger.RelayMeasurementPayload{
		DeviceID: "DER3", SimTimeSec: 0.5, ActivePowerMW: 1.5, BreakerClosed: true,
	}); len(upds) != 0 {
		t.Fatalf("expected 0 updates on initial DER registration, got %d", len(upds))
	}

	// 2. Minor DER1 fluctuation (|2.0 - 1.7| = 0.3 < 0.5 MW) -> no CTI violation
	if upds := pm.EvaluateMeasurement(ledger.RelayMeasurementPayload{
		DeviceID: "DER1", SimTimeSec: 1.0, ActivePowerMW: 1.7, BreakerClosed: true,
	}); len(upds) != 0 {
		t.Fatalf("expected 0 updates for <0.5 MW change, got %d", len(upds))
	}

	// 3. Moderate DER1 drop (1.7 -> 0.9 MW, remaining >= 0.5 MW) -> Setting Group 2 for R11 & R12
	upds := pm.EvaluateMeasurement(ledger.RelayMeasurementPayload{
		DeviceID: "DER1", SimTimeSec: 2.0, ActivePowerMW: 0.9, BreakerClosed: true,
	})
	if len(upds) != 2 {
		t.Fatalf("expected 2 updates for DER1 moderate drop, got %d", len(upds))
	}
	for _, u := range upds {
		if u.SettingGroup != 2 {
			t.Fatalf("expected SettingGroup 2 for moderate drop, got %+v", u)
		}
	}

	// 4. Severe DER2 drop (2.0 -> 0.2 MW, remaining < 0.5 MW) -> Setting Group 3 for R21 & R22
	upds2 := pm.EvaluateMeasurement(ledger.RelayMeasurementPayload{
		DeviceID: "DER2", SimTimeSec: 6.0, ActivePowerMW: 0.2, BreakerClosed: true,
	})
	if len(upds2) != 2 {
		t.Fatalf("expected 2 updates for DER2 severe drop, got %d", len(upds2))
	}
	if upds2[0].TargetRelayID != "R21" || upds2[1].TargetRelayID != "R22" {
		t.Fatalf("unexpected target relays for DER2: %+v", upds2)
	}
	for _, u := range upds2 {
		if u.SettingGroup != 3 {
			t.Fatalf("expected SettingGroup 3 for severe drop, got %+v", u)
		}
	}
}
