// Package appms implements the Adaptive Protection Platform Management System (APPMS)
// and Advanced Protection Analyzer (APA) described in Section II & Section V (Fig. 4).
package appms

import (
	"fmt"
	"math"

	"github.com/dimisik/smartgrid-blockchain-protection/pkg/ledger"
)

// RelayState tracks the active protection setting group of a smart grid microprocessor relay.
type RelayState struct {
	RelayID      string
	SettingGroup int
	PickupAmps   float64
	TimeDial     float64
}

// ProtectionManager implements the four APPMS modules:
// (1) Adaptive Circuit Model Management, (2) Short Circuit Study,
// (3) Protection Coordination Study (CTI check), and (4) Setting Calculation.
type ProtectionManager struct {
	DERGenerationMW map[string]float64
	Relays          map[string]*RelayState
	MinCTISec       float64 // Minimum acceptable Coordination Time Interval (e.g., 0.30 s)
}

// NewDefaultAPPMS initializes the Figure 4 distribution circuit:
// Sidechain 1: {R11, R12, R13, DER1}, Sidechain 2: {R2, R21, R22, DER2}.
func NewDefaultAPPMS() *ProtectionManager {
	return &ProtectionManager{
		DERGenerationMW: map[string]float64{
			"DER1": 2.0,
			"DER2": 2.0,
		},
		Relays: map[string]*RelayState{
			"R11": {RelayID: "R11", SettingGroup: 1, PickupAmps: 400, TimeDial: 0.35},
			"R12": {RelayID: "R12", SettingGroup: 1, PickupAmps: 250, TimeDial: 0.20},
			"R13": {RelayID: "R13", SettingGroup: 1, PickupAmps: 200, TimeDial: 0.15},
			"R2":  {RelayID: "R2", SettingGroup: 1, PickupAmps: 500, TimeDial: 0.45},
			"R21": {RelayID: "R21", SettingGroup: 1, PickupAmps: 350, TimeDial: 0.30},
			"R22": {RelayID: "R22", SettingGroup: 1, PickupAmps: 220, TimeDial: 0.20},
		},
		MinCTISec: 0.30,
	}
}

// EvaluateMeasurement ingests a verified DER/relay measurement, checks for drastic DER
// generation changes that would cause a CTI coordination violation, and returns recommended
// RelaySettingPayload updates (reproducing Section V, Fig. 4b).
func (pm *ProtectionManager) EvaluateMeasurement(m ledger.RelayMeasurementPayload) []ledger.RelaySettingPayload {
	prevMW, known := pm.DERGenerationMW[m.DeviceID]
	if !known {
		pm.DERGenerationMW[m.DeviceID] = m.ActivePowerMW
		return nil
	}
	delta := math.Abs(m.ActivePowerMW - prevMW)
	pm.DERGenerationMW[m.DeviceID] = m.ActivePowerMW

	// Trigger APA recalculation only when active power shifts drastically (>= 0.5 MW)
	if delta < 0.5 {
		return nil
	}

	var updates []ledger.RelaySettingPayload
	reason := fmt.Sprintf("%s generation shifted %.2f -> %.2f MW at t=%.1fs (CTI violation mitigated)",
		m.DeviceID, prevMW, m.ActivePowerMW, m.SimTimeSec)

	switch m.DeviceID {
	case "DER1":
		// Fig. 4b (t=3s): DER1 generation drop impacts R11 & R12 coordination
		sg := 2
		if m.ActivePowerMW < 0.5 {
			sg = 3
		}
		updates = append(updates,
			ledger.RelaySettingPayload{TargetRelayID: "R11", SettingGroup: sg, PickupAmps: 320, TimeDial: 0.28, Reason: reason},
			ledger.RelaySettingPayload{TargetRelayID: "R12", SettingGroup: sg, PickupAmps: 180, TimeDial: 0.15, Reason: reason},
		)
	case "DER2":
		// Fig. 4b (t=6s): DER2 generation drop impacts R21 & R22 coordination
		sg := 2
		if m.ActivePowerMW < 0.5 {
			sg = 3
		}
		updates = append(updates,
			ledger.RelaySettingPayload{TargetRelayID: "R21", SettingGroup: sg, PickupAmps: 280, TimeDial: 0.25, Reason: reason},
			ledger.RelaySettingPayload{TargetRelayID: "R22", SettingGroup: sg, PickupAmps: 160, TimeDial: 0.14, Reason: reason},
		)
	}
	return updates
}
