// Package network wires together the Multi-Tiered Smart Grid Blockchain Architecture
// (Section III-B, Figure 3a/3b & Section V, Figure 4):
//   - Sidechain 1: {R11 (Leader), R12, R13, DER1} (full-clients)
//   - Sidechain 2: {R2  (Leader), R21, R22, DER2} (full-clients)
//   - Mainchain:   {Substation-1..4} (full-clients) + Sidechain Leaders (light-clients)
package network

import (
	"errors"
	"fmt"
	"time"

	"github.com/dimisik/smartgrid-blockchain-protection/pkg/appms"
	"github.com/dimisik/smartgrid-blockchain-protection/pkg/consensus"
	"github.com/dimisik/smartgrid-blockchain-protection/pkg/crypto"
	"github.com/dimisik/smartgrid-blockchain-protection/pkg/ledger"
)

// Sidechain represents one geographically grouped cluster of protection relays.
type Sidechain struct {
	ID                 string
	Cluster            *consensus.PBFTCluster
	Leader             *crypto.Identity
	MainchainLightView *ledger.LightClientStore
	NodesByID          map[string]*crypto.Identity
	RelaySettings      map[string]ledger.RelaySettingPayload
}

// TieredGridNetwork orchestrates the complete two-tier blockchain & APPMS workflow.
type TieredGridNetwork struct {
	Mainchain      *consensus.PBFTCluster
	Substation     *crypto.Identity
	APPMS          *appms.ProtectionManager
	Sidechains     map[string]*Sidechain
	RelayToChainID map[string]string
}

// NewFigure4GridNetwork constructs the exact distribution circuit topology from Section V (Fig. 4):
//   - Sidechain-1: {R11 (Leader), R12, R13, DER1}
//   - Sidechain-2: {R2  (Leader), R21, R22, DER2}
//   - Mainchain:   {SUB1 (APPMS), SUB2, SUB3, SUB4}
func NewFigure4GridNetwork(netDelay time.Duration) (*TieredGridNetwork, error) {
	// 1. Create Substation Mainchain full-client cluster (4 nodes for PBFT)
	subIDs := make([]*crypto.Identity, 4)
	for i := 0; i < 4; i++ {
		id, err := crypto.NewIdentity(fmt.Sprintf("SUB%d", i+1))
		if err != nil {
			return nil, err
		}
		subIDs[i] = id
	}
	mainCluster, err := consensus.NewPBFTCluster("mainchain", subIDs, netDelay)
	if err != nil {
		return nil, err
	}
	mainGenesisHdr := mainCluster.Nodes[0].Ledger.Tip().Header

	// 2. Create Sidechain-1 and Sidechain-2
	scDefs := []struct {
		id      string
		members []string // index 0 is the Sidechain Leader
	}{
		{"sidechain-1", []string{"R11", "R12", "R13", "DER1"}},
		{"sidechain-2", []string{"R2", "R21", "R22", "DER2"}},
	}

	sidechains := make(map[string]*Sidechain, len(scDefs))
	relayToSC := make(map[string]string)

	for _, def := range scDefs {
		identities := make([]*crypto.Identity, len(def.members))
		byID := make(map[string]*crypto.Identity, len(def.members))
		for i, name := range def.members {
			id, err := crypto.NewIdentity(name)
			if err != nil {
				return nil, err
			}
			identities[i] = id
			byID[name] = id
			relayToSC[name] = def.id
		}
		scCluster, err := consensus.NewPBFTCluster(def.id, identities, netDelay)
		if err != nil {
			return nil, err
		}
		// Register Substation key on Sidechain (to verify forwarded setting commands)
		scCluster.RegisterExternalKey(subIDs[0].NodeID, subIDs[0].PublicKey)
		// Register Sidechain Leader key on Mainchain (Leader participates as Mainchain Light-Client)
		mainCluster.RegisterExternalKey(identities[0].NodeID, identities[0].PublicKey)

		sidechains[def.id] = &Sidechain{
			ID:                 def.id,
			Cluster:            scCluster,
			Leader:             identities[0],
			MainchainLightView: ledger.NewLightClientStore("mainchain", mainGenesisHdr),
			NodesByID:          byID,
			RelaySettings:      make(map[string]ledger.RelaySettingPayload),
		}
	}

	return &TieredGridNetwork{
		Mainchain:      mainCluster,
		Substation:     subIDs[0],
		APPMS:          appms.NewDefaultAPPMS(),
		Sidechains:     sidechains,
		RelayToChainID: relayToSC,
	}, nil
}

// ProcessDERMeasurement executes the full Figure 3(b) end-to-end workflow:
//  1. DER/Relay encrypts & signs measurement -> Sidechain PBFT commits block.
//  2. Sidechain Leader forwards verified measurement to Mainchain -> Mainchain PBFT commits block.
//  3. Substation APPMS decrypts measurement, evaluates CTI, and if needed issues encrypted/signed
//     RelaySetting transactions on Mainchain.
//  4. Sidechain Leaders sync Mainchain block headers (light-client), verify setting TX inclusion
//     via Merkle proof, and commit setting updates onto their local Sidechain via PBFT.
//  5. Target relays decrypt, verify signature, and apply the new Setting Group.
func (g *TieredGridNetwork) ProcessDERMeasurement(m ledger.RelayMeasurementPayload) ([]ledger.RelaySettingPayload, error) {
	scID, ok := g.RelayToChainID[m.DeviceID]
	if !ok {
		return nil, fmt.Errorf("unknown device %q", m.DeviceID)
	}
	sc := g.Sidechains[scID]
	sender := sc.NodesByID[m.DeviceID]

	// Step 1: Sidechain local encrypted & signed measurement transaction
	txLocal, err := ledger.NewEncryptedTransaction(
		ledger.TxMeasurement, sc.ID, sender, sc.Leader.NodeID, sc.Leader.PublicKey, m,
	)
	if err != nil {
		return nil, err
	}
	if _, err := sc.Cluster.ProposeAndCommit([]*ledger.Transaction{txLocal}); err != nil {
		return nil, fmt.Errorf("sidechain %s PBFT failed: %w", sc.ID, err)
	}

	// Step 2: Leader verifies local measurement & forwards encrypted TX to Substation on Mainchain
	var verifiedM ledger.RelayMeasurementPayload
	if err := txLocal.DecryptPayload(sender.PublicKey, sc.Leader, &verifiedM); err != nil {
		return nil, fmt.Errorf("leader verification failed: %w", err)
	}
	txMain, err := ledger.NewEncryptedTransaction(
		ledger.TxSidechainFwd, "mainchain", sc.Leader, g.Substation.NodeID, g.Substation.PublicKey, verifiedM,
	)
	if err != nil {
		return nil, err
	}
	mainRes, err := g.Mainchain.ProposeAndCommit([]*ledger.Transaction{txMain})
	if err != nil {
		return nil, fmt.Errorf("mainchain PBFT failed: %w", err)
	}
	// Sync compact block header to all Light-Client Leaders
	for _, s := range g.Sidechains {
		if err := s.MainchainLightView.AppendHeader(mainRes.Block.Header); err != nil {
			return nil, err
		}
	}

	// Step 3: Substation APPMS decrypts measurement and checks for CTI coordination violations
	var subM ledger.RelayMeasurementPayload
	if err := txMain.DecryptPayload(sc.Leader.PublicKey, g.Substation, &subM); err != nil {
		return nil, fmt.Errorf("substation decryption failed: %w", err)
	}
	recommended := g.APPMS.EvaluateMeasurement(subM)
	if len(recommended) == 0 {
		return nil, nil
	}

	// Step 4: Substation issues signed & encrypted setting updates on Mainchain
	settingTxs := make([]*ledger.Transaction, 0, len(recommended))
	for _, upd := range recommended {
		targetSC := g.Sidechains[g.RelayToChainID[upd.TargetRelayID]]
		targetRelay := targetSC.NodesByID[upd.TargetRelayID]
		txSet, err := ledger.NewEncryptedTransaction(
			ledger.TxRelaySetting, "mainchain", g.Substation, targetRelay.NodeID, targetRelay.PublicKey, upd,
		)
		if err != nil {
			return nil, err
		}
		settingTxs = append(settingTxs, txSet)
	}
	setRes, err := g.Mainchain.ProposeAndCommit(settingTxs)
	if err != nil {
		return nil, fmt.Errorf("mainchain setting commit failed: %w", err)
	}

	// Build leaf hashes for Merkle inclusion proofs verified by Light-Client Leaders
	leafHashes := make([][]byte, len(setRes.Block.Transactions))
	for i, tx := range setRes.Block.Transactions {
		leafHashes[i] = tx.HashBytes()
	}
	for _, s := range g.Sidechains {
		if err := s.MainchainLightView.AppendHeader(setRes.Block.Header); err != nil {
			return nil, err
		}
	}

	// Step 5: Sidechain Leader verifies Merkle proof against its light-client header, commits
	// setting TXs to its local Sidechain, and each target relay decrypts & applies the new group.
	var applied []ledger.RelaySettingPayload
	for idx, txSet := range setRes.Block.Transactions {
		targetSC := g.Sidechains[g.RelayToChainID[txSet.ReceiverID]]
		proof := crypto.BuildMerkleProof(leafHashes, idx)
		if !targetSC.MainchainLightView.VerifyTxInclusion(setRes.Block.Header.Index, txSet, proof) {
			return nil, errors.New("light-client Merkle inclusion proof failed")
		}
		if _, err := targetSC.Cluster.ProposeAndCommit([]*ledger.Transaction{txSet}); err != nil {
			return nil, fmt.Errorf("sidechain setting commit failed: %w", err)
		}
		targetRelay := targetSC.NodesByID[txSet.ReceiverID]
		var cmd ledger.RelaySettingPayload
		if err := txSet.DecryptPayload(g.Substation.PublicKey, targetRelay, &cmd); err != nil {
			return nil, fmt.Errorf("relay %s setting verification failed: %w", targetRelay.NodeID, err)
		}
		targetSC.RelaySettings[targetRelay.NodeID] = cmd
		applied = append(applied, cmd)
	}
	return applied, nil
}
