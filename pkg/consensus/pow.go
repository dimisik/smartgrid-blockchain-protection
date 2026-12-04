package consensus

import (
	"strings"
	"time"

	"github.com/dimisik/smartgrid-blockchain-protection/pkg/ledger"
)

// PoWResult captures mining latency and iterations for Proof-of-Work comparison (Section V, Fig. 8).
type PoWResult struct {
	Block      *ledger.Block
	Iterations uint64
	Elapsed    time.Duration
}

// MineBlockPoW performs real SHA-256 Proof-of-Work mining until BlockHeader.Hash starts
// with leadingZeroHexChars hex zeros (e.g., 4 zeros = 16-bit difficulty, 5 zeros = 20-bit).
func MineBlockPoW(chain *ledger.Blockchain, proposerID string, txs []*ledger.Transaction, leadingZeroHexChars int) (*PoWResult, error) {
	start := time.Now()
	tip := chain.Tip()
	block := ledger.NewBlock(tip.Header.Index+1, chain.ChainID, tip.Header.Hash, proposerID, txs)
	prefix := strings.Repeat("0", leadingZeroHexChars)

	var iters uint64
	for {
		iters++
		h := block.Header.ComputeHash()
		if strings.HasPrefix(h, prefix) {
			block.Header.Hash = h
			break
		}
		block.Header.Nonce++
	}
	if err := chain.Append(block, nil); err != nil {
		return nil, err
	}
	return &PoWResult{
		Block:      block,
		Iterations: iters,
		Elapsed:    time.Since(start),
	}, nil
}
