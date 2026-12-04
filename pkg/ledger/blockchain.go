package ledger

import (
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/dimisik/smartgrid-blockchain-protection/pkg/crypto"
)

// BlockHeader is the lightweight header stored by both full-clients and light-clients (Fig. 2).
type BlockHeader struct {
	Index         uint64 `json:"index"`
	ChainID       string `json:"chain_id"`
	TimestampUnix int64  `json:"timestamp_unix"`
	PrevHash      string `json:"prev_hash"`
	MerkleRoot    string `json:"merkle_root"`
	ProposerID    string `json:"proposer_id"`
	Nonce         uint64 `json:"nonce"` // Used by PoW; 0 for PBFT
	Hash          string `json:"hash"`
}

// ComputeHash deterministically hashes the block header fields.
func (h *BlockHeader) ComputeHash() string {
	raw := fmt.Sprintf("%d|%s|%d|%s|%s|%s|%d",
		h.Index, h.ChainID, h.TimestampUnix, h.PrevHash, h.MerkleRoot, h.ProposerID, h.Nonce)
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

// Block contains the cryptographic header plus ordered smart grid transactions.
type Block struct {
	Header       BlockHeader    `json:"header"`
	Transactions []*Transaction `json:"transactions"`
}

func cloneBytes(b []byte) []byte {
	if b == nil {
		return nil
	}
	return append([]byte(nil), b...)
}

// Clone returns a deep copy of the block so each replica owns independent memory
// (local tampering on one node must not silently mutate other nodes' ledgers).
func (b *Block) Clone() *Block {
	cp := &Block{Header: b.Header}
	if b.Transactions != nil {
		cp.Transactions = make([]*Transaction, len(b.Transactions))
		for i, tx := range b.Transactions {
			t := *tx
			t.EphemeralPub = cloneBytes(tx.EphemeralPub)
			t.Nonce = cloneBytes(tx.Nonce)
			t.Ciphertext = cloneBytes(tx.Ciphertext)
			t.Signature = cloneBytes(tx.Signature)
			cp.Transactions[i] = &t
		}
	}
	return cp
}

// NewBlock constructs a candidate block linked to prevHash with a computed Merkle root.
func NewBlock(index uint64, chainID, prevHash, proposerID string, txs []*Transaction) *Block {
	leafHashes := make([][]byte, len(txs))
	for i, tx := range txs {
		leafHashes[i] = tx.HashBytes()
	}
	hdr := BlockHeader{
		Index:         index,
		ChainID:       chainID,
		TimestampUnix: time.Now().UnixNano(),
		PrevHash:      prevHash,
		MerkleRoot:    crypto.ComputeMerkleRoot(leafHashes),
		ProposerID:    proposerID,
	}
	hdr.Hash = hdr.ComputeHash()
	return &Block{Header: hdr, Transactions: txs}
}

// NewGenesisBlock creates the initial block (index 0) for a sidechain or mainchain.
func NewGenesisBlock(chainID string) *Block {
	return NewBlock(0, chainID, "0000000000000000000000000000000000000000000000000000000000000000", "GENESIS", nil)
}

// Blockchain is a thread-safe full-client replica storing full blocks.
type Blockchain struct {
	mu      sync.RWMutex
	ChainID string
	Blocks  []*Block
}

// NewBlockchain initializes a full-client ledger with a genesis block.
func NewBlockchain(chainID string) *Blockchain {
	return &Blockchain{
		ChainID: chainID,
		Blocks:  []*Block{NewGenesisBlock(chainID)},
	}
}

// Tip returns the latest committed block.
func (bc *Blockchain) Tip() *Block {
	bc.mu.RLock()
	defer bc.mu.RUnlock()
	return bc.Blocks[len(bc.Blocks)-1]
}

// Height returns the number of committed blocks (including genesis).
func (bc *Blockchain) Height() int {
	bc.mu.RLock()
	defer bc.mu.RUnlock()
	return len(bc.Blocks)
}

// Append validates header linkage, Merkle root, and transaction signatures before committing.
func (bc *Blockchain) Append(block *Block, pubKeys map[string]*ecdsa.PublicKey) error {
	bc.mu.Lock()
	defer bc.mu.Unlock()

	prev := bc.Blocks[len(bc.Blocks)-1]
	if block.Header.Index != prev.Header.Index+1 {
		return fmt.Errorf("invalid block index: got %d, want %d", block.Header.Index, prev.Header.Index+1)
	}
	if block.Header.PrevHash != prev.Header.Hash {
		return errors.New("broken hash chain: PrevHash mismatch")
	}
	if block.Header.ComputeHash() != block.Header.Hash {
		return errors.New("block header hash tampered")
	}

	leafHashes := make([][]byte, len(block.Transactions))
	for i, tx := range block.Transactions {
		if pubKeys != nil {
			pub, ok := pubKeys[tx.SenderID]
			if !ok {
				return fmt.Errorf("unknown sender %q", tx.SenderID)
			}
			if err := tx.VerifyIntegrity(pub); err != nil {
				return fmt.Errorf("tx %s failed verification: %w", tx.ID, err)
			}
		}
		leafHashes[i] = tx.HashBytes()
	}
	if crypto.ComputeMerkleRoot(leafHashes) != block.Header.MerkleRoot {
		return errors.New("Merkle root mismatch: block transactions tampered")
	}

	bc.Blocks = append(bc.Blocks, block.Clone())
	return nil
}

// VerifyFullChain walks the entire ledger from genesis to tip, detecting any historical tampering.
func (bc *Blockchain) VerifyFullChain() error {
	bc.mu.RLock()
	defer bc.mu.RUnlock()

	for i := 1; i < len(bc.Blocks); i++ {
		prev := bc.Blocks[i-1]
		cur := bc.Blocks[i]
		if cur.Header.PrevHash != prev.Header.Hash {
			return fmt.Errorf("chain broken at block %d: PrevHash mismatch", i)
		}
		if cur.Header.ComputeHash() != cur.Header.Hash {
			return fmt.Errorf("header tampered at block %d", i)
		}
		leafHashes := make([][]byte, len(cur.Transactions))
		for j, tx := range cur.Transactions {
			leafHashes[j] = tx.HashBytes()
		}
		if crypto.ComputeMerkleRoot(leafHashes) != cur.Header.MerkleRoot {
			return fmt.Errorf("Merkle root tampered at block %d", i)
		}
	}
	return nil
}

// LightClientStore retains ONLY block headers (Section III-B: Leader relays on Mainchain)
// to minimize relay memory while still enabling Merkle-branch transaction verification.
type LightClientStore struct {
	mu      sync.RWMutex
	ChainID string
	Headers []BlockHeader
}

// NewLightClientStore initializes a header-only store from a genesis header.
func NewLightClientStore(chainID string, genesis BlockHeader) *LightClientStore {
	return &LightClientStore{
		ChainID: chainID,
		Headers: []BlockHeader{genesis},
	}
}

// AppendHeader validates linkage and stores only the compact BlockHeader.
func (lc *LightClientStore) AppendHeader(hdr BlockHeader) error {
	lc.mu.Lock()
	defer lc.mu.Unlock()
	prev := lc.Headers[len(lc.Headers)-1]
	if hdr.Index != prev.Index+1 || hdr.PrevHash != prev.Hash || hdr.ComputeHash() != hdr.Hash {
		return errors.New("invalid light-client header")
	}
	lc.Headers = append(lc.Headers, hdr)
	return nil
}

// VerifyTxInclusion checks a Merkle proof for tx against a stored block header.
func (lc *LightClientStore) VerifyTxInclusion(blockIndex uint64, tx *Transaction, proof []crypto.MerkleProofStep) bool {
	lc.mu.RLock()
	defer lc.mu.RUnlock()
	if int(blockIndex) >= len(lc.Headers) {
		return false
	}
	return crypto.VerifyMerkleProof(tx.HashBytes(), proof, lc.Headers[blockIndex].MerkleRoot)
}
