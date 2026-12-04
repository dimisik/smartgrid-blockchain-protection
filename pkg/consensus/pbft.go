// Package consensus implements Practical Byzantine Fault Tolerance (PBFT)
// and Proof-of-Work (PoW) consensus engines for smart grid protection chains
// (Section III-B-2 and Section V, Fig. 8 of the paper).
package consensus

import (
	"crypto/ecdsa"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/dimisik/smartgrid-blockchain-protection/pkg/crypto"
	"github.com/dimisik/smartgrid-blockchain-protection/pkg/ledger"
)

// ByzantineMode controls fault injection on a PBFT node for security validation.
type ByzantineMode int

const (
	Honest          ByzantineMode = iota
	ByzantineSilent               // Drops votes / fails to participate
	ByzantineTamper               // Votes for a corrupted/forged block hash
)

// PBFTNode represents one full-client validating relay/substation in a PBFT cluster.
type PBFTNode struct {
	Identity *crypto.Identity
	Ledger   *ledger.Blockchain
	Fault    ByzantineMode
}

// PBFTVote is a signed PREPARE or COMMIT message exchanged in O(N^2) rounds.
type PBFTVote struct {
	Phase     string
	NodeID    string
	BlockHash string
	Signature []byte
}

// PBFTResult captures the outcome and telemetry of a single PBFT consensus round.
type PBFTResult struct {
	Committed     bool
	Block         *ledger.Block
	PrepareVotes  int
	CommitVotes   int
	MessagesSent  int // Tracks real O(N^2) P2P vote fanout
	Elapsed       time.Duration
}

// PBFTCluster manages a permissioned PBFT chain of N >= 3m + 1 full-client nodes.
type PBFTCluster struct {
	mu           sync.Mutex
	ChainID      string
	LeaderIndex  int
	Nodes        []*PBFTNode
	PubKeys      map[string]*ecdsa.PublicKey
	NetworkDelay time.Duration // Optional simulated per-phase P2P hop delay
}

// NewPBFTCluster initializes N full-client nodes with identical genesis ledgers.
func NewPBFTCluster(chainID string, identities []*crypto.Identity, netDelay time.Duration) (*PBFTCluster, error) {
	if len(identities) < 4 {
		return nil, fmt.Errorf("PBFT requires at least 4 nodes (N >= 3m+1 for m>=1), got %d", len(identities))
	}
	genesis := ledger.NewGenesisBlock(chainID)
	pubKeys := make(map[string]*ecdsa.PublicKey, len(identities))
	nodes := make([]*PBFTNode, len(identities))

	for i, id := range identities {
		pubKeys[id.NodeID] = id.PublicKey
		bc := &ledger.Blockchain{
			ChainID: chainID,
			Blocks:  []*ledger.Block{genesis.Clone()},
		}
		nodes[i] = &PBFTNode{
			Identity: id,
			Ledger:   bc,
			Fault:    Honest,
		}
	}
	return &PBFTCluster{
		ChainID:      chainID,
		LeaderIndex:  0,
		Nodes:        nodes,
		PubKeys:      pubKeys,
		NetworkDelay: netDelay,
	}, nil
}

// RegisterExternalKey registers a public key for a non-validator sender (e.g., light-client Leader).
func (c *PBFTCluster) RegisterExternalKey(nodeID string, pub *ecdsa.PublicKey) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.PubKeys[nodeID] = pub
}

// Quorum returns the minimum number of matching votes strictly greater than 2N/3.
func (c *PBFTCluster) Quorum() int {
	return (2*len(c.Nodes))/3 + 1
}

// ProposeAndCommit executes the 3-phase PBFT protocol (PRE-PREPARE, PREPARE, COMMIT)
// concurrently across all N nodes and commits the block if > 2N/3 valid votes are reached.
func (c *PBFTCluster) ProposeAndCommit(txs []*ledger.Transaction) (*PBFTResult, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	start := time.Now()
	n := len(c.Nodes)
	quorum := c.Quorum()

	// View change: a non-honest leader cannot propose; rotate to the next honest node.
	for i := 0; i < n && c.Nodes[c.LeaderIndex].Fault != Honest; i++ {
		c.LeaderIndex = (c.LeaderIndex + 1) % n
	}
	leader := c.Nodes[c.LeaderIndex]

	// Phase 1: PRE-PREPARE — Leader assembles candidate block and broadcasts to all N-1 peers.
	tip := leader.Ledger.Tip()
	candidate := ledger.NewBlock(tip.Header.Index+1, c.ChainID, tip.Header.Hash, leader.Identity.NodeID, txs)
	if c.NetworkDelay > 0 {
		time.Sleep(c.NetworkDelay)
	}
	messagesSent := n - 1

	// Validate candidate transactions & header concurrently on every node -> Phase 2: PREPARE
	prepareCh := make(chan *PBFTVote, n)
	var wg sync.WaitGroup
	for _, node := range c.Nodes {
		wg.Add(1)
		go func(nd *PBFTNode) {
			defer wg.Done()
			if nd.Fault == ByzantineSilent {
				return
			}
			// Verify all transaction signatures and payload hashes
			for _, tx := range candidate.Transactions {
				pub, ok := c.PubKeys[tx.SenderID]
				if !ok || tx.VerifyIntegrity(pub) != nil {
					return
				}
			}
			voteHash := candidate.Header.Hash
			if nd.Fault == ByzantineTamper {
				voteHash = "deadbeef_forged_block_hash"
			}
			sig, err := nd.Identity.Sign([]byte("PREPARE|" + voteHash))
			if err != nil {
				return
			}
			prepareCh <- &PBFTVote{
				Phase:     "PREPARE",
				NodeID:    nd.Identity.NodeID,
				BlockHash: voteHash,
				Signature: sig,
			}
		}(node)
	}
	wg.Wait()
	close(prepareCh)

	if c.NetworkDelay > 0 {
		time.Sleep(c.NetworkDelay)
	}

	validPrepares := 0
	for v := range prepareCh {
		messagesSent += n - 1 // Each validator rebroadcasts PREPARE to all peers: O(N^2)
		if v.BlockHash == candidate.Header.Hash && crypto.Verify(c.PubKeys[v.NodeID], []byte("PREPARE|"+v.BlockHash), v.Signature) {
			validPrepares++
		}
	}

	if validPrepares < quorum {
		return &PBFTResult{
			Committed:    false,
			Block:        candidate,
			PrepareVotes: validPrepares,
			MessagesSent: messagesSent,
			Elapsed:      time.Since(start),
		}, fmt.Errorf("PBFT PREPARE quorum not reached: got %d, need %d", validPrepares, quorum)
	}

	// Phase 3: COMMIT — Validators observing > 2N/3 valid PREPAREs broadcast signed COMMIT votes.
	commitCh := make(chan *PBFTVote, n)
	for _, node := range c.Nodes {
		wg.Add(1)
		go func(nd *PBFTNode) {
			defer wg.Done()
			if nd.Fault == ByzantineSilent {
				return
			}
			voteHash := candidate.Header.Hash
			if nd.Fault == ByzantineTamper {
				voteHash = "badc0ffe_forged_commit_hash"
			}
			sig, err := nd.Identity.Sign([]byte("COMMIT|" + voteHash))
			if err != nil {
				return
			}
			commitCh <- &PBFTVote{
				Phase:     "COMMIT",
				NodeID:    nd.Identity.NodeID,
				BlockHash: voteHash,
				Signature: sig,
			}
		}(node)
	}
	wg.Wait()
	close(commitCh)

	if c.NetworkDelay > 0 {
		time.Sleep(c.NetworkDelay)
	}

	validCommits := 0
	for v := range commitCh {
		messagesSent += n - 1 // O(N^2) COMMIT broadcast
		if v.BlockHash == candidate.Header.Hash && crypto.Verify(c.PubKeys[v.NodeID], []byte("COMMIT|"+v.BlockHash), v.Signature) {
			validCommits++
		}
	}

	if validCommits < quorum {
		return &PBFTResult{
			Committed:    false,
			Block:        candidate,
			PrepareVotes: validPrepares,
			CommitVotes:  validCommits,
			MessagesSent: messagesSent,
			Elapsed:      time.Since(start),
		}, errors.New("PBFT COMMIT quorum not reached")
	}

	// Commit block to every honest node's full ledger replica
	for _, nd := range c.Nodes {
		if nd.Fault == Honest {
			if err := nd.Ledger.Append(candidate, c.PubKeys); err != nil {
				return nil, fmt.Errorf("honest node %s failed to append committed block: %w", nd.Identity.NodeID, err)
			}
		}
	}

	return &PBFTResult{
		Committed:    true,
		Block:        candidate,
		PrepareVotes: validPrepares,
		CommitVotes:  validCommits,
		MessagesSent: messagesSent,
		Elapsed:      time.Since(start),
	}, nil
}
