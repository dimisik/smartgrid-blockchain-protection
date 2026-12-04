package crypto

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
)

// MerkleProofStep represents one sibling hash along a Merkle authentication path.
type MerkleProofStep struct {
	Sibling []byte
	IsLeft  bool // true if Sibling is concatenated on the left of the running hash
}

// ComputeMerkleRoot computes the SHA-256 Merkle tree root over ordered leaf hashes.
// Matches Figure 2 of the paper: pairs transaction hashes up to a single root.
func ComputeMerkleRoot(leafHashes [][]byte) string {
	if len(leafHashes) == 0 {
		empty := sha256.Sum256(nil)
		return hex.EncodeToString(empty[:])
	}
	level := make([][]byte, len(leafHashes))
	for i, h := range leafHashes {
		cp := make([]byte, len(h))
		copy(cp, h)
		level[i] = cp
	}
	for len(level) > 1 {
		if len(level)%2 == 1 {
			level = append(level, level[len(level)-1])
		}
		next := make([][]byte, 0, len(level)/2)
		for i := 0; i < len(level); i += 2 {
			combined := append(append([]byte{}, level[i]...), level[i+1]...)
			sum := sha256.Sum256(combined)
			next = append(next, sum[:])
		}
		level = next
	}
	return hex.EncodeToString(level[0])
}

// BuildMerkleProof constructs a Merkle inclusion proof for leaf at targetIndex,
// enabling light-client Leader nodes to validate transactions against block headers only.
func BuildMerkleProof(leafHashes [][]byte, targetIndex int) []MerkleProofStep {
	if len(leafHashes) == 0 || targetIndex < 0 || targetIndex >= len(leafHashes) {
		return nil
	}
	level := make([][]byte, len(leafHashes))
	for i, h := range leafHashes {
		cp := make([]byte, len(h))
		copy(cp, h)
		level[i] = cp
	}
	idx := targetIndex
	var proof []MerkleProofStep
	for len(level) > 1 {
		if len(level)%2 == 1 {
			level = append(level, level[len(level)-1])
		}
		if idx%2 == 0 {
			proof = append(proof, MerkleProofStep{Sibling: level[idx+1], IsLeft: false})
		} else {
			proof = append(proof, MerkleProofStep{Sibling: level[idx-1], IsLeft: true})
		}
		next := make([][]byte, 0, len(level)/2)
		for i := 0; i < len(level); i += 2 {
			combined := append(append([]byte{}, level[i]...), level[i+1]...)
			sum := sha256.Sum256(combined)
			next = append(next, sum[:])
		}
		level = next
		idx /= 2
	}
	return proof
}

// VerifyMerkleProof verifies that leafHash belongs to the block with merkleRootHex.
func VerifyMerkleProof(leafHash []byte, proof []MerkleProofStep, merkleRootHex string) bool {
	expectedRoot, err := hex.DecodeString(merkleRootHex)
	if err != nil {
		return false
	}
	cur := make([]byte, len(leafHash))
	copy(cur, leafHash)
	for _, step := range proof {
		var combined []byte
		if step.IsLeft {
			combined = append(append([]byte{}, step.Sibling...), cur...)
		} else {
			combined = append(append([]byte{}, cur...), step.Sibling...)
		}
		sum := sha256.Sum256(combined)
		cur = sum[:]
	}
	return bytes.Equal(cur, expectedRoot)
}
