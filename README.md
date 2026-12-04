# Smart Grid Multi-Tiered Blockchain Protection (`smartgrid-blockchain-protection`)

Zero-dependency Go implementation and validation suite for the IEEE CCNC paper:

> **A Blockchain-Based Mechanism for Secure Data Exchange in Smart Grid Protection Systems**  
> Dimitrios Sikeridis, Ali Bidram, Michael Devetsikiotis, and Matthew J. Reno  
> *University of New Mexico & Sandia National Laboratories*

> **Implementation Note:** The original paper's VM evaluation used a modified **BLOCKBENCH** harness over legacy Hyperledger Fabric v0.6 (PBFT) and Ethereum (PoW). Because Fabric v0.6 and BLOCKBENCH are no longer maintained, this repository does **not** use BLOCKBENCH; instead, it provides a self-contained, zero-dependency Go implementation of the paper's multi-tiered sidechain/mainchain PBFT & PoW architecture, cryptographic layer, and APPMS workflow.

---

## Multi-Tiered Blockchain Architecture (Paper Figure 3)

Geographically close protection relays form permissioned **Sidechains** (full-clients running 3-phase PBFT), while each Sidechain **Leader** participates as a header-only **Light-Client** on the **Mainchain** connecting to Substation APPMS full-client nodes. This eliminates single points of failure, bounds PBFT's $O(N^2)$ voting overhead to small local clusters, and minimizes relay storage:

```mermaid
flowchart LR
    subgraph SC1["Sidechain 1 (PBFT Full-Clients)"]
        DER1["DER1 / R12 / R13"] -->|"Encrypted & Signed TX"| L1["Leader Relay R11<br/>(Sidechain Full-Client /<br/>Mainchain Light-Client)"]
    end

    subgraph SC2["Sidechain 2 (PBFT Full-Clients)"]
        DER2["DER2 / R21 / R22"] -->|"Encrypted & Signed TX"| L2["Leader Relay R2<br/>(Sidechain Full-Client /<br/>Mainchain Light-Client)"]
    end

    subgraph MC["Mainchain (Substation PBFT Full-Clients)"]
        L1 -->|"Forward Verified Measurement"| SUB["Substation APPMS / APA<br/>(SUB1..SUB4)"]
        L2 -->|"Forward Verified Measurement"| SUB
        SUB -->|"Setting Group TX<br/>+ Merkle Proof"| L1
        SUB -->|"Setting Group TX<br/>+ Merkle Proof"| L2
    end
```

---

## Components

- **Cryptographic Layer (`pkg/crypto`)**: Per-relay ECDSA P-256 identities, ephemeral-static ECDH + AES-256-GCM payload encryption, SHA-256 signatures, and SHA-256 Merkle trees with inclusion proofs for Light-Client verification.
- **Ledger (`pkg/ledger`)**: Signed/encrypted `MEASUREMENT`, `RELAY_SETTING`, and `SIDECHAIN_FWD` transactions, hash-chained full-client ledgers, header-only `LightClientStore`, and full historical tamper detection.
- **Consensus (`pkg/consensus`)**:
  - Concurrent 3-phase **PBFT** (`PRE-PREPARE`, `PREPARE`, `COMMIT`) with signed $O(N^2)$ voting, $> 2N/3$ quorum enforcement, and Byzantine fault injection (`ByzantineSilent`, `ByzantineTamper`) validating $N \ge 3m+1$.
  - Real SHA-256 **Proof-of-Work (PoW)** miner for head-to-head PBFT vs. PoW latency & throughput benchmarking (Fig. 8).
- **Adaptive Protection Platform (`pkg/appms`) & Tiered Network (`pkg/network`)**: Implements the Figure 4 circuit (`{R11, R12, R13, DER1}`, `{R2, R21, R22, DER2}`, Substation APPMS) — detects drastic DER generation drops (`t=3s`, `t=6s`), checks CTI coordination, and securely disseminates updated relay Setting Groups end-to-end.

---

## Quickstart & Validation

Requires **Go 1.16+**:

```bash
# 1. Run all unit, Merkle, ledger, APPMS, Byzantine (N >= 3m+1), and tamper-detection tests + microbenchmarks
go test -v ./...
go test -run=NONE "-bench=." ./pkg/...

# 2. Run the live Figure 4 Adaptive Protection workflow + security attack validations
go run ./cmd/gridchain-demo

# 3. Run PBFT scalability (N = 4..16), PBFT vs. PoW, and flat vs. multi-tiered sidechain benchmarks
go run ./cmd/gridchain-bench
```

---

## Additional Validation Results (Not in Original Paper)

While the original CCNC paper evaluated single-tier relay scaling (Fig. 7) and PBFT vs. PoW (Fig. 8) on BLOCKBENCH/Hyperledger Fabric VMs, `cmd/gridchain-bench` (Benchmark 3) adds a direct head-to-head Go benchmark comparing a **single flat 16-relay PBFT chain** against the **multi-tiered 4 × 4 sidechain + mainchain** architecture (40 encrypted/signed transactions per round × 5 rounds):

| Architecture | P2P Consensus Msgs / Round | Avg Round Latency | Aggregate Throughput | Per-Relay Storage |
| :--- | :---: | :---: | :---: | :---: |
| Single Flat Chain ($N = 16$) | 495 | 78.25 ms | 511.2 tx/sec | 124.6 KB |
| **Multi-Tiered ($4 \times 4$ Sidechains + Mainchain)** | **135 (-72.7%)** | **15.31 ms (5.1× faster)** | **2,613.3 tx/sec (5.1× higher)** | **32.4 KB (-74.0%)** |

---

## Repository Structure

```text
smartgrid-blockchain-protection/
├── go.mod
├── pkg/
│   ├── crypto/        # ECDSA P-256 keys, ECDH+AES-256-GCM encryption, Merkle trees & proofs
│   ├── ledger/        # Transactions, Blocks, Full-Client Blockchain, Light-Client Header Store
│   ├── consensus/     # Concurrent 3-phase PBFT (with Byzantine injection) & SHA-256 PoW
│   ├── appms/         # Adaptive Protection Platform Management System (CTI & Setting Groups)
│   └── network/       # Multi-tiered Sidechain + Mainchain orchestration (Figure 3 & Figure 4)
└── cmd/
    ├── gridchain-demo/   # End-to-end APP scenario + FDI / MITM / Byzantine / tamper validation
    └── gridchain-bench/  # Real Go throughput, latency, scalability & PBFT-vs-PoW benchmarks
```

---

## Citation

```bibtex
@inproceedings{sikeridis2020smartgrid_blockchain,
  author    = {Sikeridis, Dimitrios and Bidram, Ali and Devetsikiotis, Michael and Reno, Matthew J.},
  title     = {A Blockchain-Based Mechanism for Secure Data Exchange in Smart Grid Protection Systems},
  booktitle = {IEEE Consumer Communications \& Networking Conference (CCNC)},
  year      = {2020}
}
```
