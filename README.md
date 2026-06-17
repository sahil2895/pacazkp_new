# PA-CA-ZKP — Policy Adaptive Certificate Authority with Zero-Knowledge Proofs

> **Prove policy compliance without revealing identity.**  
> Groth16 zk-SNARKs · Poseidon Merkle Trees · Circom 2 · snarkjs · Node.js

---

## Overview

PA-CA-ZKP is a production-ready, end-to-end Zero-Knowledge Proof system that enables a user to prove they satisfy a certificate authority's access policy (LOW / MEDIUM / HIGH tier) without revealing any personal information. The server receives only a cryptographic proof — never the identity, device details, or location.

```
Browser                    CA Server (Express API)
──────                     ──────────────────────
Detect context             Compute risk score
Fetch policy    ─────────► Return policy tier +
Build ZK inputs            Merkle path (membership proof)
Generate Groth16 proof
Submit proof    ─────────► Verify in ~9ms
                ◄───────── Issue JWT token
```

---

## Architecture

```
PA-CA-ZKP/
├── circuits/
│   ├── merkle_tree.circom        # Poseidon Merkle membership proof template
│   ├── policy_lib.circom         # PolicyAdaptiveMerkle(DEPTH) — core circuit
│   ├── policy_adaptive.circom    # Production circuit (depth 10)
│   ├── pa_d20.circom             # Benchmark circuit (depth 20)
│   └── pa_d30.circom             # Benchmark circuit (depth 30)
├── zk/
│   ├── setup.sh                  # Full trusted setup pipeline
│   ├── merkle_helper.js          # Sparse Poseidon tree builder
│   ├── prove.js                  # CLI proof generator
│   └── verify.js                 # CLI proof verifier
├── backend/
│   ├── server.js                 # Express API (helmet, cors, rate-limit)
│   ├── policy.js                 # Risk scoring + 3-tier policy engine
│   ├── merkle.js                 # Server-side Merkle tree manager
│   ├── verifier.js               # Groth16 verification (vkey cached)
│   ├── auth.js                   # JWT issuance + verification
│   ├── middleware/authMiddleware.js
│   └── routes/
│       ├── policyRoute.js        # GET /policy — Merkle path + risk score
│       └── loginRoute.js         # POST /login — proof verify + JWT issue
├── frontend/
│   ├── index.html                # Dark glassmorphism UI
│   ├── style.css                 # Premium CSS design system
│   ├── app.js                    # Step-by-step proof pipeline controller
│   ├── context.js                # Device/time/region context detection
│   └── zkp.js                   # Client-side snarkjs proof generation
└── experiments/
    └── benchmark.js              # Full performance benchmark suite
```

---

## Performance Benchmarks

Measured on Node.js v22 using sparse Merkle trees (all proofs verified ✅):

| Merkle Depth | Policy Set Size | Tree Gen (ms) | Proving (ms) | Verify (ms) |
|:---:|:---:|:---:|:---:|:---:|
| 10 | 10 | ~4 | ~528 | ~9 |
| 10 | 100 | ~18 | ~342 | ~9 |
| 10 | 1000 | ~156 | ~343 | ~9 |
| 20 | 10 | ~5 | ~590 | ~9 |
| 20 | 100 | ~19 | ~589 | ~12 |
| 20 | 1000 | ~157 | ~586 | ~10 |
| 30 | 10 | ~7 | ~719 | ~12 |
| 30 | 100 | ~21 | ~731 | ~9 |
| 30 | 1000 | ~160 | ~729 | ~10 |

> **Note:** Browser-based proving (snarkjs WASM) is 3–4× slower (~1600–2900ms) due to WebAssembly overhead vs native Node.js V8.

---

## Prerequisites

| Tool | Version | Install |
|---|---|---|
| Node.js | ≥ 22 | [nodejs.org](https://nodejs.org) |
| circom | ≥ 2.2.3 | `cargo install circom` |
| snarkjs | ≥ 0.7.6 | `npm install -g snarkjs` |

---

## Quick Start

### 1. Clone & Install
```bash
git clone https://github.com/pratiksamanta14/PA-CA-ZKP.git
cd PA-CA-ZKP
npm install
cd backend && npm install && cd ..
```

### 2. Trusted Setup (one-time, ~5 min, downloads 420MB PTAU)
```bash
bash zk/setup.sh
```
This compiles all 3 circuits, runs the Groth16 trusted setup ceremony, and exports verification keys to `zk/keys/`.

### 3. Copy WASM + zkey to frontend
```bash
cp zk/d10_js/policy_adaptive.wasm frontend/policy_adaptive.wasm
cp zk/keys/d10_final.zkey frontend/policy.zkey
```

### 4. Start the backend
```bash
cd backend && npm run dev
# → http://localhost:3000
```

### 5. Serve the frontend
```bash
npx serve frontend -p 8080
# → http://localhost:8080
```

---

## API Endpoints

| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/health` | Liveness check |
| `GET` | `/policy?device=1&region=0&policy=1` | Risk score + Merkle proof path |
| `POST` | `/login` | Submit Groth16 proof, receive JWT |
| `GET` | `/me` | Protected route (requires `Authorization: Bearer <jwt>`) |

---

## CLI Usage

```bash
# Generate a proof from inputs
node zk/prove.js

# Verify a saved proof
node zk/verify.js

# Run full benchmark (all depths × set sizes)
cd backend && node benchmark_fixed.mjs
```

---

## Environment Variables

Copy `.env.example` to `.env` and configure:

```env
PORT=3000
JWT_SECRET=your-secret-here
MERKLE_DEPTH=10
```

---

## Circuit Details

### `PolicyAdaptiveMerkle(DEPTH)` — `circuits/policy_lib.circom`

**Private inputs:** `identity`, `device`, `time`, `region`, `policy`, `pathElements[DEPTH]`, `pathIndices[DEPTH]`  
**Public inputs:** `merkleRoot`  
**Output:** `access` (non-zero = granted)

The circuit enforces:
1. **Policy-adaptive access**: `access = policy_selector × (identity × device × [time] × [region])`
2. **Merkle membership**: `Poseidon(policy)` is a leaf in the authorized policy set, verified against the public `merkleRoot`

Hash function: **Poseidon** (BN254 field, ZK-native, ~8× fewer constraints than SHA-256)  
Proof system: **Groth16** (constant-size proof, O(1) verification)

---

## Security Notes

- Identity never leaves the browser — only a cryptographic proof is transmitted
- Risk scoring is performed **server-side** to prevent client-side manipulation
- Verification key is loaded **once at startup** and cached in memory
- JWT tokens are signed with `HS256`, expire in 1 hour
- Rate limiting: 100 requests/15 min on `/login`

---

## License

MIT
