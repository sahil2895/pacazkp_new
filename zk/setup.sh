#!/bin/bash
set -e

# =============================================================================
# PA-CA-ZKP Trusted Setup Script
# Compiles circuits, downloads Powers of Tau, generates proving/verification keys
# =============================================================================

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(dirname "$SCRIPT_DIR")"
ZK_DIR="$SCRIPT_DIR"
KEYS_DIR="$ZK_DIR/keys"
CIRCUITS_DIR="$ROOT_DIR/circuits"
NODE_MODULES="$ROOT_DIR/node_modules"

# Powers of Tau — size 14 supports up to 2^14 constraints (covers all our circuits)
PTAU_FILE="$ZK_DIR/pot14_final.ptau"
# Use the phase-2-ready PTAU from SnarkJS GitHub releases (BN128/BN254, 2^14 constraints)
PTAU_URL="https://storage.googleapis.com/zkevm/ptau/powersOfTau28_hez_final_14.ptau"

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; BLUE='\033[0;34m'; NC='\033[0m'
log()  { echo -e "${BLUE}[SETUP]${NC} $1"; }
ok()   { echo -e "${GREEN}[  OK ]${NC} $1"; }
warn() { echo -e "${YELLOW}[ WARN]${NC} $1"; }
fail() { echo -e "${RED}[FAIL ]${NC} $1"; exit 1; }

echo ""
echo "=============================================="
echo "   PA-CA-ZKP Trusted Setup"
echo "=============================================="
echo ""

# -------------------------------------------------
# 0. Check prerequisites
# -------------------------------------------------
log "Checking prerequisites..."
command -v circom >/dev/null 2>&1 || fail "circom not found. Install: cargo install circom"
command -v snarkjs >/dev/null 2>&1 || fail "snarkjs not found. Install: npm install -g snarkjs"
command -v node >/dev/null 2>&1   || fail "node not found."
ok "All prerequisites found (circom $(circom --version 2>&1 | grep -o '[0-9.]*'), snarkjs $(snarkjs --version 2>/dev/null || echo 'ok'), node $(node --version))"

# -------------------------------------------------
# 1. Install circomlib
# -------------------------------------------------
log "Installing circomlib..."
cd "$ROOT_DIR"
if [ ! -d "$NODE_MODULES/circomlib" ]; then
    npm install circomlib --save-dev
    ok "circomlib installed"
else
    ok "circomlib already installed"
fi

mkdir -p "$KEYS_DIR"

# -------------------------------------------------
# 2. Download Powers of Tau
# -------------------------------------------------
log "Checking Powers of Tau ceremony file..."
if [ ! -f "$PTAU_FILE" ]; then
    log "Downloading Powers of Tau (pot14, ~420MB) — this is a one-time download..."
    curl -L --progress-bar -o "$PTAU_FILE" "$PTAU_URL"
    ok "Powers of Tau downloaded: $PTAU_FILE"
else
    ok "Powers of Tau already present: $PTAU_FILE"
fi

# -------------------------------------------------
# Helper: compile + setup one circuit
# -------------------------------------------------
setup_circuit() {
    local CIRCUIT_NAME=$1   # e.g. policy_adaptive
    local DEPTH=$2          # e.g. 10
    local LABEL="d${DEPTH}"
    local WASM_DIR="$ZK_DIR/${CIRCUIT_NAME}_js"

    echo ""
    log "=== Circuit: $CIRCUIT_NAME (depth=$DEPTH) ==="

    # Compile
    log "Compiling $CIRCUIT_NAME.circom..."
    circom "$CIRCUITS_DIR/${CIRCUIT_NAME}.circom" \
        --r1cs --wasm --sym \
        -o "$ZK_DIR" \
        -l "$NODE_MODULES" \
        2>&1 | grep -v "^$" || true
    ok "Compiled → ${CIRCUIT_NAME}.r1cs, ${CIRCUIT_NAME}.wasm"

    # Rename outputs to depth-tagged names
    [ -f "$ZK_DIR/${CIRCUIT_NAME}.r1cs" ] && mv "$ZK_DIR/${CIRCUIT_NAME}.r1cs" "$KEYS_DIR/${CIRCUIT_NAME}.r1cs"
    [ -f "$ZK_DIR/${CIRCUIT_NAME}.sym"  ] && mv "$ZK_DIR/${CIRCUIT_NAME}.sym"  "$KEYS_DIR/${CIRCUIT_NAME}.sym"
    [ -d "$ZK_DIR/${CIRCUIT_NAME}_js"   ] && mv "$ZK_DIR/${CIRCUIT_NAME}_js"   "$ZK_DIR/${LABEL}_js"

    # Groth16 Setup (R1CS + PTAU → zkey_0)
    log "Running groth16 setup for $LABEL..."
    snarkjs groth16 setup \
        "$KEYS_DIR/${CIRCUIT_NAME}.r1cs" \
        "$PTAU_FILE" \
        "$KEYS_DIR/${LABEL}_0.zkey" \
        2>/dev/null
    ok "zkey_0 created"

    # Contribute to phase-2 ceremony (add entropy)
    log "Contributing to phase-2 ceremony..."
    echo "PA-CA-ZKP random contribution $LABEL $(date +%s%N)" | \
        snarkjs zkey contribute \
            "$KEYS_DIR/${LABEL}_0.zkey" \
            "$KEYS_DIR/${LABEL}_final.zkey" \
            --name="PA-CA-ZKP Setup" -v \
            2>/dev/null
    rm -f "$KEYS_DIR/${LABEL}_0.zkey"
    ok "Final zkey: $KEYS_DIR/${LABEL}_final.zkey"

    # Export verification key
    log "Exporting verification key..."
    snarkjs zkey export verificationkey \
        "$KEYS_DIR/${LABEL}_final.zkey" \
        "$KEYS_DIR/verification_key_${LABEL}.json" \
        2>/dev/null
    ok "Verification key: $KEYS_DIR/verification_key_${LABEL}.json"
}

# -------------------------------------------------
# 3. Compile all circuits
# -------------------------------------------------
setup_circuit "policy_adaptive" 10
setup_circuit "pa_d20"          20
setup_circuit "pa_d30"          30

# -------------------------------------------------
# 4. Copy production .env
# -------------------------------------------------
if [ ! -f "$ROOT_DIR/.env" ]; then
    cp "$ROOT_DIR/.env.example" "$ROOT_DIR/.env"
    ok "Created .env from .env.example"
fi

# -------------------------------------------------
# 5. Generate sample input for testing
# -------------------------------------------------
log "Generating sample proof input..."
node "$ZK_DIR/prove.js" --gen-sample 2>/dev/null && ok "Sample input: $ZK_DIR/input_template.json" || warn "Skipped sample input (run after npm install in backend/)"

echo ""
echo "=============================================="
echo -e "${GREEN}  Trusted Setup Complete!${NC}"
echo "=============================================="
echo ""
echo "  Keys in:  zk/keys/"
echo "  Next:     cd backend && npm install && npm run dev"
echo "  Then:     open frontend/index.html"
echo ""
