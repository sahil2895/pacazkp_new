/**
 * app.js — Main frontend application controller
 * Orchestrates the full ZKP login flow with animated UI feedback.
 */

import { getContext }                            from "./context.js";
import { fetchPolicy, buildInputs, generateProof, submitProof } from "./zkp.js";

// ── DOM references ───────────────────────────────────────────────────────────
const identityInput  = document.getElementById("identity-input");
const loginBtn       = document.getElementById("login-btn");
const statusPanel    = document.getElementById("status-panel");
const stepsContainer = document.getElementById("steps-container");
const resultPanel    = document.getElementById("result-panel");
const resultBadge    = document.getElementById("result-badge");
const resultMsg      = document.getElementById("result-msg");
const tokenDisplay   = document.getElementById("token-display");
const tokenText      = document.getElementById("token-text");
const copyBtn        = document.getElementById("copy-btn");
const ctxDeviceEl    = document.getElementById("ctx-device");
const ctxTimeEl      = document.getElementById("ctx-time");
const ctxRegionEl    = document.getElementById("ctx-region");
const ctxRiskEl      = document.getElementById("ctx-risk");
const policyBadge    = document.getElementById("policy-badge");

// ── Steps UI ─────────────────────────────────────────────────────────────────
const STEPS = [
  { id: "step-context",   label: "Detecting device context"       },
  { id: "step-policy",    label: "Fetching policy from CA server" },
  { id: "step-witness",   label: "Computing ZK witness"           },
  { id: "step-proof",     label: "Generating Groth16 proof"       },
  { id: "step-submit",    label: "Submitting proof for verification" },
];

function renderSteps() {
  stepsContainer.innerHTML = STEPS.map(
    (s) => `<div class="step" id="${s.id}" data-state="pending">
      <span class="step-icon">○</span>
      <span class="step-label">${s.label}</span>
      <span class="step-time"></span>
    </div>`
  ).join("");
}

function setStep(id, state, ms) {
  const el = document.getElementById(id);
  if (!el) return;
  el.dataset.state = state;
  const icon  = el.querySelector(".step-icon");
  const timer = el.querySelector(".step-time");
  if (state === "running")  icon.textContent = "◌";
  if (state === "done")   { icon.textContent = "✓"; if (ms) timer.textContent = `${ms}ms`; }
  if (state === "error")    icon.textContent = "✗";
}

// ── Context panel ─────────────────────────────────────────────────────────────
function renderContext(ctx) {
  ctxDeviceEl.textContent = ctx.device  === 1 ? "Trusted ✓"   : "Untrusted ✗";
  ctxTimeEl.textContent   = ctx.time    === 1 ? "Valid ✓"      : "Off-hours ✗";
  ctxRegionEl.textContent = ctx.region  === 0 ? "Allowed ✓"   : "Restricted ✗";
  ctxRiskEl.textContent   = `${(ctx.riskScore * 100).toFixed(0)}%`;
  ctxRiskEl.style.color   = ctx.riskScore < 0.3 ? "#4ade80"
                           : ctx.riskScore < 0.7 ? "#fbbf24" : "#f87171";
}

function renderPolicy(tier) {
  const labels = { 1: "LOW", 2: "MEDIUM", 3: "HIGH" };
  const colors = { 1: "#4ade80", 2: "#fbbf24", 3: "#f87171" };
  policyBadge.textContent  = `Policy Tier: ${labels[tier] ?? tier}`;
  policyBadge.style.background = colors[tier] ?? "#94a3b8";
}

// ── Main flow ─────────────────────────────────────────────────────────────────
async function runLogin() {
  const identity = identityInput.value.trim();
  if (!identity) { identityInput.focus(); return; }

  loginBtn.disabled = true;
  loginBtn.textContent = "Generating Proof…";
  resultPanel.classList.add("hidden");
  statusPanel.classList.remove("hidden");
  renderSteps();

  try {
    // Step 1: context
    setStep("step-context", "running");
    let t = Date.now();
    const ctx = getContext();
    renderContext(ctx);
    setStep("step-context", "done", Date.now() - t);

    // Step 2: policy fetch
    setStep("step-policy", "running");
    t = Date.now();
    const policy = await fetchPolicy(ctx);
    renderPolicy(policy.tier);
    setStep("step-policy", "done", Date.now() - t);

    // Step 3+4: proof generation (witness + prove happen inside fullProve)
    setStep("step-witness", "running");
    setStep("step-proof",   "running");
    t = Date.now();
    const inputs = buildInputs(ctx, policy, identity);
    const { proof, publicSignals } = await generateProof(inputs, (msg) => {
      if (msg.includes("witness")) {
        setStep("step-witness", "done", 0);
      }
    });
    const provingMs = Date.now() - t;
    setStep("step-witness", "done", Math.round(provingMs * 0.3));
    setStep("step-proof",   "done", provingMs);

    // Step 5: submit
    setStep("step-submit", "running");
    t = Date.now();
    const loginResult = await submitProof(proof, publicSignals, policy.tier);
    setStep("step-submit", "done", Date.now() - t);

    // Result
    showResult(loginResult);

  } catch (err) {
    console.error("ZKP Login Error:", err);
    showResult({ status: "ERROR", reason: err.message });
  } finally {
    loginBtn.disabled    = false;
    loginBtn.textContent = "Generate Zero-Knowledge Proof";
  }
}

function showResult(result) {
  resultPanel.classList.remove("hidden");
  const granted = result.status === "ACCESS GRANTED";
  resultPanel.dataset.state = granted ? "granted" : "denied";
  resultBadge.textContent   = granted ? "✅ ACCESS GRANTED" : "❌ ACCESS DENIED";
  resultMsg.textContent     = result.reason ?? (granted
    ? "Your zero-knowledge proof was verified. No personal data was revealed."
    : "Proof invalid or policy denied.");

  if (granted && result.token) {
    tokenDisplay.classList.remove("hidden");
    tokenText.textContent = result.token;
    sessionStorage.setItem("pa_ca_zkp_token", result.token);
  } else {
    tokenDisplay.classList.add("hidden");
  }
}

// ── Copy token ────────────────────────────────────────────────────────────────
copyBtn?.addEventListener("click", () => {
  navigator.clipboard.writeText(tokenText.textContent).then(() => {
    copyBtn.textContent = "Copied!";
    setTimeout(() => { copyBtn.textContent = "Copy"; }, 2000);
  });
});

// ── Init ──────────────────────────────────────────────────────────────────────
loginBtn.addEventListener("click", runLogin);
identityInput.addEventListener("keydown", (e) => { if (e.key === "Enter") runLogin(); });

// Show initial context on load
const initCtx = getContext();
renderContext(initCtx);
