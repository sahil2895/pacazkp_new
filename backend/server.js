/**
 * server.js — PA-CA-ZKP Express API Server
 *
 * Routes:
 *   GET  /health   — liveness check
 *   GET  /policy   — returns policy tier + Merkle proof path for client
 *   POST /login    — verifies ZKP proof, issues JWT
 *   GET  /me       — protected: returns decoded JWT payload (demo)
 */

import "dotenv/config";
import express from "express";
import cors from "cors";
import helmet from "helmet";
import morgan from "morgan";
import rateLimit from "express-rate-limit";

import loginRoute  from "./routes/loginRoute.js";
import policyRoute from "./routes/policyRoute.js";
import { requireAuth } from "./middleware/authMiddleware.js";

const app  = express();
const PORT = process.env.PORT ?? 3000;

// ── Security & Middleware ────────────────────────────────────────────────────
app.use(helmet());
app.use(cors({ origin: "*", methods: ["GET", "POST", "OPTIONS"] }));
app.use(morgan("dev"));
app.use(express.json({ limit: "1mb" }));

// Rate limit the login endpoint (10 req/min per IP)
const loginLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: 10,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: "Too many login attempts. Please wait." },
});

// ── Routes ───────────────────────────────────────────────────────────────────
app.get("/health", (_req, res) =>
  res.json({ status: "ok", service: "PA-CA-ZKP", ts: new Date().toISOString() })
);

app.use("/policy", policyRoute);
app.use("/login",  loginLimiter, loginRoute);

// Protected demo route
app.get("/me", requireAuth, (req, res) => {
  res.json({ status: "authenticated", user: req.user });
});

// ── 404 & Error Handlers ─────────────────────────────────────────────────────
app.use((_req, res) => res.status(404).json({ error: "Not found" }));

app.use((err, _req, res, _next) => {
  console.error("[server] Unhandled error:", err);
  res.status(500).json({ error: "Internal server error" });
});

// ── Start ─────────────────────────────────────────────────────────────────────
app.listen(PORT, () => {
  console.log(`\n🚀 PA-CA-ZKP Backend running on http://localhost:${PORT}`);
  console.log(`   GET  /health   — liveness check`);
  console.log(`   GET  /policy   — get Merkle proof path`);
  console.log(`   POST /login    — submit ZKP proof`);
  console.log(`   GET  /me       — protected route (needs JWT)\n`);
});

export default app;
