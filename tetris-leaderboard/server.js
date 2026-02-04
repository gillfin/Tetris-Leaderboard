import express from "express";
import cors from "cors";
import rateLimit from "express-rate-limit";
import crypto from "crypto";
import pg from "pg";

const { Pool } = pg;

const PORT = Number(process.env.PORT || 3000);
const DATABASE_URL = process.env.DATABASE_URL;
const SECRET = process.env.LEADERBOARD_SECRET;

if (!DATABASE_URL) throw new Error("Missing DATABASE_URL");
if (!SECRET || SECRET.length < 24) throw new Error("Missing/weak LEADERBOARD_SECRET");

const pool = new Pool({ connectionString: DATABASE_URL });

const app = express();
app.use(express.json({ limit: "32kb" }));

// IMPORTANT: set CORS to where your HTML is hosted.
// For local testing (file://), easiest is allow all temporarily.
app.use(cors({ origin: true }));

app.use(rateLimit({ windowMs: 60_000, max: 120 }));

const submitLimiter = rateLimit({ windowMs: 60_000, max: 10 });

function base64url(buf) {
  return buf.toString("base64").replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");
}
function hmac(data) {
  return base64url(crypto.createHmac("sha256", SECRET).update(data).digest());
}
function makeRunToken({ name, runId, expiresAt }) {
  const payload = { n: name, i: runId, e: expiresAt };
  const body = base64url(Buffer.from(JSON.stringify(payload), "utf8"));
  return `${body}.${hmac(body)}`;
}
function verifyRunToken(token) {
  const [body, sig] = String(token || "").split(".");
  if (!body || !sig) return { ok: false, reason: "bad token format" };
  const expected = hmac(body);
  if (sig !== expected) return { ok: false, reason: "bad signature" };
  let payload;
  try {
    payload = JSON.parse(Buffer.from(body.replaceAll("-", "+").replaceAll("_", "/"), "base64").toString("utf8"));
  } catch {
    return { ok: false, reason: "bad token json" };
  }
  if (Date.now() > payload.e) return { ok: false, reason: "expired" };
  return { ok: true, payload };
}

app.get("/", (_req, res) => res.json({ ok: true }));

// Create table automatically on boot
await pool.query(`
  create table if not exists leaderboard (
    id bigserial primary key,
    name text not null,
    score integer not null check (score >= 0),
    lines integer not null check (lines >= 0),
    level integer not null check (level >= 1),
    duration_ms integer not null check (duration_ms >= 0),
    created_at timestamptz not null default now()
  );
  create index if not exists leaderboard_score_idx on leaderboard (score desc, created_at asc);
`);

app.post("/start", (req, res) => {
  const name = String(req.body?.name || "").trim();
  if (name.length < 1 || name.length > 20) return res.status(400).json({ ok: false, error: "name 1-20 chars" });
  if (!/^[a-zA-Z0-9 _.-]+$/.test(name)) return res.status(400).json({ ok: false, error: "invalid chars" });

  const runId = crypto.randomUUID();
  const expiresAt = Date.now() + 30 * 60 * 1000;
  const runToken = makeRunToken({ name, runId, expiresAt });
  res.json({ ok: true, runId, runToken, expiresAt });
});

app.post("/submit", submitLimiter, async (req, res) => {
  const name = String(req.body?.name || "").trim();
  const runId = String(req.body?.runId || "").trim();
  const runToken = String(req.body?.runToken || "").trim();

  const score = Number(req.body?.score);
  const lines = Number(req.body?.lines);
  const level = Number(req.body?.level);
  const durationMs = Number(req.body?.durationMs);

  if (!name || name.length > 20) return res.status(400).json({ ok: false, error: "bad name" });
  if (!runId) return res.status(400).json({ ok: false, error: "missing runId" });
  if (!Number.isInteger(score) || score < 0) return res.status(400).json({ ok: false, error: "bad score" });
  if (!Number.isInteger(lines) || lines < 0) return res.status(400).json({ ok: false, error: "bad lines" });
  if (!Number.isInteger(level) || level < 1) return res.status(400).json({ ok: false, error: "bad level" });
  if (!Number.isInteger(durationMs) || durationMs < 0) return res.status(400).json({ ok: false, error: "bad duration" });

  const v = verifyRunToken(runToken);
  if (!v.ok) return res.status(401).json({ ok: false, error: `token ${v.reason}` });
  if (v.payload.n !== name || v.payload.i !== runId) return res.status(401).json({ ok: false, error: "token mismatch" });

  // basic sanity
  const minutes = durationMs / 60000;
  if (minutes > 0 && score / minutes > 50000) return res.status(400).json({ ok: false, error: "score too high for duration" });

  const q = `
    insert into leaderboard (name, score, lines, level, duration_ms)
    values ($1, $2, $3, $4, $5)
    returning id, created_at
  `;
  const r = await pool.query(q, [name, score, lines, level, durationMs]);
  res.json({ ok: true, id: r.rows[0].id, createdAt: r.rows[0].created_at });
});

app.get("/top", async (req, res) => {
  const limit = Math.min(50, Math.max(1, Number(req.query.limit || 20)));
  const r = await pool.query(
    `select name, score, lines, level, duration_ms, created_at
     from leaderboard
     order by score desc, created_at asc
     limit $1`,
    [limit]
  );
  res.json({ ok: true, rows: r.rows });
});

app.listen(PORT, () => console.log(`Listening on ${PORT}`));
