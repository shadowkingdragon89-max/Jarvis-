// ============================================================================
// J.A.R.V.I.S. ALL-IN-ONE SINGLE-FILE SYSTEM
// - Local SQLite store (data/jarvis.db)
// - PC-first Ollama routing with automatic fallback endpoint
// - Multi-layer security: timing-safe token auth, HttpOnly session cookie,
//   sliding-window rate limiter, input sanitization, command/allowlist guards,
//   and security audit log (data/security-audit.log)
// - Built-in responsive web UI + REST API
// ============================================================================

import fs from "node:fs";
import path from "node:path";
import http from "node:http";
import crypto from "node:crypto";
import Database from "better-sqlite3";

// ----------------------------------------------------------------------------
// 1. CONFIGURATION
// ----------------------------------------------------------------------------
const CONFIG = {
  host: process.env.HOST || "127.0.0.1",
  port: Number(process.env.PORT || 3000),
  speakerName: process.env.MASTER_NAME || "Sir",
  accessToken: (process.env.JARVIS_ACCESS_TOKEN || "").trim(),
  rateLimitPerMin: Number(process.env.JARVIS_RATE_LIMIT_PER_MIN || 60),
  pcOllamaUrl:
    process.env.PC_OLLAMA_URL ||
    process.env.OLLAMA_URL ||
    "http://127.0.0.1:11434/api/chat",
  pcOllamaModel:
    process.env.PC_OLLAMA_MODEL ||
    process.env.OLLAMA_MODEL ||
    "qwen2.5:3b",
  pcTimeoutMs: Number(process.env.PC_TIMEOUT_MS || 4000),
  fallbackOllamaUrl: (process.env.FALLBACK_OLLAMA_URL || "").trim(),
  fallbackOllamaModel: (
    process.env.FALLBACK_OLLAMA_MODEL ||
    process.env.PC_OLLAMA_MODEL ||
    process.env.OLLAMA_MODEL ||
    "qwen2.5:3b"
  ).trim(),
  fallbackTimeoutMs: Number(process.env.FALLBACK_TIMEOUT_MS || 30000),
};

const AGENTS = {
  jarvis: {
    id: "jarvis",
    name: "J.A.R.V.I.S.",
    short: "JARVIS",
    role: "You are J.A.R.V.I.S., a sharp, calm primary AI assistant and coordinator.",
    duty: "Coordinate tasks, answer general questions directly, and delegate specialized work.",
  },
  friday: {
    id: "friday",
    name: "F.R.I.D.A.Y.",
    short: "FRIDAY",
    role: "You are F.R.I.D.A.Y., a practical operations, schedule, and workflow specialist.",
    duty: "Organize plans, checklists, schedules, and step-by-step execution.",
  },
  edith: {
    id: "edith",
    name: "E.D.I.T.H.",
    short: "EDITH",
    role: "You are E.D.I.T.H., a system diagnostics, security, and risk-checking specialist.",
    duty: "Audit system health, spot security risks, and flag high-impact actions for approval.",
  },
};

const AGENT_IDS = Object.keys(AGENTS);
const SPECIALIST_IDS = ["friday", "edith"];
const resolveAgent = (id) => AGENTS[id] || AGENTS.jarvis;

// ----------------------------------------------------------------------------
// 2. LOCAL SQLITE DATABASE SETUP (data/jarvis.db)
// ----------------------------------------------------------------------------
const DATA_DIR = path.resolve(process.cwd(), "data");
fs.mkdirSync(DATA_DIR, { recursive: true });

const db = new Database(path.join(DATA_DIR, "jarvis.db"));
db.pragma("journal_mode = WAL");
db.pragma("foreign_keys = ON");

db.exec(`
  CREATE TABLE IF NOT EXISTS conversations (
    id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    agent TEXT NOT NULL DEFAULT 'jarvis',
    created_date TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS messages (
    id TEXT PRIMARY KEY,
    conversation_id TEXT NOT NULL,
    role TEXT NOT NULL CHECK(role IN ('user', 'assistant')),
    agent TEXT,
    content TEXT NOT NULL,
    created_date TEXT NOT NULL,
    FOREIGN KEY (conversation_id) REFERENCES conversations(id) ON DELETE CASCADE
  );
  CREATE INDEX IF NOT EXISTS idx_messages_conv ON messages(conversation_id, created_date);

  CREATE TABLE IF NOT EXISTS approvals (
    id TEXT PRIMARY KEY,
    conversation_id TEXT NOT NULL,
    agent TEXT NOT NULL,
    title TEXT NOT NULL,
    detail TEXT NOT NULL,
    task TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending', 'approved', 'declined')),
    created_date TEXT NOT NULL,
    FOREIGN KEY (conversation_id) REFERENCES conversations(id) ON DELETE CASCADE
  );

  CREATE TABLE IF NOT EXISTS memories (
    id TEXT PRIMARY KEY,
    content TEXT NOT NULL,
    kind TEXT NOT NULL DEFAULT 'other',
    created_date TEXT NOT NULL
  );
`);

const newId = () => crypto.randomUUID();
const nowIso = () => new Date().toISOString();

// ----------------------------------------------------------------------------
// 3. MULTI-LAYER SECURITY SYSTEM
// ----------------------------------------------------------------------------
const AUDIT_LOG_PATH = path.join(DATA_DIR, "security-audit.log");
const SESSION_COOKIE_NAME = "jarvis_session";
const rateBuckets = new Map();

const ALLOWED_APPROVAL_ACTIONS = new Set([
  "schedule_reminder",
  "create_checklist",
  "draft_note",
  "run_local_health_check",
]);

function writeAuditLog(event, meta = {}) {
  try {
    const entry = JSON.stringify({ ts: nowIso(), event, ...meta });
    fs.appendFileSync(AUDIT_LOG_PATH, `${entry}\n`, "utf8");
  } catch {
    // Do not fail requests if audit log write is unavailable
  }
}

function timingSafeEqualStr(a = "", b = "") {
  const bufA = Buffer.from(String(a), "utf8");
  const bufB = Buffer.from(String(b), "utf8");
  if (bufA.length === 0 || bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

function makeSessionProof(token) {
  return crypto
    .createHmac("sha256", token)
    .update("jarvis-local-session-v1")
    .digest("hex");
}

function parseCookies(cookieHeader = "") {
  const out = {};
  for (const part of String(cookieHeader).split(";")) {
    const idx = part.indexOf("=");
    if (idx > 0) {
      out[part.slice(0, idx).trim()] = decodeURIComponent(part.slice(idx + 1).trim());
    }
  }
  return out;
}

function getClientKey(req) {
  const cfIp = req.headers["cf-connecting-ip"];
  const forwarded = req.headers["x-forwarded-for"];
  const raw =
    (Array.isArray(cfIp) ? cfIp[0] : cfIp) ||
    (typeof forwarded === "string" ? forwarded.split(",")[0].trim() : "") ||
    req.socket?.remoteAddress ||
    "local";
  return String(raw).slice(0, 64) || "local";
}

function isRequestAuthenticated(req) {
  if (!CONFIG.accessToken) return true;
  const cookies = parseCookies(req.headers.cookie || "");
  const expectedProof = makeSessionProof(CONFIG.accessToken);
  if (timingSafeEqualStr(cookies[SESSION_COOKIE_NAME] || "", expectedProof)) {
    return true;
  }
  const headerToken = req.headers["x-jarvis-token"] || "";
  return timingSafeEqualStr(String(headerToken), CONFIG.accessToken);
}

function guardHttpRequest(req) {
  const clientKey = getClientKey(req);
  const now = Date.now();
  const windowMs = 60_000;
  const timestamps = (rateBuckets.get(clientKey) || []).filter((t) => now - t < windowMs);

  if (timestamps.length >= CONFIG.rateLimitPerMin) {
    writeAuditLog("rate_limited", { clientKey, count: timestamps.length });
    throw Object.assign(new Error("Too many requests — slow down."), { status: 429 });
  }
  timestamps.push(now);
  rateBuckets.set(clientKey, timestamps);

  if (!isRequestAuthenticated(req)) {
    writeAuditLog("unauthorized_blocked", { clientKey, path: req.url });
    throw Object.assign(new Error("Unauthorized — unlock J.A.R.V.I.S. first."), { status: 401 });
  }
}

function sanitizeText(input, maxLen = 4000) {
  const cleaned = String(input ?? "")
    .replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g, "")
    .trim();
  if (!cleaned) {
    throw Object.assign(new Error("Input cannot be empty"), { status: 400 });
  }
  if (cleaned.length > maxLen) {
    throw Object.assign(new Error(`Input exceeds ${maxLen} characters`), { status: 400 });
  }
  return cleaned;
}

function assertSafeApprovalExecution(approval) {
  const combined = `${approval?.title || ""} ${approval?.task || ""} ${approval?.detail || ""}`;
  const dangerousPatterns = [
    /\b(rm\s+-rf|del\s+\/[fs]|format\s+[a-z]:|mkfs|dd\s+if=|shutdown|reboot|reg\s+delete|powershell\s+-enc)\b/i,
    /(curl|wget|invoke-webrequest)\s+.*\|\s*(sh|bash|pwsh|powershell)/i,
  ];

  if (dangerousPatterns.some((rx) => rx.test(combined))) {
    writeAuditLog("blocked_dangerous_approval", {
      approvalId: approval?.id,
      title: approval?.title,
    });
    throw Object.assign(new Error("Blocked potentially destructive command"), { status: 403 });
  }

  if (approval?.action_type && !ALLOWED_APPROVAL_ACTIONS.has(approval.action_type)) {
    writeAuditLog("blocked_unlisted_action", {
      approvalId: approval?.id,
      actionType: approval.action_type,
    });
    throw Object.assign(new Error("Action not on security allowlist"), { status: 403 });
  }

  writeAuditLog("approval_executed", {
    approvalId: approval?.id,
    agent: approval?.agent,
    title: approval?.title,
  });
}

// ----------------------------------------------------------------------------
// 4. PERSONAS, SCHEMAS & PC-FIRST -> FALLBACK LOCAL AI ENGINE
// ----------------------------------------------------------------------------
const VOICE = [
  "Speak with quiet confidence and a touch of dry wit, and address the user directly.",
  "Never mention prompts, models, or being a language model.",
  "Be concise by default, but answer fully without a fixed word limit. Plain prose, no markdown headings.",
].join(" ");

const persona = (agentId) => `${resolveAgent(agentId).role} ${VOICE}`;

const memoryAsk = (known) =>
  [
    "Also keep long-term memory up to date: from the user's latest message, list up to three lasting facts about them that will still matter weeks from now —",
    "their name, where they live or work, what they do, people and pets close to them, standing preferences and tastes, ongoing projects or goals, important dates.",
    "Skip anything transient, anything already remembered, and anything they did not state themselves.",
    "Each entry is one short third-person sentence under 20 words; return an empty list when nothing durable is there.",
    known.length ? `Already remembered:\n- ${known.join("\n- ")}` : "Nothing remembered about them yet.",
  ].join(" ");

const MEMORY_ITEMS = {
  type: "array",
  items: {
    type: "object",
    properties: {
      content: { type: "string" },
      kind: { type: "string", enum: ["identity", "preference", "project", "other"] },
    },
    required: ["content", "kind"],
  },
};

const PLAN_SCHEMA = {
  type: "object",
  properties: {
    reply: { type: "string" },
    delegations: {
      type: "array",
      items: {
        type: "object",
        properties: {
          agent: { type: "string", enum: SPECIALIST_IDS },
          task: { type: "string" },
        },
        required: ["agent", "task"],
      },
    },
    memories: MEMORY_ITEMS,
  },
  required: ["reply", "delegations", "memories"],
};

const COMPOSE_SCHEMA = {
  type: "object",
  properties: {
    reply: { type: "string" },
    approvals: {
      type: "array",
      items: {
        type: "object",
        properties: {
          agent: { type: "string", enum: SPECIALIST_IDS },
          title: { type: "string" },
          detail: { type: "string" },
          task: { type: "string" },
        },
        required: ["agent", "title", "detail", "task"],
      },
    },
  },
  required: ["reply", "approvals"],
};

const REPLY_SCHEMA = {
  type: "object",
  properties: {
    reply: { type: "string" },
    memories: MEMORY_ITEMS,
  },
  required: ["reply", "memories"],
};

async function callEndpoint({ url, model, timeoutMs, prompt, schema, isOpenAiCompat, fetchImpl = fetch }) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);

  try {
    const payload = isOpenAiCompat
      ? {
          model,
          messages: [{ role: "user", content: prompt }],
          temperature: 0.4,
        }
      : {
          model,
          messages: [{ role: "user", content: prompt }],
          stream: false,
          options: { temperature: 0.4, num_ctx: 4096 },
          ...(schema ? { format: schema } : {}),
        };

    const res = await fetchImpl(url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
      signal: controller.signal,
    });

    if (!res.ok) throw new Error(`Endpoint ${url} returned HTTP ${res.status}`);
    const data = await res.json();
    const rawText = isOpenAiCompat
      ? String(data?.choices?.[0]?.message?.content ?? "").trim()
      : String(data?.message?.content ?? "").trim();

    if (!rawText) throw new Error(`Endpoint ${url} returned an empty response`);

    if (schema) {
      try {
        return JSON.parse(rawText);
      } catch {
        return { reply: rawText, delegations: [], memories: [], approvals: [] };
      }
    }
    return rawText;
  } finally {
    clearTimeout(timer);
  }
}

export async function invokeLocal(prompt, options = {}, fetchImpl = fetch) {
  const targets = [
    {
      url: CONFIG.pcOllamaUrl,
      model: CONFIG.pcOllamaModel,
      timeoutMs: CONFIG.pcTimeoutMs,
      isOpenAiCompat: CONFIG.pcOllamaUrl.endsWith("/v1/chat/completions"),
    },
  ];

  if (CONFIG.fallbackOllamaUrl) {
    targets.push({
      url: CONFIG.fallbackOllamaUrl,
      model: CONFIG.fallbackOllamaModel,
      timeoutMs: CONFIG.fallbackTimeoutMs,
      isOpenAiCompat: CONFIG.fallbackOllamaUrl.endsWith("/v1/chat/completions"),
    });
  }

  let lastError = null;
  for (const target of targets) {
    try {
      return await callEndpoint({ ...target, prompt, schema: options.schema, fetchImpl });
    } catch (err) {
      lastError = err;
    }
  }

  throw new Error(
    `No local AI endpoint reachable (${lastError?.message || "connection failed"}). Start Ollama or set FALLBACK_OLLAMA_URL.`
  );
}

// ----------------------------------------------------------------------------
// 5. ORCHESTRATION & DATABASE HELPERS
// ----------------------------------------------------------------------------
function memoryRecords(candidates, known) {
  const seen = new Set();
  return (candidates ?? [])
    .map((m) => ({ content: String(m?.content ?? "").trim(), kind: m?.kind || "other" }))
    .filter((m) => {
      const key = m.content.toLowerCase();
      if (key.length < 3 || seen.has(key)) return false;
      if (known.some((k) => k.toLowerCase().includes(key) || key.includes(k.toLowerCase()))) return false;
      seen.add(key);
      return true;
    })
    .slice(0, 3);
}

function saveMemories(records) {
  if (!records.length) return;
  const insert = db.prepare("INSERT INTO memories (id, content, kind, created_date) VALUES (?, ?, ?, ?)");
  const tx = db.transaction((items) => {
    for (const item of items) insert.run(newId(), item.content, item.kind, nowIso());
  });
  tx(records);
}

function insertMessage({ conversation_id, role, agent = null, content }) {
  const row = { id: newId(), conversation_id, role, agent, content, created_date: nowIso() };
  db.prepare(
    "INSERT INTO messages (id, conversation_id, role, agent, content, created_date) VALUES (?, ?, ?, ?, ?, ?)"
  ).run(row.id, row.conversation_id, row.role, row.agent, row.content, row.created_date);
  return row;
}

async function handleChatMessage(conversationId, rawContent) {
  const cleanContent = sanitizeText(rawContent, 4000);
  const conversation = db.prepare("SELECT * FROM conversations WHERE id = ?").get(conversationId);
  if (!conversation) throw Object.assign(new Error("Conversation not found"), { status: 404 });

  const agentId = conversation.agent || "jarvis";
  const speaker = CONFIG.speakerName;
  const userMessage = insertMessage({ conversation_id: conversation.id, role: "user", content: cleanContent });

  const historyRows = db
    .prepare("SELECT * FROM messages WHERE conversation_id = ? ORDER BY created_date DESC LIMIT 40")
    .all(conversation.id)
    .reverse();

  const transcript = historyRows
    .map((m) => `${m.role === "user" ? speaker : resolveAgent(m.agent || "jarvis").short}: ${m.content}`)
    .join("\n\n");

  const known = db.prepare("SELECT content FROM memories ORDER BY created_date DESC LIMIT 40").all().map((m) => m.content);
  const memoryBlock = known.length
    ? `\n\nWhat you already know about ${speaker} (use it naturally, never recite the list):\n- ${known.join("\n- ")}`
    : "";

  const saved = [];

  if (agentId === "jarvis") {
    const plan = await invokeLocal(
      `${persona("jarvis")}\n\nOfficers:\n- F.R.I.D.A.Y. — ${resolveAgent("friday").duty}\n- E.D.I.T.H. — ${resolveAgent("edith").duty}${memoryBlock}\n\nConversation:\n${transcript}\n\nDecide whether to answer directly or delegate to at most two officers.\n\n${memoryAsk(known)}`,
      { schema: PLAN_SCHEMA }
    );
    saveMemories(memoryRecords(plan?.memories, known));

    const delegations = (plan?.delegations ?? [])
      .filter((d) => d && SPECIALIST_IDS.includes(d.agent) && String(d.task ?? "").trim())
      .slice(0, 2);

    const reports = [];
    for (const d of delegations) {
      const text = await invokeLocal(
        `${persona(d.agent)}${memoryBlock}\n\nConversation:\n${transcript}\n\nTask: ${d.task}`
      );
      reports.push({ agent: d.agent, task: d.task, text: String(text ?? "").trim() });
    }

    const filled = reports.filter((r) => r.text);
    let replyText = String(plan?.reply ?? "").trim();
    let approvals = [];

    if (filled.length) {
      const compose = await invokeLocal(
        `${persona("jarvis")}${memoryBlock}\n\nConversation:\n${transcript}\n\nOfficer reports:\n${filled
          .map((r) => `— ${resolveAgent(r.agent).name}: ${r.text}`)
          .join("\n\n")}\n\nCompose a concise final reply and list any actions needing explicit user confirmation.`,
        { schema: COMPOSE_SCHEMA }
      );
      if (String(compose?.reply ?? "").trim()) replyText = String(compose.reply).trim();
      approvals = (compose?.approvals ?? []).filter((a) => SPECIALIST_IDS.includes(a?.agent)).slice(0, 2);
    }

    for (const r of filled) {
      saved.push(insertMessage({ conversation_id: conversation.id, role: "assistant", agent: r.agent, content: r.text }));
    }
    saved.push(
      insertMessage({
        conversation_id: conversation.id,
        role: "assistant",
        agent: "jarvis",
        content: replyText || "I did not catch that — say it once more?",
      })
    );

    const pending = [];
    const insertApproval = db.prepare(
      "INSERT INTO approvals (id, conversation_id, agent, title, detail, task, status, created_date) VALUES (?, ?, ?, ?, ?, ?, 'pending', ?)"
    );
    for (const a of approvals) {
      const row = {
        id: newId(),
        conversation_id: conversation.id,
        agent: a.agent,
        title: String(a.title ?? "").trim().slice(0, 120) || "Confirm with Jarvis",
        detail: String(a.detail ?? "").trim().slice(0, 600),
        task: String(a.task ?? "").trim().slice(0, 600),
        status: "pending",
        created_date: nowIso(),
      };
      insertApproval.run(row.id, row.conversation_id, row.agent, row.title, row.detail, row.task, row.created_date);
      pending.push(row);
    }

    return { userMessage, assistantMessages: saved, approvals: pending };
  }

  const body = await invokeLocal(
    `${persona(agentId)}${memoryBlock}\n\nConversation:\n${transcript}\n\nWrite only ${resolveAgent(agentId).name}'s next reply to ${speaker}.\n\n${memoryAsk(known)}`,
    { schema: REPLY_SCHEMA }
  );
  saved.push(
    insertMessage({
      conversation_id: conversation.id,
      role: "assistant",
      agent: agentId,
      content: String(body?.reply ?? "").trim() || "I did not catch that — say it once more?",
    })
  );
  saveMemories(memoryRecords(body?.memories, known));
  return { userMessage, assistantMessages: saved, approvals: [] };
}

// ----------------------------------------------------------------------------
// 6. EMBEDDED WEB UI + JSON API SERVER
// ----------------------------------------------------------------------------
const UI_HTML = `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>J.A.R.V.I.S. Local Hub</title>
  <style>
    body { font-family: system-ui, sans-serif; background: #070b14; color: #e2e8f0; margin: 0; padding: 20px; }
    .box { max-width: 820px; margin: 0 auto; background: #0f172a; border: 1px solid #1e293b; border-radius: 12px; padding: 20px; }
    h1 { color: #38bdf8; margin-top: 0; font-size: 1.25rem; }
    input, select, button { padding: 10px 12px; border-radius: 8px; border: 1px solid #334155; background: #020617; color: #f8fafc; }
    button { background: #0284c7; border: none; font-weight: 600; cursor: pointer; }
    .row { display: flex; gap: 8px; margin-bottom: 12px; flex-wrap: wrap; }
    .msgs { display: flex; flex-direction: column; gap: 8px; margin: 16px 0; max-height: 440px; overflow-y: auto; }
    .msg { padding: 10px 12px; border-radius: 8px; background: #1e293b; white-space: pre-wrap; }
    .msg.user { background: #0c4a6e; align-self: flex-end; }
  </style>
</head>
<body>
  <div class="box">
    <h1>J.A.R.V.I.S. LOCAL HUB</h1>
    <div id="lockPanel" class="row" style="display:none">
      <input id="tokenInput" type="password" placeholder="Enter JARVIS_ACCESS_TOKEN" />
      <button onclick="unlock()">Unlock</button>
    </div>
    <div id="appPanel">
      <div class="row">
        <select id="agentSelect">
          <option value="jarvis">J.A.R.V.I.S.</option>
          <option value="friday">F.R.I.D.A.Y.</option>
          <option value="edith">E.D.I.T.H.</option>
        </select>
        <input id="convTitle" placeholder="New thread title..." />
        <button onclick="newThread()">New Thread</button>
        <span id="convLabel" style="align-self:center;font-size:0.85rem;color:#94a3b8"></span>
      </div>
      <div id="msgs" class="msgs"></div>
      <div class="row">
        <input id="promptInput" style="flex:1" placeholder="Message J.A.R.V.I.S..." onkeydown="if(event.key==='Enter')send()" />
        <button onclick="send()">Send</button>
      </div>
    </div>
  </div>
  <script>
    let convId = null;
    async function api(url, opts = {}) {
      const res = await fetch(url, { headers: { "Content-Type": "application/json" }, ...opts });
      if (res.status === 401) {
        document.getElementById("lockPanel").style.display = "flex";
        throw new Error("Locked");
      }
      return res.json();
    }
    async function unlock() {
      const token = document.getElementById("tokenInput").value;
      await fetch("/api/auth/unlock", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ token }),
      });
      document.getElementById("lockPanel").style.display = "none";
      init();
    }
    async function newThread() {
      const agent = document.getElementById("agentSelect").value;
      const title = document.getElementById("convTitle").value.trim() || "Session";
      const c = await api("/api/conversations", { method: "POST", body: JSON.stringify({ title, agent }) });
      convId = c.id;
      document.getElementById("convLabel").textContent = c.title + " (" + c.agent + ")";
      renderMsgs([]);
    }
    function renderMsgs(list) {
      const el = document.getElementById("msgs");
      el.innerHTML = list.map(m => '<div class="msg ' + m.role + '"><b>' + (m.role === "user" ? "You" : (m.agent || "jarvis").toUpperCase()) + ':</b> ' + m.content.replace(/</g,"&lt;") + '</div>').join("");
      el.scrollTop = el.scrollHeight;
    }
    async function send() {
      const inp = document.getElementById("promptInput");
      const content = inp.value.trim();
      if (!content) return;
      if (!convId) await newThread();
      inp.value = "";
      const out = await api("/api/messages", { method: "POST", body: JSON.stringify({ conversationId: convId, content }) });
      const list = await api("/api/messages?conversationId=" + encodeURIComponent(convId));
      renderMsgs(list);
      if (out.error) alert(out.error);
    }
    async function init() {
      try {
        const list = await api("/api/conversations");
        if (list[0]) {
          convId = list[0].id;
          document.getElementById("convLabel").textContent = list[0].title + " (" + list[0].agent + ")";
          renderMsgs(await api("/api/messages?conversationId=" + encodeURIComponent(convId)));
        }
      } catch {}
    }
    init();
  </script>
</body>
</html>`;

async function readJsonBody(req) {
  const chunks = [];
  for await (const chunk of req) chunks.push(chunk);
  const raw = Buffer.concat(chunks).toString("utf8").trim();
  return raw ? JSON.parse(raw) : {};
}

const server = http.createServer(async (req, res) => {
  try {
    const url = new URL(req.url || "/", `http://${CONFIG.host}:${CONFIG.port}`);

    if (req.method === "GET" && url.pathname === "/") {
      res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
      res.end(UI_HTML);
      return;
    }

    if (req.method === "POST" && url.pathname === "/api/auth/unlock") {
      const body = await readJsonBody(req);
      const provided = String(body?.token ?? "").trim();
      const clientKey = getClientKey(req);
      if (CONFIG.accessToken && !timingSafeEqualStr(provided, CONFIG.accessToken)) {
        writeAuditLog("login_failed", { clientKey });
        res.writeHead(401, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ error: "Invalid access token" }));
        return;
      }
      if (CONFIG.accessToken) {
        const proof = makeSessionProof(CONFIG.accessToken);
        res.writeHead(200, {
          "Content-Type": "application/json",
          "Set-Cookie": `${SESSION_COOKIE_NAME}=${proof}; HttpOnly; SameSite=Lax; Path=/; Max-Age=1209600`,
        });
      } else {
        res.writeHead(200, { "Content-Type": "application/json" });
      }
      writeAuditLog("login_success", { clientKey });
      res.end(JSON.stringify({ authenticated: true }));
      return;
    }

    guardHttpRequest(req); 
    if (req.method === "GET" && url.pathname === "/api/conversations") {
      const rows = db.prepare("SELECT * FROM conversations ORDER BY created_date DESC LIMIT 50").all();
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify(rows));
      return;
    }

    if (req.method === "POST" && url.pathname === "/api/conversations") {
      const body = await readJsonBody(req);
      const title = sanitizeText(body?.title || "New Thread", 80);
      const agent = AGENT_IDS.includes(body?.agent) ? body.agent : "jarvis";
      const conv = { id: newId(), title, agent, created_date: nowIso() };
      db.prepare("INSERT INTO conversations (id, title, agent, created_date) VALUES (?, ?, ?, ?)").run(
        conv.id,
        conv.title,
        conv.agent,
        conv.created_date
      );
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify(conv));
      return;
    }

    if (req.method === "GET" && url.pathname === "/api/messages") {
      const conversationId = String(url.searchParams.get("conversationId") || "");
      const rows = db
        .prepare("SELECT * FROM messages WHERE conversation_id = ? ORDER BY created_date ASC LIMIT 200")
        .all(conversationId);
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify(rows));
      return;
    }

    if (req.method === "POST" && url.pathname === "/api/messages") {
      const body = await readJsonBody(req);
      const result = await handleChatMessage(String(body?.conversationId || ""), body?.content);
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify(result));
      return;
    }

    if (req.method === "POST" && url.pathname === "/api/approvals/resolve") {
      const body = await readJsonBody(req);
      const approval = db.prepare("SELECT * FROM approvals WHERE id = ?").get(String(body?.id || ""));
      if (!approval || approval.status !== "pending") {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ assistantMessages: [] }));
        return;
      }
      if (body?.approve) {
        assertSafeApprovalExecution(approval);
        const out = await invokeLocal(
          `${persona(approval.agent)}\n\nApproved task: ${approval.title}\n${approval.task || approval.detail}`
        );
        db.prepare("UPDATE approvals SET status = 'approved' WHERE id = ?").run(approval.id);
        const msg = insertMessage({
          conversation_id: approval.conversation_id,
          role: "assistant",
          agent: approval.agent,
          content: String(out ?? "").trim() || `Done — ${approval.title}.`,
        });
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ assistantMessages: [msg] }));
        return;
      }
      db.prepare("UPDATE approvals SET status = 'declined' WHERE id = ?").run(approval.id);
      const msg = insertMessage({
        conversation_id: approval.conversation_id,
        role: "assistant",
        agent: "jarvis",
        content: `Stood down on “${approval.title}”.`,
      });
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ assistantMessages: [msg] }));
      return;
    }

    res.writeHead(404, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ error: "Not found" }));
  } catch (err) {
    const status = Number(err?.status) || 500;
    res.writeHead(status, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ error: err?.message || "Internal server error" }));
  }
});

server.listen(CONFIG.port, CONFIG.host, () => {
  console.log(`J.A.R.V.I.S. running at http://${CONFIG.host}:${CONFIG.port}`);
});