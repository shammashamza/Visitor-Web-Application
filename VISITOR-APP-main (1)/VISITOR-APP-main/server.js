require("dotenv").config();
const express = require("express");
const { Pool } = require("pg");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const crypto = require("node:crypto");
const fs = require("fs/promises");
const path = require("path");
const { spawn } = require("child_process");
const cron = require("node-cron");
const { createDailyReportPdf } = require("./daily-report-pdf");
const { format: formatDate } = require("./public/date-format");
const { displayFloor } = require("./public/floor-format");
const { normalizeRecipients } = require("./email-recipients");
const {
  decryptSecret,
  encryptSecret,
  generateTotpQr,
  generateTotpSecret,
  matchingTotpCounter,
  safeEqualText,
} = require("./two-factor");
const { normalizeUsername } = require("./usernames");

const {
  DATABASE_URL,
  JWT_SECRET,
  PORT = 3000,
  TZ_NAME = "Asia/Qatar",
  PGSSL,
} = process.env;
if (!DATABASE_URL || !JWT_SECRET) {
  console.error("Set DATABASE_URL and JWT_SECRET in .env");
  process.exit(1);
}
const TOTP_KEY = crypto
  .createHash("sha256")
  .update(process.env.TOTP_ENCRYPTION_KEY || JWT_SECRET)
  .digest();

const pool = new Pool({
  connectionString: DATABASE_URL,
  ssl: PGSSL === "true" ? { rejectUnauthorized: false } : undefined,
});
const q = (text, params) => pool.query(text, params);
async function tx(fn) {
  const c = await pool.connect();
  try {
    await c.query("BEGIN");
    const r = await fn(c);
    await c.query("COMMIT");
    return r;
  } catch (e) {
    await c.query("ROLLBACK").catch(() => {});
    throw e;
  } finally {
    c.release();
  }
}

const PERMS = [
  "register",
  "upload",
  "scan",
  "checkout",
  "history",
  "inside",
  "export",
  "editEntry",
  "delete",
  "notifications",
];
const RECEP = ["register", "upload", "scan", "checkout", "history", "inside"];
const ROLES = ["admin", "user"];
const KINDS = ["company", "floor"];
const effPerms = (u) =>
  u.role === "admin" ? PERMS : u.perms || [];
const clean = (s, n = 100) =>
  String(s ?? "")
    .trim()
    .slice(0, n);
const bad = (res, m, c = 400) => res.status(c).json({ error: m });
const today = () =>
  new Intl.DateTimeFormat("en-CA", { timeZone: TZ_NAME }).format(new Date());
const dto = (r) => ({
  id: String(r.id),
  name: r.name,
  qid: r.qid,
  mob: r.mob,
  host: r.host,
  floor: r.floor,
  dept: r.dept,
  idc: r.idc,
  day: r.day,
  inAt: Number(r.in_at),
  outAt: r.out_at ? Number(r.out_at) : null,
});
const NAME_RE = /^[\p{L}][\p{L}\p{M} .'’-]{1,79}$/u;
const PW_MSG =
  "Password must be 8-100 characters with at least one letter and one number.";
const strongPw = (p) => /^(?=.*[A-Za-z])(?=.*\d).{8,100}$/.test(p);
function label(raw, max) {
  const s = String(raw ?? "")
    .trim()
    .replace(/\s+/g, " ");
  if (!s) return { e: "Enter a name." };
  if (s.length > max) return { e: `Name is too long (max ${max}).` };
  if (/[<>\u0000-\u001f]/.test(s))
    return { e: "Name contains invalid characters." };
  return { v: s };
}
const isId = (s) => /^\d{1,15}$/.test(String(s));
const BACKUP_DIR = process.env.BACKUP_DIR || path.join(__dirname, "backups");
let backupJob = null;
let summaryJob = null;

function pgDumpEnv() {
  const db = new URL(DATABASE_URL);
  const env = {
    ...process.env,
    PGHOST: db.hostname.replace(/^\[|\]$/g, ""),
    PGPORT: db.port || "5432",
    PGUSER: decodeURIComponent(db.username),
    PGPASSWORD: decodeURIComponent(db.password),
    PGDATABASE: decodeURIComponent(db.pathname.slice(1)),
  };
  for (const [key, value] of db.searchParams) {
    const pgKey = {
      application_name: "PGAPPNAME",
      connect_timeout: "PGCONNECT_TIMEOUT",
      options: "PGOPTIONS",
      sslcert: "PGSSLCERT",
      sslkey: "PGSSLKEY",
      sslmode: "PGSSLMODE",
      sslrootcert: "PGSSLROOTCERT",
      target_session_attrs: "PGTARGETSESSIONATTRS",
    }[key];
    if (pgKey) env[pgKey] = value;
  }
  if (PGSSL === "true") env.PGSSLMODE = "no-verify";
  return env;
}

async function createScheduledBackup() {
  const date = today();
  const output = path.join(BACKUP_DIR, `visitors_${date}_${Date.now()}.dump`);
  const temporary = `${output}.${process.pid}.tmp`;
  let saved = false;
  try {
    await fs.mkdir(BACKUP_DIR, { recursive: true });
    await new Promise((resolve, reject) => {
      const dump = spawn(
        "pg_dump",
        [
          "--format=custom",
          "--no-owner",
          "--no-acl",
          "--file",
          temporary,
        ],
        { env: pgDumpEnv(), stdio: ["ignore", "ignore", "pipe"] },
      );
      let stderr = "";
      dump.stderr.setEncoding("utf8").on("data", (chunk) => {
        stderr = (stderr + chunk).slice(-4000);
      });
      dump.on("error", reject);
      dump.on("close", (code) =>
        code === 0
          ? resolve()
          : reject(new Error(stderr || `pg_dump exited ${code}`)),
      );
    });
    await fs.rename(temporary, output);
    saved = true;
    const cutoff = Date.now() - 30 * 24 * 60 * 60 * 1000;
    const backups = await fs.readdir(BACKUP_DIR, { withFileTypes: true });
    for (const entry of backups) {
      if (
        !entry.isFile() ||
        !/^visitors_\d{4}-\d{2}-\d{2}_\d+\.dump$/.test(entry.name)
      )
        continue;
      const file = path.join(BACKUP_DIR, entry.name);
      if ((await fs.stat(file)).mtimeMs < cutoff) await fs.unlink(file);
    }
    console.log("Scheduled database backup saved:", output);
  } catch (e) {
    if (!saved) {
      try {
        await fs.unlink(temporary);
      } catch (cleanupError) {
        if (cleanupError.code !== "ENOENT")
          console.error(
            "Could not remove incomplete database backup:",
            cleanupError.message,
          );
      }
    }
    throw e;
  }
}

function scheduleBackup(enabled, time) {
  if (backupJob) {
    backupJob.stop();
    backupJob = null;
  }
  if (enabled) {
    const [hour, minute] = time.split(":").map(Number);
    backupJob = cron.schedule(
      `${minute} ${hour} * * *`,
      () =>
        createScheduledBackup().catch((e) =>
          console.error("Scheduled database backup failed:", e.message),
        ),
      { timezone: TZ_NAME },
    );
  }
}

async function getBackupSchedule() {
  const { rows } = await q(
    "SELECT key, value FROM settings WHERE key IN ('backup_enabled', 'backup_time')",
  );
  const settings = Object.fromEntries(rows.map((r) => [r.key, r.value]));
  return {
    enabled: settings.backup_enabled === "true",
    time: settings.backup_time || "02:00",
    timezone: TZ_NAME,
  };
}

function scheduleSummary(enabled, time) {
  if (summaryJob) {
    summaryJob.stop();
    summaryJob = null;
  }
  if (enabled) {
    const [hour, minute] = time.split(":").map(Number);
    summaryJob = cron.schedule(
      `${minute} ${hour} * * *`,
      () =>
        sendSummary().catch((e) =>
          console.error("Daily summary email failed:", e.message),
        ),
      { timezone: TZ_NAME },
    );
  }
}

async function getSummarySchedule() {
  const { rows } = await q(
    "SELECT key, value FROM settings WHERE key IN ('summary_enabled', 'summary_time', 'summary_to')",
  );
  const settings = Object.fromEntries(rows.map((r) => [r.key, r.value]));
  const recipient = settings.summary_to ?? SUMMARY_TO ?? "";
  const validEnvTime =
    typeof SUMMARY_TIME === "string" &&
    /^(?:[01]\d|2[0-3]):[0-5]\d$/.test(SUMMARY_TIME);
  return {
    enabled:
      settings.summary_enabled !== undefined
        ? settings.summary_enabled === "true"
        : Boolean(mailer && recipient.trim()),
    time: settings.summary_time || (validEnvTime ? SUMMARY_TIME : "18:00"),
    timezone: TZ_NAME,
    smtpConfigured: Boolean(mailer),
    configured: Boolean(mailer && recipient.trim()),
    recipient,
  };
}

async function state() {
  const [opt, cf, cd, dp] = await Promise.all([
    q("SELECT kind, name FROM options ORDER BY ord"),
    q("SELECT company, floor FROM company_floor"),
    q("SELECT company, dept, floor FROM company_dept ORDER BY company"),
    q("SELECT name FROM departments ORDER BY lower"),
  ]);
  const nat = (a, b) => a.localeCompare(b, undefined, { numeric: true });
  const companies = opt.rows
    .filter((o) => o.kind === "company")
    .map((o) => o.name);
  const floors = opt.rows
    .filter((o) => o.kind === "floor")
    .map((o) => o.name)
    .sort(nat);
  const companyFloors = {},
    companyDepts = {},
    companyDeptFloors = {};
  companies.forEach((c) => {
    companyFloors[c] = [];
    companyDepts[c] = [];
    companyDeptFloors[c] = {};
  });
  cf.rows.forEach((r) => companyFloors[r.company]?.push(r.floor));
  cd.rows.forEach((r) => {
    companyDepts[r.company]?.push(r.dept);
    if (r.floor && companyDeptFloors[r.company])
      companyDeptFloors[r.company][r.dept] = r.floor;
  });
  Object.values(companyFloors).forEach((a) => a.sort(nat));
  Object.values(companyDepts).forEach((a) =>
    a.sort((x, y) => x.localeCompare(y)),
  );
  return {
    companies,
    floors,
    companyFloors,
    companyDepts,
    companyDeptFloors,
    departments: dp.rows.map((r) => r.name),
  };
}
async function getBranding() {
  const { rows } = await q(
    "SELECT key, value FROM settings WHERE key IN ('logo', 'org_name')",
  );
  const m = Object.fromEntries(rows.map((r) => [r.key, r.value]));
  return { logo: m.logo || null, org: m.org_name || "" };
}
const known = async (kind) =>
  (await q("SELECT name FROM options WHERE kind = $1", [kind])).rows.map(
    (r) => r.name,
  );

const app = express();
app.set("trust proxy", 1);
// route handlers may be async: send any thrown error to the error handler instead of crashing
for (const m of ["get", "post", "patch", "delete"]) {
  const orig = app[m].bind(app);
  app[m] = (p, ...hs) =>
    orig(
      p,
      ...hs.map(
        (h) => (req, res, next) =>
          Promise.resolve(h(req, res, next)).catch(next),
      ),
    );
}
app.use(express.json({ limit: "8mb" }));
app.use(express.static(path.join(__dirname, "public")));
app.use(
  "/vendor/tesseract",
  express.static(path.join(__dirname, "node_modules/tesseract.js/dist")),
);
app.use(
  "/vendor/tesseract-core",
  express.static(path.join(__dirname, "node_modules/tesseract.js-core")),
);
app.use(
  "/vendor/tessdata",
  express.static(
    path.join(__dirname, "node_modules/@tesseract.js-data/eng"),
  ),
);

// --- auth ---
const tries = new Map();
const factorTries = new Map();
const passwordResetTries = new Map();
function limited(ip) {
  const now = Date.now(),
    t = (tries.get(ip) || []).filter((x) => now - x < 15 * 60e3);
  tries.set(ip, t);
  return t.length >= 10;
}
function factorLimited(ip, failed = false) {
  const now = Date.now(),
    t = (factorTries.get(ip) || []).filter((x) => now - x < 15 * 60e3);
  if (failed) t.push(now);
  factorTries.set(ip, t);
  return t.length >= 10;
}
function passwordResetLimited(ip, failed = false) {
  const now = Date.now(),
    t = (passwordResetTries.get(ip) || []).filter(
      (x) => now - x < 15 * 60e3,
    );
  if (failed) t.push(now);
  passwordResetTries.set(ip, t);
  return t.length >= 10;
}
const emailCodeHash = (username, code) =>
  crypto
    .createHmac("sha256", JWT_SECRET)
    .update(username + "\0" + code)
    .digest("hex");
const passwordResetCodeHash = (username, code) =>
  crypto
    .createHmac("sha256", JWT_SECRET)
    .update("password-reset\0" + username + "\0" + code)
    .digest("hex");
const issueSession = (u) => ({
  token: jwt.sign(
    { u: u.username, v: u.session_version || 0 },
    JWT_SECRET,
    { expiresIn: "12h" },
  ),
  username: u.username,
  role: u.role,
  perms: effPerms(u),
});
const issueFactorChallenge = async (u, method = u.two_factor_method) => {
  const challengeId = crypto.randomUUID();
  await q("UPDATE users SET two_factor_challenge_id = $2 WHERE username = $1", [
    u.username,
    challengeId,
  ]);
  return {
    id: challengeId,
    token: jwt.sign(
      { u: u.username, v: u.session_version || 0, purpose: "2fa", m: method },
      JWT_SECRET,
      { expiresIn: "5m", jwtid: challengeId },
    ),
  };
};
async function factorUser(challenge) {
  let payload;
  try {
    payload = jwt.verify(String(challenge || ""), JWT_SECRET);
  } catch {
    return null;
  }
  if (
    payload.purpose !== "2fa" ||
    !payload.u ||
    !payload.jti ||
    !["email", "totp"].includes(payload.m)
  )
    return null;
  const { rows } = await q("SELECT * FROM users WHERE username = $1", [
    payload.u,
  ]);
  const u = rows[0];
  if (
    !u ||
    !u.active ||
    Number(payload.v) !== Number(u.session_version || 0) ||
    payload.jti !== u.two_factor_challenge_id ||
    !(
      payload.m === u.two_factor_method ||
      (payload.m === "email" &&
        u.two_factor_method === "totp" &&
        u.email_fallback &&
        !!u.email)
    )
  )
    return null;
  u.factorChallengeId = payload.jti;
  u.factorMethod = payload.m;
  return u;
}
const emailHint = (email) => {
  const [name, domain] = email.split("@");
  return `${name.slice(0, 1)}${"*".repeat(Math.max(1, name.length - 1))}@${domain}`;
};
app.post("/api/password-reset/request", async (req, res) => {
  if (passwordResetLimited(req.ip))
    return bad(res, "Too many password-reset attempts. Try again later.", 429);
  passwordResetLimited(req.ip, true);
  const username = normalizeUsername(req.body.username);
  let recoveryAvailable = false;
  if (username && mailer && (SMTP_FROM || SMTP_USER)) {
    const code = String(crypto.randomInt(100000, 1000000));
    const codeHash = passwordResetCodeHash(username, code);
    const { rows } = await q(
      `UPDATE users
       SET password_reset_otp_hash = $2,
           password_reset_otp_expires_at = now() + interval '5 minutes',
           password_reset_otp_sent_at = now(),
           password_reset_otp_attempts = 0
       WHERE username = $1 AND password_reset_enabled AND active
         AND email IS NOT NULL AND email <> ''
         AND (password_reset_otp_sent_at IS NULL OR
              password_reset_otp_sent_at < now() - interval '1 minute')
       RETURNING email`,
      [username, codeHash],
    );
    if (rows.length) {
      try {
        await mailer.sendMail({
          from: SMTP_FROM || SMTP_USER,
          to: rows[0].email,
          subject: "Your visitor app password reset code",
          text: `Your password reset code is ${code}. It expires in 5 minutes. If you did not request a password reset, you can ignore this message.`,
        });
        recoveryAvailable = true;
      } catch (e) {
        await q(
          "UPDATE users SET password_reset_otp_hash = NULL, password_reset_otp_expires_at = NULL, password_reset_otp_sent_at = NULL, password_reset_otp_attempts = 0 WHERE username = $1 AND password_reset_otp_hash = $2",
          [username, codeHash],
        );
        console.error("Password reset email delivery failed:", e.message);
      }
    }
    if (!recoveryAvailable) {
      const { rowCount } = await q(
        `SELECT 1 FROM users
         WHERE username = $1 AND password_reset_enabled AND active
           AND email IS NOT NULL AND email <> ''
           AND password_reset_otp_hash IS NOT NULL
           AND password_reset_otp_expires_at > now()
           AND password_reset_otp_sent_at > now() - interval '1 minute'`,
        [username],
      );
      recoveryAvailable = rowCount > 0;
    }
  }
  res.json({ ok: true, recoveryAvailable });
});
app.post("/api/password-reset/confirm", async (req, res) => {
  if (passwordResetLimited(req.ip))
    return bad(res, "Too many password-reset attempts. Try again later.", 429);
  passwordResetLimited(req.ip, true);
  const username = normalizeUsername(req.body.username);
  const code = String(req.body.code || "");
  const password = String(req.body.password ?? "");
  if (!strongPw(password)) return bad(res, PW_MSG);
  if (!username || !/^\d{6}$/.test(code))
    return bad(res, "The reset code is invalid or expired.", 401);
  const { rows } = await q(
    `UPDATE users
     SET password_reset_otp_attempts = password_reset_otp_attempts + 1
     WHERE username = $1 AND password_reset_enabled AND active
       AND password_reset_otp_hash IS NOT NULL
       AND password_reset_otp_expires_at > now()
       AND password_reset_otp_attempts < 5
     RETURNING password_reset_otp_hash, hash`,
    [username],
  );
  if (
    !rows.length ||
    !safeEqualText(
      rows[0].password_reset_otp_hash,
      passwordResetCodeHash(username, code),
    )
  )
    return bad(res, "The reset code is invalid or expired.", 401);
  if (await bcrypt.compare(password, rows[0].hash))
    return bad(res, "New password must be different from your current password.");
  const hash = await bcrypt.hash(password, 10);
  const updated = await q(
    `UPDATE users
     SET hash = $2,
         session_version = session_version + 1,
         password_reset_otp_hash = NULL,
         password_reset_otp_expires_at = NULL,
         password_reset_otp_sent_at = NULL,
         password_reset_otp_attempts = 0,
         email_otp_hash = NULL,
         email_otp_expires_at = NULL,
         email_otp_sent_at = NULL,
         email_otp_attempts = 0,
         two_factor_challenge_id = NULL
     WHERE username = $1 AND password_reset_enabled AND active
       AND password_reset_otp_hash = $3
       AND password_reset_otp_expires_at > now()
       AND password_reset_otp_attempts <= 5
     RETURNING username`,
    [username, hash, rows[0].password_reset_otp_hash],
  );
  if (!updated.rowCount)
    return bad(res, "The reset code is invalid or expired.", 401);
  res.json({ ok: true });
});
app.post("/api/login", async (req, res) => {
  if (limited(req.ip))
    return bad(res, "Too many attempts. Try again later.", 429);
  const { rows } = await q("SELECT * FROM users WHERE username = $1", [
    clean(req.body.username).toLowerCase(),
  ]);
  const u = rows[0];
  if (!u || !(await bcrypt.compare(String(req.body.password ?? ""), u.hash))) {
    tries.get(req.ip).push(Date.now());
    return bad(res, "Wrong username or password.", 401);
  }
  if (!u.active) return bad(res, "This account is disabled.", 403);
  if (u.two_factor_method === "email") {
    if (!u.email)
      return bad(res, "Ask an administrator to set your 2FA email.", 403);
    if (!mailer || !(SMTP_FROM || SMTP_USER))
      return bad(
        res,
        "Email 2FA is not configured. Contact an administrator.",
        503,
      );
    if (
      u.email_otp_sent_at &&
      Date.now() - new Date(u.email_otp_sent_at).getTime() < 60 * 1000
    )
      return bad(res, "A verification code was just sent. Check your email.", 429);
    const code = String(crypto.randomInt(100000, 1000000));
    const challenge = await issueFactorChallenge(u, "email");
    const saved = await q(
      "UPDATE users SET email_otp_hash = $2, email_otp_expires_at = $3, email_otp_sent_at = now(), email_otp_attempts = 0 WHERE username = $1 AND two_factor_challenge_id = $4",
      [
        u.username,
        emailCodeHash(u.username, code),
        new Date(Date.now() + 5 * 60e3),
        challenge.id,
      ],
    );
    if (!saved.rowCount)
      return bad(res, "Sign-in challenge expired. Sign in again.", 401);
    try {
      await mailer.sendMail({
        from: SMTP_FROM || SMTP_USER,
        to: u.email,
        subject: "Your visitor app sign-in code",
        text: `Your verification code is ${code}. It expires in 5 minutes. If you did not try to sign in, you can ignore this message.`,
      });
    } catch (e) {
      await q(
        "UPDATE users SET email_otp_hash = NULL, email_otp_expires_at = NULL, email_otp_sent_at = NULL, email_otp_attempts = 0, two_factor_challenge_id = NULL WHERE username = $1",
        [u.username],
      );
      console.error("Email 2FA delivery failed:", e.message);
      return bad(
        res,
        "Could not send the verification email. Ask an administrator to check SMTP settings and server logs.",
        503,
      );
    }
    return res.json({
      twoFactorRequired: true,
      method: "email",
      challenge: challenge.token,
      emailHint: emailHint(u.email),
    });
  }
  if (u.two_factor_method === "totp")
    return res.json({
      twoFactorRequired: true,
      method: "totp",
      challenge: (await issueFactorChallenge(u, "totp")).token,
      needsSetup: !u.totp_secret,
      emailFallbackConfigured: Boolean(
        u.email && mailer && (SMTP_FROM || SMTP_USER),
      ),
      emailFallbackAvailable: Boolean(
        u.email_fallback &&
          u.email &&
          mailer &&
          (SMTP_FROM || SMTP_USER),
      ),
    });
  res.json(issueSession(u));
});
app.post("/api/login/2fa/setup", async (req, res) => {
  const u = await factorUser(req.body.challenge);
  if (!u) return bad(res, "Sign-in challenge expired. Sign in again.", 401);
  if (
    u.two_factor_method !== "totp" ||
    u.factorMethod !== "totp" ||
    u.totp_secret
  )
    return bad(res, "Authenticator setup is not available for this account.");
  const secret =
    u.totp_pending_secret &&
    decryptSecret(u.totp_pending_secret, TOTP_KEY);
  const pending = secret || generateTotpSecret();
  const { rows } = await q(
    "UPDATE users SET totp_pending_secret = COALESCE(totp_pending_secret, $2) WHERE username = $1 AND two_factor_method = 'totp' AND two_factor_challenge_id = $3 RETURNING totp_pending_secret",
    [u.username, encryptSecret(pending, TOTP_KEY), u.factorChallengeId],
  );
  if (!rows.length)
    return bad(res, "Sign-in challenge expired. Sign in again.", 401);
  const setupSecret = decryptSecret(rows[0].totp_pending_secret, TOTP_KEY);
  const issuer = "Visitor Registration";
  const label = encodeURIComponent(`${issuer}:${u.username}`);
  const uri =
    `otpauth://totp/${label}?secret=${setupSecret}&issuer=${encodeURIComponent(issuer)}` +
    "&algorithm=SHA1&digits=6&period=30";
  const qrCode = await generateTotpQr(uri);
  res.json({ secret: setupSecret, uri, qrCode });
});
app.post("/api/login/2fa/email", async (req, res) => {
  if (factorLimited(req.ip))
    return bad(res, "Too many code attempts. Try again later.", 429);
  const u = await factorUser(req.body.challenge);
  if (!u) {
    factorLimited(req.ip, true);
    return bad(res, "Sign-in challenge expired. Sign in again.", 401);
  }
  if (
    u.two_factor_method !== "totp" ||
    u.factorMethod !== "totp" ||
    !u.email_fallback ||
    !u.email
  )
    return bad(res, "Email sign-in is not available for this account.", 403);
  if (!mailer || !(SMTP_FROM || SMTP_USER))
    return bad(
      res,
      "Email 2FA is not configured. Contact an administrator.",
      503,
    );
  if (
    u.email_otp_sent_at &&
    Date.now() - new Date(u.email_otp_sent_at).getTime() < 60 * 1000
  )
    return bad(res, "A verification code was just sent. Check your email.", 429);
  const code = String(crypto.randomInt(100000, 1000000));
  const challenge = await issueFactorChallenge(u, "email");
  const saved = await q(
    "UPDATE users SET email_otp_hash = $2, email_otp_expires_at = $3, email_otp_sent_at = now(), email_otp_attempts = 0 WHERE username = $1 AND two_factor_challenge_id = $4",
    [
      u.username,
      emailCodeHash(u.username, code),
      new Date(Date.now() + 5 * 60e3),
      challenge.id,
    ],
  );
  if (!saved.rowCount)
    return bad(res, "Sign-in challenge expired. Sign in again.", 401);
  try {
    await mailer.sendMail({
      from: SMTP_FROM || SMTP_USER,
      to: u.email,
      subject: "Your visitor app sign-in code",
      text: `Your verification code is ${code}. It expires in 5 minutes. If you did not try to sign in, you can ignore this message.`,
    });
  } catch (e) {
    await q(
      "UPDATE users SET email_otp_hash = NULL, email_otp_expires_at = NULL, email_otp_sent_at = NULL, email_otp_attempts = 0, two_factor_challenge_id = NULL WHERE username = $1 AND two_factor_challenge_id = $2",
      [u.username, challenge.id],
    );
    console.error("Email 2FA delivery failed:", e.message);
    return bad(
      res,
      "Could not send the verification email. Ask an administrator to check SMTP settings and server logs.",
      503,
    );
  }
  res.json({
    method: "email",
    challenge: challenge.token,
    emailHint: emailHint(u.email),
  });
});
app.post("/api/login/2fa/verify", async (req, res) => {
  if (factorLimited(req.ip)) return bad(res, "Too many code attempts. Try again later.", 429);
  const u = await factorUser(req.body.challenge);
  if (!u) {
    factorLimited(req.ip, true);
    return bad(res, "Sign-in challenge expired. Sign in again.", 401);
  }
  let valid = false;
  if (u.factorMethod === "email") {
    const code = String(req.body.code || "");
    const expired =
      !u.email_otp_hash ||
      !u.email_otp_expires_at ||
      new Date(u.email_otp_expires_at).getTime() <= Date.now() ||
      u.email_otp_attempts >= 5;
    valid =
      !expired &&
      /^\d{6}$/.test(code) &&
      safeEqualText(u.email_otp_hash, emailCodeHash(u.username, code));
    if (!valid) {
      await q(
        "UPDATE users SET email_otp_attempts = email_otp_attempts + 1 WHERE username = $1",
        [u.username],
      );
      factorLimited(req.ip, true);
      return bad(
        res,
        expired
          ? "Code expired. Sign in again for a new code."
          : "Invalid verification code.",
        401,
      );
    }
    const consumed = await q(
      "UPDATE users SET email_otp_hash = NULL, email_otp_expires_at = NULL, email_otp_sent_at = NULL, email_otp_attempts = 0, two_factor_challenge_id = NULL WHERE username = $1 AND two_factor_challenge_id = $2 AND email_otp_hash = $3 RETURNING username",
      [u.username, u.factorChallengeId, u.email_otp_hash],
    );
    if (!consumed.rowCount) {
      factorLimited(req.ip, true);
      return bad(
        res,
        "This verification code has already been used. Sign in again.",
        401,
      );
    }
  } else {
    const encryptedSecret = u.totp_secret || u.totp_pending_secret;
    let counter = null;
    if (encryptedSecret) {
      counter = matchingTotpCounter(
        decryptSecret(encryptedSecret, TOTP_KEY),
        req.body.code,
      );
      valid =
        counter !== null &&
        (u.totp_last_counter === null ||
          u.totp_last_counter === undefined ||
          counter > Number(u.totp_last_counter));
    }
    if (!valid) {
      factorLimited(req.ip, true);
      return bad(res, "Invalid verification code.", 401);
    }
    const consumed = await q(
      "UPDATE users SET totp_secret = COALESCE(totp_secret, totp_pending_secret), totp_pending_secret = NULL, totp_last_counter = $2, two_factor_challenge_id = NULL WHERE username = $1 AND two_factor_challenge_id = $3 AND (totp_last_counter IS NULL OR totp_last_counter < $2) RETURNING username",
      [u.username, counter, u.factorChallengeId],
    );
    if (!consumed.rowCount) {
      factorLimited(req.ip, true);
      return bad(
        res,
        "This verification code has already been used. Sign in again.",
        401,
      );
    }
  }
  res.json(issueSession(u));
});
const auth = async (req, res, next) => {
  try {
    const p = jwt.verify(
      (req.headers.authorization || "").slice(7),
      JWT_SECRET,
    );
    const { rows } = await q("SELECT * FROM users WHERE username = $1", [p.u]);
    const u = rows[0];
    if (
      !u ||
      !u.active ||
      Number(p.v) !== Number(u.session_version || 0)
    )
      throw 0;
    req.user = { u: u.username, r: u.role, perms: effPerms(u) };
    next(); // role/status come from the database every request
  } catch {
    bad(res, "Please sign in again.", 401);
  }
};
const admin = (req, res, next) =>
  req.user.r === "admin" ? next() : bad(res, "Admin only.", 403);
const can = (req, p) => req.user.r === "admin" || req.user.perms.includes(p);
const visitorLogAccess = (req) =>
  ["history", "checkout", "export", "editEntry", "delete"].some((p) =>
    can(req, p),
  );
const registerOnly = (req) =>
  req.user.perms.includes("register") &&
  req.user.perms.every((p) =>
    ["register", "upload", "scan", "inside"].includes(p),
  );
const need = (p) => (req, res, next) =>
  can(req, p) ? next() : bad(res, "You do not have permission for this.", 403);

app.get("/api/me", auth, (req, res) =>
  res.json({ username: req.user.u, role: req.user.r, perms: req.user.perms }),
);

// --- user management (admin only) ---
const lastAdmin = async (name) =>
  Number(
    (
      await q(
        "SELECT count(*) FROM users WHERE role = 'admin' AND active AND username <> $1",
        [name],
      )
    ).rows[0].count,
  ) === 0;
app.get("/api/users", auth, admin, async (req, res) => {
  const { rows } = await q(
    "SELECT username, role, active, perms, email, display_name, phone, profile_photo, two_factor_method, email_fallback, password_reset_enabled FROM users ORDER BY username",
  );
  res.json(
    rows.map((u) => ({
      username: u.username,
      role: u.role,
      active: u.active,
      email: u.email || "",
      displayName: u.display_name || "",
      phone: u.phone || "",
      profilePhoto: u.profile_photo || "",
      twoFactorMethod: u.two_factor_method || "none",
      emailFallback: !!u.email_fallback,
      passwordResetEnabled: !!u.password_reset_enabled,
      perms: u.role === "user" ? u.perms : [],
    })),
  );
});
app.post("/api/users", auth, admin, async (req, res) => {
  const username = normalizeUsername(req.body.username),
    pw = String(req.body.password ?? ""),
    email = clean(req.body.email, 254).toLowerCase(),
    role = req.body.role;
  if (!username)
    return bad(
      res,
      "Username: 3-30 letters, numbers, dot, dash or underscore.",
    );
  if (!strongPw(pw)) return bad(res, PW_MSG);
  if (!ROLES.includes(role)) return bad(res, "Choose a role.");
  if (email && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email))
    return bad(res, "Enter a valid email address.");
  if ((await q("SELECT 1 FROM users WHERE username = $1", [username])).rowCount)
    return bad(res, "That username already exists.", 409);
  await q(
    "INSERT INTO users (username, hash, role, active, perms, email, display_name, password_reset_enabled) VALUES ($1, $2, $3, true, $4, $5, $1, $6)",
    [
      username,
      await bcrypt.hash(pw, 10),
      role,
      role === "user" ? RECEP : [],
      email || null,
      role === "admin",
    ],
  );
  res.status(201).json({ username, role, active: true, email });
});
app.patch("/api/users/:username", auth, admin, async (req, res) => {
  const { rows } = await q("SELECT * FROM users WHERE username = $1", [
    req.params.username,
  ]);
  const u = rows[0];
  if (!u) return bad(res, "User not found.", 404);
  const previousUsername = u.username,
    self = u.username === req.user.u,
    b = req.body;
  const previousEmail = u.email || "";
  const previousTwoFactorMethod = u.two_factor_method || "none";
  const previousEmailFallback = !!u.email_fallback;
  const previousPasswordResetEnabled = !!u.password_reset_enabled;
  if (b.displayName !== undefined) {
    const username = normalizeUsername(b.displayName);
    if (!username)
      return bad(
        res,
        "Username / display name: 3-30 ASCII letters, numbers, dot, dash or underscore.",
      );
    u.username = username;
    u.display_name = username;
  }
  if (b.phone !== undefined) {
    if (
      (b.phone !== null && typeof b.phone !== "string") ||
      (typeof b.phone === "string" && b.phone.length > 32)
    )
      return bad(res, "Contact number must be 32 characters or fewer.");
    u.phone = clean(b.phone, 32);
    const digits = u.phone.replace(/\D/g, "").length;
    if (
      u.phone &&
      (!/^\+?[0-9][0-9().\s-]*$/.test(u.phone) || digits < 5 || digits > 20)
    )
      return bad(res, "Enter a valid contact number.");
    u.phone = u.phone || null;
  }
  if (b.profilePhoto !== undefined) {
    if (b.profilePhoto === null || b.profilePhoto === "") {
      u.profile_photo = null;
    } else if (
      typeof b.profilePhoto === "string" &&
      b.profilePhoto.length <= 300000 &&
      /^data:image\/(png|jpeg|webp);base64,[A-Za-z0-9+/]+=*$/.test(
        b.profilePhoto,
      )
    ) {
      u.profile_photo = b.profilePhoto;
    } else {
      return bad(
        res,
        "Profile photo must be a PNG, JPEG or WebP image under 200 KB.",
      );
    }
  }
  if (b.email !== undefined) {
    u.email = clean(b.email, 254).toLowerCase();
    if (u.email && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(u.email))
      return bad(res, "Enter a valid email address.");
  }
  if (b.twoFactorMethod !== undefined) {
    if (!["none", "email", "totp"].includes(b.twoFactorMethod))
      return bad(res, "Choose a valid two-factor method.");
    u.two_factor_method = b.twoFactorMethod;
  }
  if (b.emailFallback !== undefined) {
    if (typeof b.emailFallback !== "boolean")
      return bad(res, "Choose whether email fallback is enabled.");
    if (b.emailFallback && u.two_factor_method !== "totp")
      return bad(res, "Email fallback is available only with authenticator-app 2FA.");
    u.email_fallback = b.emailFallback;
  }
  if (b.passwordResetEnabled !== undefined) {
    if (typeof b.passwordResetEnabled !== "boolean")
      return bad(res, "Choose whether email password recovery is enabled.");
    u.password_reset_enabled = b.passwordResetEnabled;
  }
  if (u.two_factor_method !== "totp") u.email_fallback = false;
  if (u.two_factor_method === "email" && !u.email)
    return bad(
      res,
      "Set an email address before enabling email two-factor authentication.",
    );
  if (
    u.two_factor_method === "email" &&
    (!mailer || !(SMTP_FROM || SMTP_USER))
  )
    return bad(
      res,
      "Configure SMTP_HOST and SMTP_FROM before enabling email two-factor authentication.",
    );
  if (u.email_fallback && !u.email)
    return bad(res, "Set an email address before enabling email fallback.");
  if (u.email_fallback && (!mailer || !(SMTP_FROM || SMTP_USER)))
    return bad(
      res,
      "Configure SMTP_HOST and SMTP_FROM before enabling email fallback.",
    );
  if (u.password_reset_enabled && !u.email)
    return bad(res, "Set an email address before enabling password recovery.");
  if (
    u.password_reset_enabled &&
    !previousPasswordResetEnabled &&
    (!mailer || !(SMTP_FROM || SMTP_USER))
  )
    return bad(
      res,
      "Configure SMTP_HOST and SMTP_FROM before enabling password recovery.",
    );
  if (b.role !== undefined && b.role !== u.role) {
    if (!ROLES.includes(b.role)) return bad(res, "Choose a role.");
    if (self) return bad(res, "You cannot change your own role.");
    if (u.role === "admin" && u.active && (await lastAdmin(previousUsername)))
      return bad(res, "At least one active admin is required.");
    u.role = b.role;
    if (b.role === "user" && !(u.perms || []).length)
      u.perms = [...RECEP];
  }
  if (b.perms !== undefined && u.role === "user")
    u.perms = [].concat(b.perms).filter((x) => PERMS.includes(x));
  if (b.active !== undefined) {
    if (!b.active && self) return bad(res, "You cannot disable yourself.");
    if (!b.active && u.role === "admin" && (await lastAdmin(previousUsername)))
      return bad(res, "At least one active admin is required.");
    u.active = !!b.active;
  }
  if (b.password !== undefined) {
    if (!strongPw(String(b.password))) return bad(res, PW_MSG);
    u.hash = await bcrypt.hash(String(b.password), 10);
  }
  const securityChanged =
    previousEmail !== (u.email || "") ||
    previousTwoFactorMethod !== u.two_factor_method ||
    previousEmailFallback !== !!u.email_fallback;
  const passwordResetEnabledChanged =
    previousPasswordResetEnabled !== !!u.password_reset_enabled;
  const usernameChanged = u.username !== previousUsername;
  if (previousTwoFactorMethod !== u.two_factor_method) {
    u.totp_secret = null;
    u.totp_pending_secret = null;
    u.totp_last_counter = null;
  }
  if (securityChanged || usernameChanged) {
    u.email_otp_hash = null;
    u.email_otp_expires_at = null;
    u.email_otp_sent_at = null;
    u.email_otp_attempts = 0;
    u.two_factor_challenge_id = null;
    u.session_version = Number(u.session_version || 0) + 1;
  }
  if (
    securityChanged ||
    usernameChanged ||
    passwordResetEnabledChanged
  ) {
    u.password_reset_otp_hash = null;
    u.password_reset_otp_expires_at = null;
    u.password_reset_otp_sent_at = null;
    u.password_reset_otp_attempts = 0;
  }
  try {
    await tx(async (c) => {
      if (usernameChanged) {
        const renamed = await c.query(
          "UPDATE users SET username = $1 WHERE username = $2",
          [u.username, previousUsername],
        );
        if (!renamed.rowCount) {
          const error = new Error("User changed while you were editing.");
          error.code = "USER_CHANGED";
          throw error;
        }
      }
      const updated = await c.query(
        "UPDATE users SET role = $2, active = $3, perms = $4, hash = $5, email = $6, two_factor_method = $7, totp_secret = $8, totp_pending_secret = $9, email_otp_hash = $10, email_otp_expires_at = $11, email_otp_sent_at = $12, email_otp_attempts = $13, session_version = $14, two_factor_challenge_id = $15, totp_last_counter = $16, email_fallback = $17, display_name = $18, phone = $19, profile_photo = $20, password_reset_enabled = $21, password_reset_otp_hash = $22, password_reset_otp_expires_at = $23, password_reset_otp_sent_at = $24, password_reset_otp_attempts = $25 WHERE username = $1",
        [
          u.username,
          u.role,
          u.active,
          u.perms || [],
          u.hash,
          u.email || null,
          u.two_factor_method || "none",
          u.totp_secret || null,
          u.totp_pending_secret || null,
          u.email_otp_hash || null,
          u.email_otp_expires_at || null,
          u.email_otp_sent_at || null,
          u.email_otp_attempts || 0,
          u.session_version || 0,
          u.two_factor_challenge_id || null,
          u.totp_last_counter ?? null,
          !!u.email_fallback,
          u.display_name || null,
          u.phone || null,
          u.profile_photo || null,
          !!u.password_reset_enabled,
          u.password_reset_otp_hash || null,
          u.password_reset_otp_expires_at || null,
          u.password_reset_otp_sent_at || null,
          u.password_reset_otp_attempts || 0,
        ],
      );
      if (!updated.rowCount) {
        const error = new Error("User changed while you were editing.");
        error.code = "USER_CHANGED";
        throw error;
      }
      if (usernameChanged)
        await c.query(
          "UPDATE visitors SET created_by = $1 WHERE created_by = $2",
          [u.username, previousUsername],
        );
    });
  } catch (e) {
    if (e.code === "USER_CHANGED") return bad(res, e.message, 409);
    if (e.code === "23505" && usernameChanged)
      return bad(res, "That username already exists.", 409);
    throw e;
  }
  res.json({ ok: true, username: u.username });
});
app.delete("/api/users/:username", auth, admin, async (req, res) => {
  const { rows } = await q("SELECT * FROM users WHERE username = $1", [
    req.params.username,
  ]);
  const u = rows[0];
  if (!u) return res.json({ ok: true });
  if (u.username === req.user.u) return bad(res, "You cannot delete yourself.");
  if (u.role === "admin" && u.active && (await lastAdmin(u.username)))
    return bad(res, "At least one active admin is required.");
  await q("DELETE FROM users WHERE username = $1", [u.username]);
  res.json({ ok: true });
});

// --- departments (everyone reads; admin manages and links them to companies) ---
app.get("/api/departments", auth, async (req, res) =>
  res.json((await q("SELECT name FROM departments ORDER BY lower")).rows),
);
app.post("/api/departments", auth, admin, async (req, res) => {
  const L = label(req.body.name, 60);
  if (L.e) return bad(res, L.e);
  const name = L.v,
    cs = [...new Set([].concat(req.body.companies || []).map(String))],
    floorsByCompany = req.body.floors,
    kc = await known("company"),
    kf = await known("floor");
  if (
    !floorsByCompany ||
    typeof floorsByCompany !== "object" ||
    Array.isArray(floorsByCompany)
  )
    return bad(res, "Choose a floor for each company.");
  if (!cs.length)
    return bad(
      res,
      "Choose at least one company for this department / person.",
    );
  if (!cs.every((c) => kc.includes(c))) return bad(res, "Unknown company.");
  const existingDepartment = (
    await q("SELECT name FROM departments WHERE lower = $1", [
      name.toLowerCase(),
    ])
  ).rows[0];
  if (existingDepartment) {
    const duplicate = (
      await q(
        "SELECT company FROM company_dept WHERE dept = $1 AND company = ANY($2::text[]) LIMIT 1",
        [existingDepartment.name, cs],
      )
    ).rows[0];
    if (duplicate)
      return bad(
        res,
        "That already exists for " + duplicate.company + ".",
        409,
      );
  }
  if (Object.keys(floorsByCompany).some((c) => !cs.includes(c)))
    return bad(res, "Floor assignments include an unselected company.");
  for (const company of cs) {
    const floor = floorsByCompany[company];
    if (typeof floor !== "string" || !floor)
      return bad(res, "Choose a floor for " + company + ".");
    if (!kf.includes(floor)) return bad(res, "Unknown floor.");
    if (
      !(
        await q(
          "SELECT 1 FROM company_floor WHERE company = $1 AND floor = $2",
          [company, floor],
        )
      ).rowCount
    )
      return bad(
        res,
        displayFloor(floor) + " is not available for " + company + ".",
      );
  }
  try {
    await tx(async (c) => {
      const savedName = (
        await c.query(
          "INSERT INTO departments (name, lower) VALUES ($1, $2) ON CONFLICT (lower) DO UPDATE SET lower = EXCLUDED.lower RETURNING name",
          [name, name.toLowerCase()],
        )
      ).rows[0].name;
      for (const co of cs) {
        const inserted = await c.query(
          "INSERT INTO company_dept (company, dept, floor) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING RETURNING company",
          [co, savedName, floorsByCompany[co]],
        );
        if (!inserted.rowCount) {
          const error = new Error("That already exists for " + co + ".");
          error.code = "DEPARTMENT_COMPANY_EXISTS";
          throw error;
        }
      }
    });
  } catch (e) {
    if (e.code === "DEPARTMENT_COMPANY_EXISTS")
      return bad(res, e.message, 409);
    if (e.code === "23505") return bad(res, "That already exists.", 409);
    throw e;
  }
  res.status(201).json(await state());
});
app.patch("/api/departments/:name", auth, admin, async (req, res) => {
  const old = req.params.name,
    L = label(req.body.name, 60);
  if (L.e) return bad(res, L.e);
  const name = L.v;
  if (!(await q("SELECT 1 FROM departments WHERE name = $1", [old])).rowCount)
    return bad(res, "Not found.", 404);
  if (
    name.toLowerCase() !== old.toLowerCase() &&
    (
      await q("SELECT 1 FROM departments WHERE lower = $1", [
        name.toLowerCase(),
      ])
    ).rowCount
  )
    return bad(res, "That already exists.", 409);
  await tx(async (c) => {
    await c.query(
      "UPDATE departments SET name = $2, lower = $3 WHERE name = $1",
      [old, name, name.toLowerCase()],
    );
    await c.query("UPDATE company_dept SET dept = $2 WHERE dept = $1", [
      old,
      name,
    ]);
    await c.query("UPDATE visitors SET dept = $2 WHERE dept = $1", [old, name]);
  });
  res.json(await state());
});
app.delete("/api/departments/:name", auth, admin, async (req, res) => {
  await tx(async (c) => {
    await c.query("DELETE FROM company_dept WHERE dept = $1", [
      req.params.name,
    ]);
    await c.query("DELETE FROM departments WHERE name = $1", [req.params.name]);
  });
  res.json(await state());
});
app.put("/api/departments/:name/companies", auth, admin, async (req, res) => {
  const name = req.params.name,
    cs = [...new Set([].concat(req.body.companies || []).map(String))],
    floorsByCompany = req.body.floors,
    kc = await known("company"),
    kf = await known("floor");
  if (!(await q("SELECT 1 FROM departments WHERE name = $1", [name])).rowCount)
    return bad(res, "Not found.", 404);
  if (!cs.length) return bad(res, "Choose at least one company.");
  if (
    !floorsByCompany ||
    typeof floorsByCompany !== "object" ||
    Array.isArray(floorsByCompany)
  )
    return bad(res, "Choose a floor for each company.");
  if (!cs.every((c) => kc.includes(c))) return bad(res, "Unknown company.");
  if (Object.keys(floorsByCompany).some((c) => !cs.includes(c)))
    return bad(res, "Floor assignments include an unselected company.");
  for (const company of cs) {
    const floor = floorsByCompany[company];
    if (typeof floor !== "string" || !floor)
      return bad(res, "Choose a floor for " + company + ".");
    if (!kf.includes(floor)) return bad(res, "Unknown floor.");
    if (
      !(
        await q(
          "SELECT 1 FROM company_floor WHERE company = $1 AND floor = $2",
          [company, floor],
        )
      ).rowCount
    )
      return bad(
        res,
        displayFloor(floor) + " is not available for " + company + ".",
      );
  }
  await tx(async (c) => {
    await c.query("DELETE FROM company_dept WHERE dept = $1", [name]);
    for (const co of cs)
      await c.query(
        "INSERT INTO company_dept (company, dept, floor) VALUES ($1, $2, $3)",
        [co, name, floorsByCompany[co]],
      );
  });
  res.json(await state());
});

// --- companies and floors (everyone reads, admin edits) ---
app.get("/api/options", auth, async (req, res) => res.json(await state()));
app.post("/api/options", auth, admin, async (req, res) => {
  const kind = req.body.kind,
    L = label(req.body.name, 40);
  if (!KINDS.includes(kind)) return bad(res, "Invalid type.");
  if (L.e) return bad(res, L.e);
  const name = L.v;
  const r = await q(
    "INSERT INTO options (kind, name, lower, ord) VALUES ($1, $2, $3, $4) ON CONFLICT DO NOTHING",
    [kind, name, name.toLowerCase(), Date.now()],
  );
  r.rowCount
    ? res.status(201).json(await state())
    : bad(res, "That already exists.", 409);
});
app.patch("/api/options/:kind/:name", auth, admin, async (req, res) => {
  const { kind, name: old } = req.params,
    L = label(req.body.name, 40);
  if (!KINDS.includes(kind)) return bad(res, "Invalid type.");
  if (L.e) return bad(res, L.e);
  const name = L.v;
  if (
    !(
      await q("SELECT 1 FROM options WHERE kind = $1 AND name = $2", [
        kind,
        old,
      ])
    ).rowCount
  )
    return bad(res, "Not found.", 404);
  if (
    name.toLowerCase() !== old.toLowerCase() &&
    (
      await q("SELECT 1 FROM options WHERE kind = $1 AND lower = $2", [
        kind,
        name.toLowerCase(),
      ])
    ).rowCount
  )
    return bad(res, "That already exists.", 409);
  const col = kind === "company" ? "host" : "floor";
  await tx(async (c) => {
    await c.query(
      "UPDATE options SET name = $3, lower = $4 WHERE kind = $1 AND name = $2",
      [kind, old, name, name.toLowerCase()],
    );
    await c.query(`UPDATE visitors SET ${col} = $2 WHERE ${col} = $1`, [
      old,
      name,
    ]);
    if (kind === "company") {
      await c.query(
        "UPDATE company_floor SET company = $2 WHERE company = $1",
        [old, name],
      );
      await c.query("UPDATE company_dept SET company = $2 WHERE company = $1", [
        old,
        name,
      ]);
    } else {
      await c.query("UPDATE company_floor SET floor = $2 WHERE floor = $1", [
        old,
        name,
      ]);
      await c.query("UPDATE company_dept SET floor = $2 WHERE floor = $1", [
        old,
        name,
      ]);
    }
  });
  res.json(await state());
});
app.delete("/api/options/:kind/:name", auth, admin, async (req, res) => {
  const { kind, name } = req.params;
  if (!KINDS.includes(kind)) return bad(res, "Invalid type.");
  await tx(async (c) => {
    await c.query("DELETE FROM options WHERE kind = $1 AND name = $2", [
      kind,
      name,
    ]);
    if (kind === "company") {
      await c.query("DELETE FROM company_floor WHERE company = $1", [name]);
      await c.query("DELETE FROM company_dept WHERE company = $1", [name]);
    } else {
      await c.query("DELETE FROM company_floor WHERE floor = $1", [name]);
      await c.query("UPDATE company_dept SET floor = NULL WHERE floor = $1", [
        name,
      ]);
    }
  });
  res.json(await state());
});
app.put("/api/companies/:name/floors", auth, admin, async (req, res) => {
  const name = req.params.name,
    fl = [...new Set([].concat(req.body.floors || []).map(String))];
  if (
    !(
      await q("SELECT 1 FROM options WHERE kind = 'company' AND name = $1", [
        name,
      ])
    ).rowCount
  )
    return bad(res, "Not found.", 404);
  const kf = await known("floor");
  if (!fl.every((f) => kf.includes(f))) return bad(res, "Unknown floor.");
  await tx(async (c) => {
    await c.query("DELETE FROM company_floor WHERE company = $1", [name]);
    for (const f of fl)
      await c.query(
        "INSERT INTO company_floor (company, floor) VALUES ($1, $2)",
        [name, f],
      );
    await c.query(
      "UPDATE company_dept SET floor = NULL WHERE company = $1 AND floor IS NOT NULL AND floor <> ALL($2::text[])",
      [name, fl],
    );
  });
  res.json(await state());
});

// --- branding (logo and organisation name): public to read, admin to change ---
app.get("/api/branding", async (req, res) => res.json(await getBranding()));
app.put("/api/branding", auth, admin, async (req, res) => {
  const b = req.body || {};
  const put = (k, v) =>
    q(
      "INSERT INTO settings (key, value) VALUES ($1, $2) ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value",
      [k, v],
    );
  if ("logo" in b) {
    if (b.logo === null || b.logo === "")
      await q("DELETE FROM settings WHERE key = 'logo'");
    else if (
      typeof b.logo === "string" &&
      b.logo.length <= 1500000 &&
      /^data:image\/(png|jpeg|webp);base64,[A-Za-z0-9+/]+=*$/.test(b.logo)
    )
      await put("logo", b.logo);
    else
      return bad(res, "The logo must be a PNG, JPEG or WebP image under 1 MB.");
  }
  if ("org" in b) {
    const o = String(b.org ?? "")
      .trim()
      .replace(/\s+/g, " ");
    if (o.length > 80) return bad(res, "Name is too long (max 80).");
    if (/[<>\u0000-\u001f]/.test(o))
      return bad(res, "Name contains invalid characters.");
    if (o) await put("org_name", o);
    else await q("DELETE FROM settings WHERE key = 'org_name'");
  }
  res.json(await getBranding());
});

// --- visitors ---
app.get(
  "/api/visitors",
  auth,
  (req, res, next) =>
    registerOnly(req) ||
    (can(req, "inside") && !visitorLogAccess(req))
      ? bad(res, "You do not have permission to view visitor logs.", 403)
      : next(),
  async (req, res) => {
    const hist = can(req, "history");
    const { rows } = await q(
      `SELECT * FROM visitors ${hist ? "" : "WHERE day = $1"} ORDER BY in_at DESC LIMIT 10000`,
      hist ? [] : [today()],
    );
    res.json(rows.map(dto));
  },
);
app.get("/api/visitors/inside", auth, need("inside"), async (req, res) => {
  const { rows } = await q(
    "SELECT id, name, host, floor, in_at FROM visitors WHERE out_at IS NULL ORDER BY in_at DESC LIMIT 10000",
  );
  res.json(
    rows.map((v) => ({
      id: String(v.id),
      name: v.name,
      host: v.host,
      floor: v.floor,
      inAt: Number(v.in_at),
    })),
  );
});
app.get("/api/visitors/updates", auth, async (req, res) => {
  if (!can(req, "notifications"))
    return bad(res, "You do not have permission for notifications.", 403);
  const after = String(req.query.after ?? "0");
  if (!/^\d{1,19}$/.test(after) || BigInt(after) > 9223372036854775807n)
    return bad(res, "Invalid visitor update cursor.");
  const { rows } = await q(
    "SELECT * FROM visitors WHERE id > $1::bigint ORDER BY id ASC LIMIT 100",
    [after],
  );
  res.json(rows.map(dto));
});
app.get("/api/visitors/lookup", auth, need("register"), async (req, res) => {
  const qid = clean(req.query.qid, 11);
  if (!/^\d{11}$/.test(qid)) return bad(res, "QID must be 11 digits.");
  const { rows } = await q(
    `SELECT name, mob, host, floor, day, out_at, count(*) OVER() AS count
    FROM visitors WHERE qid = $1 ORDER BY in_at DESC LIMIT 1`,
    [qid],
  );
  if (!rows.length) return res.json({ found: false });
  const l = rows[0];
  res.json({
    found: true,
    name: l.name,
    mob: l.mob,
    host: l.host,
    floor: l.floor,
    day: l.day,
    count: Number(l.count),
    inside: !l.out_at,
  });
});
app.post("/api/visitors", auth, need("register"), async (req, res) => {
  const b = req.body;
  const v = {
    name: String(b.name ?? "")
      .trim()
      .replace(/\s+/g, " "),
    qid: String(b.qid ?? "").trim(),
    mob: String(b.mob ?? "").replace(/[\s()-]/g, ""),
    host: clean(b.host),
    floor: clean(b.floor),
    dept: clean(b.dept),
    idc: clean(b.idc),
  };
  if (!NAME_RE.test(v.name))
    return bad(
      res,
      "Enter a valid full name (2-80 letters; no digits or symbols).",
    );
  if (!/^\d{11}$/.test(v.qid))
    return bad(res, "QID must be exactly 11 digits.");
  if (v.mob && !/^\+?\d{7,15}$/.test(v.mob))
    return bad(
      res,
      "Mobile number must be 7-15 digits (a leading + is allowed).",
    );
  if (
    !(
      await q("SELECT 1 FROM options WHERE kind = 'company' AND name = $1", [
        v.host,
      ])
    ).rowCount
  )
    return bad(res, "Choose a company.");
  if (
    !(
      await q("SELECT 1 FROM options WHERE kind = 'floor' AND name = $1", [
        v.floor,
      ])
    ).rowCount
  )
    return bad(res, "Choose a floor.");
  if (
    !v.dept ||
    !(await q("SELECT 1 FROM departments WHERE name = $1", [v.dept])).rowCount
  )
    return bad(res, "Choose a department / person.");
  if (
    !(
      await q("SELECT 1 FROM company_floor WHERE company = $1 AND floor = $2", [
        v.host,
        v.floor,
      ])
    ).rowCount
  )
    return bad(res, "This floor is not available for the selected company.");
  const departmentAssignment = (
    await q(
      "SELECT floor FROM company_dept WHERE company = $1 AND dept = $2",
      [v.host, v.dept],
    )
  ).rows[0];
  if (!departmentAssignment)
    return bad(
      res,
      "This department / person is not available for the selected company.",
    );
  if (departmentAssignment?.floor && departmentAssignment.floor !== v.floor)
    return bad(
      res,
      "This department / person is assigned to " +
        displayFloor(departmentAssignment.floor) +
        ".",
    );
  if (!["Yes", "No"].includes(v.idc)) return bad(res, "Select ID submitted.");
  const open = (
    await q(
      "SELECT * FROM visitors WHERE qid = $1 AND out_at IS NULL LIMIT 1",
      [v.qid],
    )
  ).rows[0];
  if (open)
    return bad(
      res,
      `This visitor is already checked in (since ${hm(open.in_at)}, ${open.host}, ${displayFloor(open.floor)}). Check them out first.`,
      409,
    );
  let rows;
  try {
    ({ rows } = await q(
      `INSERT INTO visitors (name, qid, mob, host, floor, dept, idc, day, in_at, created_by)
    VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) RETURNING *`,
      [
        v.name,
        v.qid,
        v.mob,
        v.host,
        v.floor,
        v.dept,
        v.idc,
        today(),
        Date.now(),
        req.user.u,
      ],
    ));
  } catch (e) {
    if (e.code === "23505")
      return bad(
        res,
        "This visitor is already checked in. Check them out first.",
        409,
      );
    throw e;
  }
  res.status(201).json(dto(rows[0]));
});
app.patch(
  "/api/visitors/:id/checkout",
  auth,
  need("checkout"),
  async (req, res) => {
    if (!isId(req.params.id))
      return bad(res, "Visitor not found or already checked out.", 404);
    const { rows } = await q(
      "UPDATE visitors SET out_at = $2 WHERE id = $1 AND out_at IS NULL RETURNING *",
      [req.params.id, Date.now()],
    );
    rows[0]
      ? res.json(dto(rows[0]))
      : bad(res, "Visitor not found or already checked out.", 404);
  },
);
app.patch("/api/visitors/:id", auth, need("editEntry"), async (req, res) => {
  if (!isId(req.params.id)) return bad(res, "Visitor not found.", 404);
  const cur = (await q("SELECT * FROM visitors WHERE id = $1", [req.params.id]))
    .rows[0];
  if (!cur) return bad(res, "Visitor not found.", 404);
  const hasInAt = Object.hasOwn(req.body, "inAt");
  const hasOutAt = Object.hasOwn(req.body, "outAt");
  if ((hasInAt || hasOutAt) && req.user.r !== "admin")
    return bad(res, "Only admins can edit check-in and check-out times.", 403);
  let inAt = Number(cur.in_at);
  let outAt = cur.out_at === null ? null : Number(cur.out_at);
  if (hasInAt) {
    if (!Number.isSafeInteger(req.body.inAt) || req.body.inAt < 0)
      return bad(res, "Enter a valid check-in time.");
    inAt = req.body.inAt;
  }
  if (hasOutAt) {
    if (
      req.body.outAt !== null &&
      (!Number.isSafeInteger(req.body.outAt) || req.body.outAt < 0)
    )
      return bad(res, "Enter a valid check-out time.");
    outAt = req.body.outAt;
  }
  if (outAt !== null && outAt <= inAt)
    return bad(res, "Check-out must be later than check-in.");
  if (cur.out_at !== null && outAt === null) {
    const anotherOpenVisit = await q(
      "SELECT 1 FROM visitors WHERE qid = $1 AND id <> $2 AND out_at IS NULL",
      [cur.qid, req.params.id],
    );
    if (anotherOpenVisit.rowCount)
      return bad(
        res,
        "This visitor already has another open visit. Check it out first.",
        409,
      );
  }
  const host = clean(req.body.host),
    floor = clean(req.body.floor);
  const dept = req.body.dept === undefined ? cur.dept : clean(req.body.dept);
  if (
    !(
      await q("SELECT 1 FROM options WHERE kind = 'company' AND name = $1", [
        host,
      ])
    ).rowCount
  )
    return bad(res, "Choose a company.");
  if (
    !(
      await q("SELECT 1 FROM options WHERE kind = 'floor' AND name = $1", [
        floor,
      ])
    ).rowCount
  )
    return bad(res, "Choose a floor.");
  if (
    (host !== cur.host || floor !== cur.floor) &&
    !(
      await q("SELECT 1 FROM company_floor WHERE company = $1 AND floor = $2", [
        host,
        floor,
      ])
    ).rowCount
  )
    return bad(res, "This floor is not available for the selected company.");
  if (
    dept !== cur.dept &&
    !(await q("SELECT 1 FROM departments WHERE name = $1", [dept])).rowCount
  )
    return bad(res, "Choose a department / person.");
  if (
    (host !== cur.host || dept !== cur.dept) &&
    !(
      await q("SELECT 1 FROM company_dept WHERE company = $1 AND dept = $2", [
        host,
        dept,
      ])
    ).rowCount
  )
    return bad(
      res,
      "This department / person is not available for the selected company.",
    );
  const departmentAssignment = (
    await q(
      "SELECT floor FROM company_dept WHERE company = $1 AND dept = $2",
      [host, dept],
    )
  ).rows[0];
  if (
    departmentAssignment?.floor &&
    (host !== cur.host || dept !== cur.dept || floor !== cur.floor) &&
    departmentAssignment.floor !== floor
  )
    return bad(
      res,
      "This department / person is assigned to " +
        displayFloor(departmentAssignment.floor) +
        ".",
    );
  let rows;
  try {
    ({ rows } = await q(
      "UPDATE visitors SET host = $2, floor = $3, dept = $4, in_at = $5, out_at = $6 WHERE id = $1 RETURNING *",
      [req.params.id, host, floor, dept, inAt, outAt],
    ));
  } catch (e) {
    if (e.code === "23505" && cur.out_at !== null && outAt === null)
      return bad(
        res,
        "This visitor already has another open visit. Check it out first.",
        409,
      );
    throw e;
  }
  res.json(dto(rows[0]));
});
app.delete("/api/visitors/:id", auth, need("delete"), async (req, res) => {
  if (isId(req.params.id))
    await q("DELETE FROM visitors WHERE id = $1", [req.params.id]);
  res.json({ ok: true });
});
app.delete("/api/visitors", auth, need("delete"), async (req, res) => {
  if (!/^\d{4}-\d{2}-\d{2}$/.test(req.query.day || ""))
    return bad(res, "day=YYYY-MM-DD required.");
  res.json({
    deleted: (await q("DELETE FROM visitors WHERE day = $1", [req.query.day]))
      .rowCount,
  });
});

// --- daily summary email ---
const {
  SMTP_HOST,
  SMTP_PORT = 587,
  SMTP_USER,
  SMTP_PASS,
  SMTP_FROM,
  SUMMARY_TO,
  SUMMARY_TIME = "18:00",
} = process.env;
const mailer =
  SMTP_HOST
    ? require("nodemailer").createTransport({
        host: SMTP_HOST,
        port: +SMTP_PORT,
        secure: +SMTP_PORT === 465,
        auth: SMTP_USER ? { user: SMTP_USER, pass: SMTP_PASS } : undefined,
      })
    : null;
const hm = (t) =>
  t
    ? new Intl.DateTimeFormat("en-GB", {
        timeZone: TZ_NAME,
        hour: "2-digit",
        minute: "2-digit",
      }).format(new Date(Number(t)))
    : "";
const esc = (s) =>
  String(s ?? "").replace(
    /[&<>"]/g,
    (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" })[c],
  );
async function sendSummary(day = today()) {
  const schedule = await getSummarySchedule();
  if (!mailer || !schedule.recipient.trim())
    throw new Error(
      "Email is not set up. Configure SMTP_HOST in .env and add recipient addresses in Administration > Daily Reports.",
    );
  const list = (
    await q("SELECT * FROM visitors WHERE day = $1 ORDER BY in_at", [day])
  ).rows;
  const inside = list.filter((v) => !v.out_at).length,
    noId = list.filter((v) => v.idc !== "Yes").length;
  const count = (k) =>
    Object.entries(
      list.reduce(
        (m, v) => ((m[v[k] || "-"] = (m[v[k] || "-"] || 0) + 1), m),
        {},
      ),
    ).sort((a, b) => b[1] - a[1]);
  const li = (k) =>
    count(k)
      .map(
        ([n, c]) =>
          `<li>${esc(k === "floor" ? displayFloor(n) : n)}: <b>${c}</b></li>`,
      )
      .join("") || "<li>none</li>";
  const rows = list
    .slice(0, 300)
    .map(
      (v) =>
        `<tr><td>${esc(v.name)}</td><td>${esc(v.host)}</td><td>${esc(displayFloor(v.floor))}</td><td>${esc(v.dept)}</td><td>${hm(v.in_at)}</td><td>${v.out_at ? hm(v.out_at) : "Inside"}</td></tr>`,
    )
    .join("");
  const br = await getBranding();
  const displayDay = formatDate(day);
  const fileDay = displayDay.replaceAll("/", "-");
  const html = `${br.logo ? '<img src="cid:orglogo" alt="" style="max-height:60px;margin-bottom:8px"><br>' : ""}<h2>${esc(br.org ? br.org + " - " : "")}Visitor summary for ${displayDay}</h2>
<p>Total visitors: <b>${list.length}</b> &middot; Still inside: <b>${inside}</b> &middot; Checked out: <b>${list.length - inside}</b> &middot; ID not collected: <b>${noId}</b></p>
<h3>By company</h3><ul>${li("host")}</ul><h3>By floor</h3><ul>${li("floor")}</ul>
<table border="1" cellpadding="5" cellspacing="0" style="border-collapse:collapse;font-size:13px"><tr><th>Name</th><th>Company</th><th>Floor</th><th>Department / Person</th><th>In</th><th>Out</th></tr>${rows}</table>
<p style="color:#777">Full visitor list attached as a PDF report.</p>`;
  const pdf = createDailyReportPdf({
    day,
    organization: br.org,
    visitors: list,
    timezone: TZ_NAME,
  });
  await mailer.sendMail({
    from: SMTP_FROM || SMTP_USER,
    to: schedule.recipient,
    subject: `Visitor summary ${displayDay}: ${list.length} visitors`,
    html,
    attachments: [
      {
        filename: `visitors-${fileDay}.pdf`,
        content: pdf,
        contentType: "application/pdf",
      },
      ...(br.logo
        ? [
            {
              filename: "logo.png",
              content: Buffer.from(br.logo.split(",")[1], "base64"),
              cid: "orglogo",
              contentType: br.logo.slice(5, br.logo.indexOf(";")),
            },
          ]
        : []),
    ],
  });
}
app.post("/api/summary/send", auth, admin, async (req, res) => {
  try {
    await sendSummary(
      /^\d{4}-\d{2}-\d{2}$/.test(req.body.day || "") ? req.body.day : today(),
    );
    res.json({ ok: true });
  } catch (e) {
    bad(res, e.message);
  }
});

app.get("/api/admin/summary/schedule", auth, admin, async (req, res) =>
  res.json(await getSummarySchedule()),
);
app.put("/api/admin/summary/schedule", auth, admin, async (req, res) => {
  const { enabled, time, recipient: recipientInput } = req.body || {};
  if (typeof enabled !== "boolean")
    return bad(res, "Choose whether automatic daily reports are enabled.");
  if (typeof time !== "string" || !/^(?:[01]\d|2[0-3]):[0-5]\d$/.test(time))
    return bad(res, "Choose a valid daily report time.");
  const recipient =
    recipientInput === undefined
      ? (await getSummarySchedule()).recipient
      : normalizeRecipients(recipientInput);
  if (recipient === null)
    return bad(res, "Enter valid email addresses separated by commas.");
  if (enabled && (!mailer || !recipient.trim()))
    return bad(
      res,
      "Configure SMTP_HOST in .env and add at least one recipient address before enabling daily reports.",
    );
  await tx(async (c) => {
    if (recipientInput !== undefined)
      await c.query(
        "INSERT INTO settings (key, value) VALUES ('summary_to', $1) ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value",
        [recipient],
      );
    await c.query(
      "INSERT INTO settings (key, value) VALUES ('summary_enabled', $1) ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value",
      [String(enabled)],
    );
    await c.query(
      "INSERT INTO settings (key, value) VALUES ('summary_time', $1) ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value",
      [time],
    );
  });
  scheduleSummary(enabled, time);
  res.json(await getSummarySchedule());
});

app.get("/api/admin/backup/schedule", auth, admin, async (req, res) =>
  res.json(await getBackupSchedule()),
);
app.put("/api/admin/backup/schedule", auth, admin, async (req, res) => {
  const { enabled, time } = req.body || {};
  if (typeof enabled !== "boolean")
    return bad(res, "Choose whether automatic backups are enabled.");
  if (typeof time !== "string" || !/^(?:[01]\d|2[0-3]):[0-5]\d$/.test(time))
    return bad(res, "Choose a valid backup time.");
  await tx(async (c) => {
    await c.query(
      "INSERT INTO settings (key, value) VALUES ('backup_enabled', $1) ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value",
      [String(enabled)],
    );
    await c.query(
      "INSERT INTO settings (key, value) VALUES ('backup_time', $1) ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value",
      [time],
    );
  });
  scheduleBackup(enabled, time);
  res.json(await getBackupSchedule());
});
app.get("/api/admin/backup", auth, admin, (req, res) => {
  const date = formatDate(today()).replaceAll("/", "-");
  const dump = spawn(
    "pg_dump",
    ["--format=custom", "--no-owner", "--no-acl"],
    { env: pgDumpEnv(), stdio: ["ignore", "pipe", "pipe"] },
  );
  let stderr = "";
  dump.stderr.setEncoding("utf8").on("data", (chunk) => {
    stderr = (stderr + chunk).slice(-4000);
  });
  let failureHandled = false;
  const failBackup = (error) => {
    if (failureHandled) return;
    failureHandled = true;
    console.error("Database backup failed:", error);
    if (!res.headersSent)
      bad(res, "Database backup failed. Check the server logs.", 500);
    else res.destroy(new Error("Database backup failed."));
  };
  res.setHeader("Content-Type", "application/octet-stream");
  res.setHeader(
    "Content-Disposition",
    `attachment; filename="visitors_${date}.dump"`,
  );
  dump.stdout.pipe(res, { end: false });
  dump.on("error", (e) => {
    failBackup(e.message);
  });
  dump.on("close", (code) => {
    if (failureHandled) return;
    if (code === 0) {
      res.end();
    } else {
      failBackup(stderr || `pg_dump exited ${code}`);
    }
  });
  res.on("close", () => {
    if (!res.writableEnded) dump.kill("SIGTERM");
  });
});

app.use((err, req, res, next) => {
  console.error(err);
  res.status(500).json({ error: "Server error. Please try again." });
});

// --- start ---
async function init() {
  await q(`
    CREATE TABLE IF NOT EXISTS users (
      username text PRIMARY KEY, hash text NOT NULL,
      role text NOT NULL CHECK (role IN ('admin','user')),
      active boolean NOT NULL DEFAULT true, perms text[] NOT NULL DEFAULT '{}',
      email text, display_name text, phone text, profile_photo text,
      two_factor_method text NOT NULL DEFAULT 'none',
      email_fallback boolean NOT NULL DEFAULT false,
      totp_secret text, totp_pending_secret text,
      totp_last_counter bigint, two_factor_challenge_id text,
      email_otp_hash text, email_otp_expires_at timestamptz,
      email_otp_sent_at timestamptz,
      email_otp_attempts integer NOT NULL DEFAULT 0,
      password_reset_enabled boolean NOT NULL DEFAULT false,
      password_reset_otp_hash text, password_reset_otp_expires_at timestamptz,
      password_reset_otp_sent_at timestamptz,
      password_reset_otp_attempts integer NOT NULL DEFAULT 0,
      session_version integer NOT NULL DEFAULT 0);
    CREATE TABLE IF NOT EXISTS departments (name text PRIMARY KEY, lower text UNIQUE NOT NULL);
    CREATE TABLE IF NOT EXISTS options (
      kind text NOT NULL, name text NOT NULL, lower text NOT NULL, ord bigint NOT NULL,
      PRIMARY KEY (kind, name), UNIQUE (kind, lower));
    CREATE TABLE IF NOT EXISTS visitors (
      id bigserial PRIMARY KEY, name text NOT NULL, qid text NOT NULL, mob text, host text, floor text,
      dept text, idc text, day text NOT NULL, in_at bigint NOT NULL, out_at bigint, created_by text);
    CREATE TABLE IF NOT EXISTS company_floor (company text NOT NULL, floor text NOT NULL, PRIMARY KEY (company, floor));
    CREATE TABLE IF NOT EXISTS company_dept (company text NOT NULL, dept text NOT NULL, PRIMARY KEY (company, dept));
    CREATE TABLE IF NOT EXISTS settings (key text PRIMARY KEY, value text NOT NULL);
    CREATE INDEX IF NOT EXISTS visitors_day_idx ON visitors (day);
    CREATE INDEX IF NOT EXISTS visitors_qid_idx ON visitors (qid);`);
  await q("ALTER TABLE company_dept ADD COLUMN IF NOT EXISTS floor text");
  await q(`
    ALTER TABLE users
      ADD COLUMN IF NOT EXISTS email text,
      ADD COLUMN IF NOT EXISTS display_name text,
      ADD COLUMN IF NOT EXISTS phone text,
      ADD COLUMN IF NOT EXISTS profile_photo text,
      ADD COLUMN IF NOT EXISTS two_factor_method text NOT NULL DEFAULT 'none',
      ADD COLUMN IF NOT EXISTS email_fallback boolean NOT NULL DEFAULT false,
      ADD COLUMN IF NOT EXISTS totp_secret text,
      ADD COLUMN IF NOT EXISTS totp_pending_secret text,
      ADD COLUMN IF NOT EXISTS totp_last_counter bigint,
      ADD COLUMN IF NOT EXISTS two_factor_challenge_id text,
      ADD COLUMN IF NOT EXISTS email_otp_hash text,
      ADD COLUMN IF NOT EXISTS email_otp_expires_at timestamptz,
      ADD COLUMN IF NOT EXISTS email_otp_sent_at timestamptz,
      ADD COLUMN IF NOT EXISTS email_otp_attempts integer NOT NULL DEFAULT 0,
      ADD COLUMN IF NOT EXISTS password_reset_enabled boolean NOT NULL DEFAULT false,
      ADD COLUMN IF NOT EXISTS password_reset_otp_hash text,
      ADD COLUMN IF NOT EXISTS password_reset_otp_expires_at timestamptz,
      ADD COLUMN IF NOT EXISTS password_reset_otp_sent_at timestamptz,
      ADD COLUMN IF NOT EXISTS password_reset_otp_attempts integer NOT NULL DEFAULT 0,
      ADD COLUMN IF NOT EXISTS session_version integer NOT NULL DEFAULT 0
  `);
  await q("ALTER TABLE users DROP CONSTRAINT IF EXISTS users_two_factor_method_check");
  await q(
    "ALTER TABLE users ADD CONSTRAINT users_two_factor_method_check CHECK (two_factor_method IN ('none','email','totp'))",
  );
  await q("ALTER TABLE users DROP CONSTRAINT IF EXISTS users_role_check");
  await q(`
    UPDATE users
    SET role = 'user',
        perms = CASE
          WHEN role = 'receptionist'
            THEN ARRAY['register','upload','scan','checkout','history','notifications']::text[]
          ELSE ARRAY['register']::text[]
        END
    WHERE role IN ('receptionist','visitor')
  `);
  await q(
    "ALTER TABLE users ADD CONSTRAINT users_role_check CHECK (role IN ('admin','user'))",
  );
  const passwordResetPermissionSeeded = await q(
    "SELECT 1 FROM settings WHERE key = 'password_reset_permission_seeded'",
  );
  if (!passwordResetPermissionSeeded.rowCount) {
    await q(
      "UPDATE users SET password_reset_enabled = true WHERE role = 'admin'",
    );
    await q(
      "INSERT INTO settings (key, value) VALUES ('password_reset_permission_seeded', '1')",
    );
  }
  const uploadPermissionSeeded = await q(
    "SELECT 1 FROM settings WHERE key = 'upload_permission_seeded'",
  );
  if (!uploadPermissionSeeded.rowCount) {
    await q(`
      UPDATE users
      SET perms = array_append(perms, 'upload')
      WHERE role = 'user' AND 'scan' = ANY(perms) AND NOT ('upload' = ANY(perms))
    `);
    await q(
      "INSERT INTO settings (key, value) VALUES ('upload_permission_seeded', '1')",
    );
  }
  const insidePermissionSeeded = await q(
    "SELECT 1 FROM settings WHERE key = 'inside_permission_seeded'",
  );
  if (!insidePermissionSeeded.rowCount) {
    await q(`
      UPDATE users
      SET perms = array_append(perms, 'inside')
      WHERE role = 'user' AND 'history' = ANY(perms) AND NOT ('inside' = ANY(perms))
    `);
    await q(
      "INSERT INTO settings (key, value) VALUES ('inside_permission_seeded', '1')",
    );
  }
  try {
    await q(
      "CREATE UNIQUE INDEX IF NOT EXISTS visitors_open_qid ON visitors (qid) WHERE out_at IS NULL",
    );
  } catch (e) {
    console.warn(
      "Warning: could not enforce one open entry per QID in the database (existing duplicates?):",
      e.message,
    );
  }
  if (!Number((await q("SELECT count(*) FROM options")).rows[0].count)) {
    const t = Date.now();
    const items = [
      ...["HH", "MGC", "SHH", "AHT", "AHIT", "Other"].map((n, i) => [
        "company",
        n,
        t + i,
      ]),
      ...Array.from({ length: 12 }, (_, i) => [
        "floor",
        String(i + 1),
        t + 100 + i,
      ]),
    ];
    for (const [k, n, o] of items)
      await q(
        "INSERT INTO options (kind, name, lower, ord) VALUES ($1,$2,$3,$4)",
        [k, n, n.toLowerCase(), o],
      );
  }
  // one-time migration: before company links existed every company offered every floor and department
  if (
    !(await q("SELECT 1 FROM settings WHERE key = 'links_seeded'")).rowCount
  ) {
    await q(
      "INSERT INTO company_floor (company, floor) SELECT c.name, f.name FROM options c, options f WHERE c.kind = 'company' AND f.kind = 'floor' ON CONFLICT DO NOTHING",
    );
    await q(
      "INSERT INTO company_dept (company, dept) SELECT c.name, d.name FROM options c, departments d WHERE c.kind = 'company' ON CONFLICT DO NOTHING",
    );
    await q("INSERT INTO settings (key, value) VALUES ('links_seeded', '1')");
  }
  for (const [username, pw, role] of [
    ["admin", process.env.ADMIN_PASSWORD, "admin"],
    ["receptionist", process.env.RECEPTION_PASSWORD, "user"],
  ]) {
    if (
      !(await q("SELECT 1 FROM users WHERE username = $1", [username])).rowCount
    ) {
      if (!pw) {
        console.error(`Set the password for ${username} in .env for first run`);
        process.exit(1);
      }
      await q(
        "INSERT INTO users (username, hash, role, perms, display_name, password_reset_enabled) VALUES ($1,$2,$3,$4,$1,$5)",
        [
          username,
          await bcrypt.hash(pw, 10),
          role,
          role === "user" ? [...RECEP, "notifications"] : [],
          role === "admin",
        ],
      );
      console.log("Created user", username);
    }
  }
  const summarySchedule = await getSummarySchedule();
  scheduleSummary(summarySchedule.enabled, summarySchedule.time);
  if (summarySchedule.enabled)
    console.log(
      `Daily summary email scheduled at ${summarySchedule.time} (${TZ_NAME}) to ${summarySchedule.recipient}`,
    );
  const backupSchedule = await getBackupSchedule();
  scheduleBackup(backupSchedule.enabled, backupSchedule.time);
  if (backupSchedule.enabled)
    console.log(
      `Daily database backup scheduled at ${backupSchedule.time} (${TZ_NAME})`,
    );
  app.listen(PORT, () => console.log("Running on http://localhost:" + PORT));
}
init().catch((e) => {
  console.error(
    "\nCould not start: " +
      e.message +
      "\nCheck DATABASE_URL in .env and that PostgreSQL is reachable.",
  );
  process.exit(1);
});
