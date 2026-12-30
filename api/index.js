require('dotenv').config();
const express   = require('express');
const cors      = require('cors');
const bcrypt    = require('bcryptjs');
const jwt       = require('jsonwebtoken');
const supabase  = require('../lib/supabase');
const { signToken, verifyToken, requireAuth, requireAdmin, requireOwnerMfa, requireManage, requireCanDelete } = require('../lib/auth');
const totpLib = require('../lib/totp');

const app  = express();
const PORT = process.env.PORT || 3000;

// ─── CORS ────────────────────────────────────────────────────────────────────
// The frontend is always served from the SAME deployment as this API (API_BASE is
// empty → same-origin calls), so any domain attached to this Vercel project should
// just work. A request is allowed when:
//   • it has no Origin header (curl, server-to-server), OR
//   • its Origin is explicitly listed in ALLOWED_ORIGINS, OR
//   • its Origin host matches the Host it is hitting (true same-origin) — this makes
//     every custom domain pointed at this deployment work with no config change.
// Handled manually (not the cors package) so the same-origin check can see the Host.
const allowedOrigins = (process.env.ALLOWED_ORIGINS || '')
  .split(',').map(s => s.trim()).filter(Boolean);

function _originAllowed(origin, host) {
  if (!origin) return false;            // no Origin → nothing to reflect (request still proceeds)
  if (allowedOrigins.includes(origin)) return true;
  try { return new URL(origin).host === host; } catch (e) { return false; }
}

app.use((req, res, next) => {
  const origin = req.headers.origin;
  if (origin && _originAllowed(origin, req.headers.host)) {
    res.setHeader('Access-Control-Allow-Origin', origin);
    res.setHeader('Access-Control-Allow-Credentials', 'true');
    res.setHeader('Vary', 'Origin');
  }
  if (req.method === 'OPTIONS') {
    res.setHeader('Access-Control-Allow-Methods', 'GET,POST,PATCH,PUT,DELETE,OPTIONS');
    res.setHeader('Access-Control-Allow-Headers', req.headers['access-control-request-headers'] || 'Content-Type,Authorization');
    return res.status(204).end();
  }
  next();
});
app.use(express.json({ limit: '25mb' })); // board image uploads arrive as base64 JSON

// ─── SECURITY HEADERS ────────────────────────────────────────────────────────
app.disable('x-powered-by');
app.use((req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('X-XSS-Protection', '1; mode=block');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  res.setHeader('Permissions-Policy', 'geolocation=(), microphone=(), camera=()');
  next();
});

// ─── RATE LIMITING ────────────────────────────────────────────────────────────
const _loginAttempts = new Map(); // ip → { count, resetAt }
function loginRateLimit(req, res, next) {
  const ip = req.headers['x-forwarded-for']?.split(',')[0]?.trim() || req.socket.remoteAddress || 'unknown';
  const now = Date.now();
  const WINDOW = 15 * 60 * 1000; // 15 minutes
  const MAX = 10;
  let rec = _loginAttempts.get(ip);
  if (!rec || now > rec.resetAt) rec = { count: 0, resetAt: now + WINDOW };
  rec.count++;
  _loginAttempts.set(ip, rec);
  if (rec.count > MAX) {
    const retryAfter = Math.ceil((rec.resetAt - now) / 1000);
    res.setHeader('Retry-After', retryAfter);
    return res.status(429).json({ error: `Too many login attempts — retry in ${Math.ceil(retryAfter/60)} minutes` });
  }
  next();
}
// Face ID / passkey sign-in can't be guessed (it's a signature from the device),
// so it gets a looser limit than PIN sign-in: unlocking the app many times a day
// stays smooth.
const _passkeyAttempts = new Map();
function passkeyRateLimit(req, res, next) {
  const ip = req.headers['x-forwarded-for']?.split(',')[0]?.trim() || req.socket.remoteAddress || 'unknown';
  const now = Date.now();
  let rec = _passkeyAttempts.get(ip);
  if (!rec || now > rec.resetAt) rec = { count: 0, resetAt: now + 15 * 60 * 1000 };
  rec.count++;
  _passkeyAttempts.set(ip, rec);
  if (rec.count > 120) return res.status(429).json({ error: 'Too many sign-in attempts — wait a few minutes.' });
  next();
}
// Clean up stale entries every 15 minutes
setInterval(() => {
  const now = Date.now();
  _loginAttempts.forEach((v, k) => { if (now > v.resetAt) _loginAttempts.delete(k); });
  _passkeyAttempts.forEach((v, k) => { if (now > v.resetAt) _passkeyAttempts.delete(k); });
}, 15 * 60 * 1000);

// ─── HEALTH ──────────────────────────────────────────────────────────────────
app.get('/api/health', (_, res) => res.json({ ok: true, ts: new Date().toISOString() }));

// ─── AUDIT LOG ───────────────────────────────────────────────────────────────

async function auditLog(actor, action, tableName, recordId, changes) {
  try {
    await supabase.from('audit_log').insert({
      actor_id:   actor?.sub  || null,
      actor_name: actor?.name || 'unknown',
      action,
      table_name: tableName,
      record_id:  String(recordId),
      changes:    changes || {},
    });
  } catch(e) {
    console.warn('Audit log failed:', e.message);
  }
}

// ─── LOCK HELPERS ─────────────────────────────────────────────────────────────

// Returns the deal if it is locked (invoice_status = paid), else null
async function getLockedDeal(dealId) {
  const { data } = await supabase.from('deals').select('id,name,invoice_status').eq('id', dealId).single();
  return data?.invoice_status === 'paid' ? data : null;
}

// Returns true if the expense's project is complete OR payouts finalized
async function isExpenseLocked(expenseId) {
  const { data: exp } = await supabase.from('expenses').select('project_id').eq('id', expenseId).single();
  if (!exp?.project_id) return false;
  const { data: proj } = await supabase.from('projects').select('status,payouts_finalized').eq('id', exp.project_id).single();
  return proj?.payouts_finalized || proj?.status === 'complete';
}

// Returns true if any profit share has been paid for this member
async function isProfitSharePaid(memberId) {
  const { data } = await supabase.from('profit_share_status').select('id').eq('member_id', memberId).eq('paid', true).limit(1);
  return (data?.length || 0) > 0;
}

// ─── AUTH ─────────────────────────────────────────────────────────────────────

// Public — load team list for login screen (no PINs or hashes exposed)
// Public — only exposes the minimum needed for the login member picker.
// auth_role is intentionally excluded from this unauthenticated endpoint.
app.get('/api/team', async (req, res) => {
  try {
    const { data, error } = await supabase
      .from('team_members')
      .select('id, name, color, active')
      .eq('active', true)
      .order('name');
    if (error) throw error;
    res.json(data.map(m => ({ id: m.id, name: m.name, color: m.color })));
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

// Public — PIN login
// ─── PER-USER LOGIN PROTECTION ────────────────────────────────────────────────
const PIN_MAX_FAILURES = 5;
const PIN_LOCKOUT_MS   = 15 * 60 * 1000; // 15 minutes

async function _registerPinFailure(memberId) {
  const { data } = await supabase
    .from('team_members').select('pin_failed_attempts').eq('id', memberId).single();
  const next = (data?.pin_failed_attempts || 0) + 1;
  const updates = { pin_failed_attempts: next };
  if (next >= PIN_MAX_FAILURES) {
    updates.pin_locked_until = new Date(Date.now() + PIN_LOCKOUT_MS).toISOString();
  }
  await supabase.from('team_members').update(updates).eq('id', memberId);
  return { failures: next, locked: next >= PIN_MAX_FAILURES };
}
async function _resetPinFailures(memberId) {
  await supabase.from('team_members').update({
    pin_failed_attempts: 0, pin_locked_until: null,
  }).eq('id', memberId);
}

app.post('/api/auth/login', loginRateLimit, async (req, res) => {
  const { memberId, pin, totpCode } = req.body || {};
  if (!memberId || !pin) return res.status(400).json({ error: 'memberId and pin required' });

  try {
    const { data: member, error } = await supabase
      .from('team_members')
      .select('id, name, auth_role, color, active, pin_hash, pin_failed_attempts, pin_locked_until, totp_enabled, totp_secret')
      .eq('id', memberId)
      .single();

    if (error || !member) return res.status(401).json({ error: 'Member not found' });
    if (!member.active)   return res.status(403).json({ error: 'Account is inactive' });

    // Per-user lockout
    if (member.pin_locked_until && new Date(member.pin_locked_until) > new Date()) {
      const minsLeft = Math.ceil((new Date(member.pin_locked_until) - new Date()) / 60000);
      return res.status(429).json({
        error: `Account locked. Try again in ${minsLeft} minute${minsLeft===1?'':'s'}.`,
        lockedUntil: member.pin_locked_until,
      });
    }

    const pinValid = await bcrypt.compare(String(pin), member.pin_hash);
    if (!pinValid) {
      const result = await _registerPinFailure(member.id);
      if (result.locked) {
        return res.status(429).json({
          error: `Too many failed attempts. Account locked for ${PIN_LOCKOUT_MS/60000} minutes.`,
        });
      }
      const left = PIN_MAX_FAILURES - result.failures;
      return res.status(401).json({
        error: `Incorrect PIN. ${left} attempt${left===1?'':'s'} remaining.`,
      });
    }

    // PIN OK. If TOTP is enabled, verify the second factor.
    if (member.totp_enabled) {
      if (!totpCode) {
        return res.status(401).json({
          error: 'totp_required',
          totpRequired: true,
          message: 'Enter your 6-digit authenticator code',
        });
      }
      const totpOk = totpLib.verifyTotp(member.totp_secret, totpCode);
      if (!totpOk) {
        // Treat bad TOTP as a failed attempt too
        const result = await _registerPinFailure(member.id);
        if (result.locked) {
          return res.status(429).json({
            error: `Too many failed attempts. Account locked for ${PIN_LOCKOUT_MS/60000} minutes.`,
          });
        }
        const left = PIN_MAX_FAILURES - result.failures;
        return res.status(401).json({
          error: `Incorrect authenticator code. ${left} attempt${left===1?'':'s'} remaining.`,
          totpRequired: true,
        });
      }
      // Update last verified timestamp (best effort)
      await supabase.from('team_members').update({ totp_verified_at: new Date().toISOString() }).eq('id', member.id);
    }

    // Success — clear failure counters
    await _resetPinFailures(member.id);

    // mfa:true only when a second factor (authenticator code) was verified above.
    const token = signToken(member, { mfa: !!member.totp_enabled });
    res.json({
      token,
      member: {
        id:           member.id,
        name:         member.name,
        authRole:     member.auth_role,
        color:        member.color,
        totpEnabled:  !!member.totp_enabled,
      },
    });
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

// ─── TOKEN REFRESH ────────────────────────────────────────────────────────────
// Lets a user with a valid (non-expired) token request a fresh one with reset
// expiry, without re-entering their PIN. If the token is already expired, this
// fails — the user must log in again. Drives the in-app "refresh session" button.
app.post('/api/auth/refresh', requireAuth, async (req, res) => {
  try {
    // Re-check member is still active and reload role from DB (in case it changed)
    const { data: member, error } = await supabase
      .from('team_members')
      .select('id, name, auth_role, color, active, totp_enabled')
      .eq('id', req.user.sub)
      .single();
    if (error || !member) return res.status(401).json({ error: 'Member not found' });
    if (!member.active)   return res.status(403).json({ error: 'Account is inactive' });
    // Carry the existing session's second-factor state across the refresh, but
    // never assert mfa for someone who no longer has TOTP enabled.
    const token = signToken(member, { mfa: req.user.mfa === true && !!member.totp_enabled });
    res.json({
      token,
      member: {
        id: member.id, name: member.name,
        authRole: member.auth_role, color: member.color,
        totpEnabled: !!member.totp_enabled,
      },
    });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ─── TOTP SETUP ───────────────────────────────────────────────────────────────
// Generates a fresh secret and provisioning URI. Does NOT enable TOTP yet —
// the user must verify a code first via /enable.
app.post('/api/auth/totp/setup', requireAuth, async (req, res) => {
  try {
    const { data: member, error } = await supabase
      .from('team_members')
      .select('id, name, auth_role, totp_enabled')
      .eq('id', req.user.sub).single();
    if (error || !member) return res.status(404).json({ error: 'Member not found' });
    if (member.auth_role !== 'admin') {
      return res.status(403).json({ error: 'Two-factor authentication is only available for admin role accounts' });
    }
    if (member.totp_enabled) {
      return res.status(409).json({ error: 'Two-factor is already enabled. Disable first to re-set up.' });
    }
    const secret = totpLib.generateSecret();
    // Store secret immediately but keep totp_enabled = false until /enable verifies
    await supabase.from('team_members').update({ totp_secret: secret, totp_enabled: false }).eq('id', member.id);
    const uri = totpLib.provisioningUri(secret, member.name, 'CJA-OPS');
    res.json({ secret, otpauthUri: uri });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// Confirm setup: user enters the code from their authenticator. If valid, flip enabled to true.
app.post('/api/auth/totp/enable', requireAuth, async (req, res) => {
  try {
    const { code } = req.body || {};
    if (!code) return res.status(400).json({ error: 'code required' });
    const { data: member, error } = await supabase
      .from('team_members')
      .select('id, totp_secret, totp_enabled, auth_role')
      .eq('id', req.user.sub).single();
    if (error || !member) return res.status(404).json({ error: 'Member not found' });
    if (member.auth_role !== 'admin') {
      return res.status(403).json({ error: 'Two-factor authentication is only available for admin role accounts' });
    }
    if (!member.totp_secret) return res.status(400).json({ error: 'Run setup first' });
    if (!totpLib.verifyTotp(member.totp_secret, code)) {
      return res.status(401).json({ error: 'Code did not match. Try again.' });
    }
    await supabase.from('team_members').update({
      totp_enabled: true,
      totp_verified_at: new Date().toISOString(),
    }).eq('id', member.id);
    res.json({ ok: true, totpEnabled: true });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// Disable: requires a current code as proof of possession. Cannot be done without it.
app.post('/api/auth/totp/disable', requireAuth, async (req, res) => {
  try {
    const { code } = req.body || {};
    if (!code) return res.status(400).json({ error: 'code required' });
    const { data: member, error } = await supabase
      .from('team_members')
      .select('id, totp_secret, totp_enabled')
      .eq('id', req.user.sub).single();
    if (error || !member) return res.status(404).json({ error: 'Member not found' });
    if (!member.totp_enabled) return res.status(400).json({ error: 'Two-factor is not currently enabled' });
    if (!totpLib.verifyTotp(member.totp_secret, code)) {
      return res.status(401).json({ error: 'Code did not match. Try again.' });
    }
    await supabase.from('team_members').update({
      totp_enabled: false, totp_secret: null, totp_verified_at: null,
    }).eq('id', member.id);
    res.json({ ok: true, totpEnabled: false });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// Admin tool: clear another admin's 2FA so they can re-enroll cleanly.
// Fixes a stuck enrollment (secret desync, lost/replaced phone). The target
// must set up 2FA again on next login (the admin gate will require it).
// Only a 2FA-verified admin may do this.
app.post('/api/auth/totp/reset/:memberId', requireAuth, requireAdmin, requireOwnerMfa, async (req, res) => {
  try {
    const { memberId } = req.params;
    const { data: member, error } = await supabase
      .from('team_members').select('id, name, auth_role').eq('id', memberId).single();
    if (error || !member) return res.status(404).json({ error: 'Member not found' });
    await supabase.from('team_members').update({
      totp_enabled: false, totp_secret: null, totp_verified_at: null,
      pin_failed_attempts: 0, pin_locked_until: null,
    }).eq('id', memberId);
    await auditLog(req.user, 'RESET_2FA', 'team_members', memberId, { name: member.name });
    res.json({ ok: true });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ─── BOOTSTRAP — single call to hydrate all state after login ─────────────────
app.get('/api/bootstrap', requireAuth, async (req, res) => {
  try {
    const [
      teamRes, dealsRes, projectsRes, tasksRes,
      expensesRes, payStatusRes, psStatusRes, payLogRes,
      clientsRes, delivTypesRes, delivsRes, taskDelivsRes,
      opsAdjRes, opsDisbRes, workDaysRes,
    ] = await Promise.all([
      supabase.from('team_members').select('id,name,role,color,profit_share_pct,ps_rate_history,month_cap,active,auth_role,totp_enabled,is_owner,resident_state').order('name'),
      supabase.from('deals').select('*').order('created_at', { ascending: false }),
      supabase.from('projects').select('*').order('created_at', { ascending: false }),
      supabase.from('tasks').select('*').order('created_at', { ascending: false }),
      supabase.from('expenses').select('*').order('date', { ascending: false }),
      supabase.from('pay_status').select('*'),
      supabase.from('profit_share_status').select('*'),
      // No row cap: pay_log is the source of truth for per-year earnings and
      // estimated taxes, so every entry must load (the other financial tables
      // here are already uncapped). Revisit with server-side year filtering only
      // if this ever grows into the tens of thousands.
      supabase.from('pay_log').select('*').order('paid_at', { ascending: false }),
      supabase.from('clients').select('*').eq('active', true).order('name'),
      supabase.from('deliverable_types').select('id,name,project_id,active,publishable,default_assignee_id,default_est_hours,default_tag').eq('active', true).order('name'),
      supabase.from('deliverables').select('*').order('sort_order'),
      supabase.from('task_deliverables').select('*'),
      supabase.from('ops_adjustments').select('*').order('entry_date', { ascending: false }),
      supabase.from('ops_disbursements').select('*').order('created_at', { ascending: false }),
      supabase.from('work_days').select('*').order('work_date', { ascending: false }),
    ]);

    for (const r of [teamRes, dealsRes, projectsRes, tasksRes, expensesRes, payStatusRes, psStatusRes, payLogRes, clientsRes, delivTypesRes, delivsRes, taskDelivsRes]) {
      if (r.error) throw r.error;
    }
    // Ops fund tables are optional — if the migration hasn't run yet, don't hard-fail bootstrap.
    const opsAdjustments = opsAdjRes.error ? [] : (opsAdjRes.data || []);
    const opsDisbursements = opsDisbRes.error ? [] : (opsDisbRes.data || []);
    // work_days is optional — don't hard-fail bootstrap if its migration hasn't run.
    const workDays = workDaysRes.error ? [] : (workDaysRes.data || []);

    // Reshape payStatus into the key-value map the frontend expects.
    // Profit-share rows (pay_key contains '_ps_') also expose their locked ps_pct_snapshot
    // so the frontend can display the rate that applied at payment.
    const payStatus = {};
    const payStatusSnapshots = {};
    (payStatusRes.data || []).forEach(r => {
      const k = r.pay_key || `${r.project_id}_${r.member_id}`;
      payStatus[k] = r.paid;
      if (r.ps_pct_snapshot != null) payStatusSnapshots[k] = r.ps_pct_snapshot;
    });

    // Reshape profitSharePaidStatus — include snapshot data for paid quarters
    const profitSharePaidStatus = {};
    (psStatusRes.data || []).forEach(r => {
      profitSharePaidStatus[`${r.quarter_key}_${r.member_id}`] = {
        paid: r.paid,
        psPct: r.ps_pct ?? null,
        allocationAmount: r.allocation_amount ?? null,
      };
    });

    res.json({
      team:                 teamRes.data.map(mapTeamMember),
      deals:                dealsRes.data.map(mapDeal),
      projects:             projectsRes.data.map(mapProject),
      tasks:                tasksRes.data.map(mapTask),
      expenses:             expensesRes.data.map(mapExpense),
      payStatus,
      payStatusSnapshots,
      profitSharePaidStatus,
      payLog:               payLogRes.data || [],
      clients:              clientsRes.data.map(mapClient),
      deliverableTypes:     delivTypesRes.data.map(mapDeliverableType),
      deliverables:         delivsRes.data.map(mapDeliverable),
      taskDeliverables:     taskDelivsRes.data.map(r => ({ taskId: r.task_id, deliverableId: r.deliverable_id })),
      opsAdjustments:       opsAdjustments.map(mapOpsAdjustment),
      opsDisbursements:     opsDisbursements.map(mapOpsDisbursement),
      workDays:             workDays.map(mapWorkDay),
    });
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

// ─── INDIVIDUAL TABLE ENDPOINTS (used by realtime refresh) ────────────────────

app.get('/api/deals', requireAuth, async (req, res) => {
  const { data, error } = await supabase.from('deals').select('*').order('created_at', { ascending: false });
  if (error) return res.status(500).json({ error: error.message });
  res.json(data.map(mapDeal));
});

app.get('/api/projects', requireAuth, async (req, res) => {
  const { data, error } = await supabase.from('projects').select('*').order('created_at', { ascending: false });
  if (error) return res.status(500).json({ error: error.message });
  res.json(data.map(mapProject));
});

app.get('/api/tasks', requireAuth, async (req, res) => {
  const { data, error } = await supabase.from('tasks').select('*').order('created_at', { ascending: false });
  if (error) return res.status(500).json({ error: error.message });
  res.json(data.map(mapTask));
});

app.get('/api/expenses', requireAuth, async (req, res) => {
  const { data, error } = await supabase.from('expenses').select('*').order('date', { ascending: false });
  if (error) return res.status(500).json({ error: error.message });
  res.json(data.map(mapExpense));
});

app.get('/api/pay-status', requireAuth, async (req, res) => {
  const { data, error } = await supabase.from('pay_status').select('*');
  if (error) return res.status(500).json({ error: error.message });
  const out = {};
  const snapshots = {};
  data.forEach(r => {
    const k = r.pay_key || `${r.project_id}_${r.member_id}`;
    out[k] = r.paid;
    if (r.ps_pct_snapshot != null) snapshots[k] = r.ps_pct_snapshot;
  });
  res.json({ payStatus: out, snapshots });
});

app.get('/api/profit-share-status', requireAuth, async (req, res) => {
  const { data, error } = await supabase.from('profit_share_status').select('*');
  if (error) return res.status(500).json({ error: error.message });
  // Return full record so frontend can use snapshotted ps_pct for paid quarters
  const out = {};
  data.forEach(r => {
    out[`${r.quarter_key}_${r.member_id}`] = {
      paid: r.paid,
      psPct: r.ps_pct ?? null,
      allocationAmount: r.allocation_amount ?? null,
    };
  });
  res.json(out);
});

// ─── DEALS ───────────────────────────────────────────────────────────────────

app.post('/api/deals', requireAuth, requireManage, async (req, res) => {
  try {
    const row = dealToRow(req.body);
    const { data, error } = await supabase.from('deals').insert(row).select().single();
    if (error) throw error;
    res.status(201).json(mapDeal(data));
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.patch('/api/deals/:id', requireAuth, requireManage, async (req, res) => {
  try {
    // Fetch current deal to check lock status and build audit diff
    const { data: current, error: fetchErr } = await supabase.from('deals').select('*').eq('id', req.params.id).single();
    if (fetchErr) throw fetchErr;

    // Financial fields only lock when the linked project's payouts are finalized
    const FINANCIAL_FIELDS = ['value','buckets','prob'];
    const attemptedFinancial = FINANCIAL_FIELDS.filter(f => req.body[f] !== undefined);
    if (attemptedFinancial.length > 0) {
      const { data: proj } = await supabase.from('projects').select('payouts_finalized,name').eq('deal_id', req.params.id).maybeSingle();
      if (proj?.payouts_finalized) {
        await auditLog(req.user, 'BLOCKED_EDIT_FINALIZED_DEAL', 'deals', req.params.id, {
          attempted: attemptedFinancial, reason: 'project payouts finalized'
        });
        return res.status(403).json({ error: `Project "${proj.name}" payouts are finalized — financial fields are permanently locked.` });
      }
    }

    const row = dealToRow(req.body, true);
    const { data, error } = await supabase.from('deals').update(row).eq('id', req.params.id).select().single();
    if (error) throw error;

    // Audit: record what changed
    const changes = {};
    Object.keys(row).forEach(k => { if (JSON.stringify(current[k]) !== JSON.stringify(data[k])) changes[k] = { from: current[k], to: data[k] }; });
    if (Object.keys(changes).length) await auditLog(req.user, 'EDIT_DEAL', 'deals', req.params.id, changes);

    res.json(mapDeal(data));
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.delete('/api/deals/:id', requireAuth, requireCanDelete, async (req, res) => {
  try {
    const force = req.query.force === 'true';
    const { data: deal } = await supabase.from('deals').select('*').eq('id', req.params.id).single();
    if (!deal) return res.status(404).json({ error: 'Deal not found.' });

    // Hard block — finalized payouts
    const { data: proj } = await supabase.from('projects')
      .select('id,name,payouts_finalized').eq('deal_id', req.params.id).maybeSingle();
    if (proj?.payouts_finalized) {
      await auditLog(req.user, 'BLOCKED_DELETE_FINALIZED_DEAL', 'deals', req.params.id, { name: deal.name });
      return res.status(403).json({ error: `Cannot delete — project "${proj.name}" payouts are finalized.` });
    }

    // Check tasks with pay impact
    let assignedTaskCount = 0, totalHours = 0, taskCount = 0;
    if (proj) {
      const { data: tasks } = await supabase.from('tasks')
        .select('id,assignee_id,est_hours').eq('project_id', proj.id);
      taskCount = (tasks||[]).length;
      const assigned = (tasks||[]).filter(t=>t.assignee_id&&t.est_hours>0);
      assignedTaskCount = assigned.length;
      totalHours = assigned.reduce((s,t)=>s+(t.est_hours||0),0);
    }

    const isClosedWon = deal.stage === 'Closed Won';
    const isPaid = deal.invoice_status === 'paid';
    const hasPayImpact = isClosedWon && assignedTaskCount > 0;
    const hasRevenueImpact = isClosedWon && (deal.value||0) > 0;

    if ((hasPayImpact || hasRevenueImpact || isPaid) && !force) {
      const warnings = [];
      if (isPaid) warnings.push(`This deal is marked Paid in Full (${new Intl.NumberFormat('en-US',{style:'currency',currency:'USD',maximumFractionDigits:0}).format(deal.value||0)}) and will be removed from revenue history.`);
      if (hasPayImpact) warnings.push(`Linked project "${proj?.name}" has ${assignedTaskCount} assigned task${assignedTaskCount!==1?'s':''} (${totalHours}h) that will be deleted — this will affect production pool pay history.`);
      else if (taskCount > 0) warnings.push(`Linked project "${proj?.name}" has ${taskCount} task${taskCount!==1?'s':''} that will be deleted.`);
      return res.status(409).json({
        warning: true,
        dealName: deal.name,
        hasPayImpact,
        hasRevenueImpact: isPaid,
        message: warnings.join(' '),
        taskCount, assignedTaskCount, totalHours,
        value: deal.value,
      });
    }

    await auditLog(req.user, 'DELETE_DEAL', 'deals', req.params.id, {
      name: deal.name, stage: deal.stage, value: deal.value, hasPayImpact
    });
    const { error } = await supabase.from('deals').delete().eq('id', req.params.id);
    if (error) throw error;
    res.json({ ok: true });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// DELETE project — admin only, with safeguards
app.delete('/api/projects/:id', requireAuth, async (req, res) => {
  if (req.user?.role !== 'admin') {
    return res.status(403).json({ error: 'Only admins can delete projects.' });
  }
  try {
    const force = req.query.force === 'true';
    const { data: proj } = await supabase.from('projects')
      .select('id,name,payouts_finalized,deal_id').eq('id', req.params.id).single();
    if (!proj) return res.status(404).json({ error: 'Project not found.' });

    // Hard block — finalized payouts can never be deleted
    if (proj.payouts_finalized) {
      return res.status(403).json({
        error: `"${proj.name}" has finalized payouts and cannot be deleted. Override payouts first if you need to remove this project.`
      });
    }

    // Check tasks
    const { data: tasks } = await supabase.from('tasks')
      .select('id,title,assignee_id,est_hours,status').eq('project_id', req.params.id);
    const assignedTasks = (tasks||[]).filter(t => t.assignee_id && t.est_hours > 0);
    const totalHours = assignedTasks.reduce((s,t)=>s+(t.est_hours||0),0);

    // Check if linked deal is Closed Won — pay impact
    let dealName = null, isClosedWon = false;
    if (proj.deal_id) {
      const { data: deal } = await supabase.from('deals')
        .select('name,stage,invoice_status').eq('id', proj.deal_id).single();
      dealName = deal?.name;
      isClosedWon = deal?.stage === 'Closed Won';
    }

    const hasPayImpact = isClosedWon && assignedTasks.length > 0;

    // If there's pay impact and not forced — return warning for frontend to show
    if (hasPayImpact && !force) {
      return res.status(409).json({
        warning: true,
        projectName: proj.name,
        dealName,
        taskCount: (tasks||[]).length,
        assignedTaskCount: assignedTasks.length,
        totalHours,
        message: `"${proj.name}" has ${assignedTasks.length} assigned task${assignedTasks.length!==1?'s':''} totalling ${totalHours}h on a Closed Won deal. Deleting this project will remove those hours from production pool calculations and affect pay history.`
      });
    }

    // Warn (not block) for tasks with no pay impact — also needs force
    if ((tasks||[]).length > 0 && !force) {
      return res.status(409).json({
        warning: true,
        projectName: proj.name,
        dealName,
        taskCount: (tasks||[]).length,
        assignedTaskCount: assignedTasks.length,
        totalHours,
        message: `"${proj.name}" has ${(tasks||[]).length} task${(tasks||[]).length!==1?'s':''} that will be permanently deleted.`
      });
    }

    // Proceed with deletion — cascade manually for clarity
    await auditLog(req.user, 'DELETE_PROJECT', 'projects', req.params.id, {
      name: proj.name, taskCount: (tasks||[]).length, assignedTaskCount: assignedTasks.length, totalHours
    });
    // Delete in order (FK constraints)
    const taskIds = (tasks||[]).map(t=>t.id);
    if (taskIds.length) {
      await supabase.from('task_deliverables').delete().in('task_id', taskIds);
      await supabase.from('task_comments').delete().in('task_id', taskIds);
      await supabase.from('tasks').delete().eq('project_id', req.params.id);
    }
    await supabase.from('deliverables').delete().eq('project_id', req.params.id);
    await supabase.from('expenses').delete().eq('project_id', req.params.id);
    const { error } = await supabase.from('projects').delete().eq('id', req.params.id);
    if (error) throw error;
    res.json({ ok: true, deleted: { tasks: taskIds.length } });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.post('/api/projects', requireAuth, async (req, res) => {
  // Admin, Class A, and VA can create projects
  if (!['admin','class_a','va'].includes(req.user.role)) {
    return res.status(403).json({ error: 'Creating projects requires Admin, Class A, or VA access.' });
  }
  try {
    const { name, dealId, client, startDate, endDate, status, publishesContent, editHoursBudget } = req.body;
    const row = {
      name, deal_id: dealId || null, client: client || '',
      start_date: startDate || null, end_date: endDate || null,
      status: status || 'active', archived: false,
      publishes_content: !!publishesContent,
    };
    if (editHoursBudget !== undefined) {
      const n = parseFloat(editHoursBudget);
      row.edit_hours_budget = (!isNaN(n) && n > 0) ? n : null;
    }
    const { data, error } = await supabase.from('projects').insert(row).select().single();
    if (error) throw error;
    res.status(201).json(mapProject(data));
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.patch('/api/projects/:id', requireAuth, async (req, res) => {
  try {
    const { data: current } = await supabase.from('projects').select('payouts_finalized,name').eq('id', req.params.id).single();

    // Finalized projects are locked — ONLY an admin can explicitly unfinalize (payoutsFinalized: false)
    if (current?.payouts_finalized) {
      const isUnfinalizing = req.body.payoutsFinalized === false;
      const isAdmin = req.user?.role === 'admin';
      if (!isUnfinalizing) {
        return res.status(403).json({ error: `"${current.name}" has finalized payouts — permanently locked.` });
      }
      if (!isAdmin) {
        return res.status(403).json({ error: 'Only admins can override finalized payouts.' });
      }
      // Admin + payoutsFinalized:false → allow through
    }
    const updates = {};
    if (req.body.status            !== undefined) updates.status             = req.body.status;
    if (req.body.archived          !== undefined) updates.archived           = req.body.archived;
    if (req.body.name              !== undefined) updates.name               = req.body.name;
    if (req.body.startDate         !== undefined) updates.start_date         = req.body.startDate;
    if (req.body.endDate           !== undefined) updates.end_date           = req.body.endDate;
    if (req.body.payoutsFinalized  !== undefined) updates.payouts_finalized  = req.body.payoutsFinalized;
    if (req.body.publishesContent  !== undefined) updates.publishes_content  = !!req.body.publishesContent;
    if (req.body.editHoursBudget   !== undefined) {
      const n = parseFloat(req.body.editHoursBudget);
      updates.edit_hours_budget = (!isNaN(n) && n > 0) ? n : null;
    }
    const { data, error } = await supabase.from('projects').update(updates).eq('id', req.params.id).select().single();
    if (error) throw error;
    res.json(mapProject(data));
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ─── TASKS ───────────────────────────────────────────────────────────────────

app.post('/api/tasks', requireAuth, async (req, res) => {
  try {
    const { title, projectId, assigneeId, dueDate, publishDate, priority, status, estHours, tag, publishable, notes, deliverableId, parentId } = req.body;
    // Enforce one level only — a subtask cannot itself be a parent
    if (parentId) {
      const { data: parent } = await supabase.from('tasks').select('parent_id').eq('id', parentId).single();
      if (parent?.parent_id) {
        return res.status(400).json({ error: 'Subtasks cannot have subtasks — only one level allowed.' });
      }
    }
    const { data, error } = await supabase.from('tasks').insert({
      title, project_id: projectId, assignee_id: assigneeId || null,
      due_date: dueDate || null,
      publish_date: publishDate || null,
      priority: priority || 'med',
      status: status || 'todo', est_hours: estHours || 0,
      tag: tag || null,
      publishable: !!publishable,
      notes: notes || null,
      parent_id: parentId || null,
    }).select().single();
    if (error) throw error;

    // Optionally link to a deliverable on create
    if (deliverableId) {
      await supabase.from('task_deliverables').insert({
        task_id: data.id, deliverable_id: deliverableId,
      });
      await _recomputeDeliverableStatus(deliverableId);
    }

    res.status(201).json(mapTask(data));
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.patch('/api/tasks/:id', requireAuth, async (req, res) => {
  try {
    // Lock on a finalized project: estHours/status/title stay permanently locked
    // (they feed payout math / structure). DATE fields (dueDate, publishDate) remain
    // editable by admins — a task's due date is the work-date that drives tax
    // apportionment, and rolled-over work paid out early sometimes needs its date
    // corrected to when the work actually happened. Such a date change is allowed
    // but AUDITED, since it shifts state apportionment.
    let _finalizedDateEdit = null;
    if (req.body.estHours !== undefined || req.body.status !== undefined || req.body.title !== undefined) {
      const { data: task } = await supabase.from('tasks').select('project_id').eq('id', req.params.id).single();
      if (task?.project_id) {
        const { data: proj } = await supabase.from('projects').select('payouts_finalized').eq('id', task.project_id).single();
        if (proj?.payouts_finalized) {
          return res.status(403).json({ error: 'Task is permanently locked — project payouts have been finalized.' });
        }
      }
    }
    // Detect a date change on a finalized project (admin-only) for audit.
    if ((req.body.dueDate !== undefined || req.body.publishDate !== undefined) && req.user.role === 'admin') {
      const { data: task } = await supabase.from('tasks').select('project_id,due_date,publish_date').eq('id', req.params.id).single();
      if (task?.project_id) {
        const { data: proj } = await supabase.from('projects').select('payouts_finalized,name').eq('id', task.project_id).single();
        if (proj?.payouts_finalized) {
          _finalizedDateEdit = { projectName: proj.name,
            dueFrom: task.due_date, dueTo: req.body.dueDate,
            pubFrom: task.publish_date, pubTo: req.body.publishDate };
        }
      }
    }
    const updates = {};
    if (req.body.title       !== undefined) updates.title        = req.body.title;
    if (req.body.projectId   !== undefined) updates.project_id   = req.body.projectId;
    if (req.body.assigneeId  !== undefined) updates.assignee_id  = req.body.assigneeId;
    if (req.body.dueDate     !== undefined) updates.due_date     = req.body.dueDate;
    if (req.body.publishDate !== undefined) updates.publish_date = req.body.publishDate || null;
    if (req.body.priority    !== undefined) updates.priority     = req.body.priority;
    if (req.body.status      !== undefined) updates.status       = req.body.status;
    if (req.body.estHours    !== undefined) updates.est_hours    = req.body.estHours;
    if (req.body.tag         !== undefined) updates.tag          = req.body.tag || null;
    if (req.body.publishable !== undefined) updates.publishable  = !!req.body.publishable;
    if (req.body.notes       !== undefined) updates.notes        = req.body.notes || null;
    const { data, error } = await supabase.from('tasks').update(updates).eq('id', req.params.id).select().single();
    if (error) throw error;

    // Audit a date change on a finalized project (affects tax apportionment).
    if (_finalizedDateEdit) {
      const changes = {};
      if (req.body.dueDate !== undefined && _finalizedDateEdit.dueFrom !== req.body.dueDate)
        changes.due_date = { from: _finalizedDateEdit.dueFrom, to: req.body.dueDate };
      if (req.body.publishDate !== undefined && _finalizedDateEdit.pubFrom !== (req.body.publishDate||null))
        changes.publish_date = { from: _finalizedDateEdit.pubFrom, to: req.body.publishDate||null };
      if (Object.keys(changes).length)
        await auditLog(req.user, 'EDIT_FINALIZED_TASK_DATE', 'tasks', req.params.id,
          { project: _finalizedDateEdit.projectName, changes });
    }

    // If status changed, recompute any linked deliverables
    if (req.body.status !== undefined) {
      const { data: links } = await supabase.from('task_deliverables').select('deliverable_id').eq('task_id', req.params.id);
      for (const l of links || []) {
        // eslint-disable-next-line no-await-in-loop
        await _recomputeDeliverableStatus(l.deliverable_id);
      }
    }

    res.json(mapTask(data));
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.delete('/api/tasks/:id', requireAuth, requireCanDelete, async (req, res) => {
  try {
    const { error } = await supabase.from('tasks').delete().eq('id', req.params.id);
    if (error) throw error;
    res.json({ ok: true });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ─── EXPENSES ────────────────────────────────────────────────────────────────

app.post('/api/expenses', requireAuth, async (req, res) => {
  try {
    const { description, amount, projectId, category, date, submittedBy, paymentType, receiptUrl, deductiblePct } = req.body;
    if (projectId) {
      const { data: proj } = await supabase.from('projects').select('status,name,payouts_finalized').eq('id', projectId).single();
      if (proj?.payouts_finalized) {
        return res.status(403).json({ error: `Project "${proj.name}" payouts are finalized — it is permanently locked.` });
      }
      if (proj?.status === 'complete') {
        return res.status(403).json({ error: `Project "${proj.name}" is complete — expenses are locked.` });
      }
    }
    const { data, error } = await supabase.from('expenses').insert({
      description, amount, project_id: projectId,
      category: category || 'other', date: date || new Date().toISOString().split('T')[0],
      submitted_by: submittedBy || null, payment_type: paymentType || 'company',
      receipt_url: receiptUrl || null, reimbursed: false,
      deductible_pct: (deductiblePct === '' || deductiblePct == null) ? null : Number(deductiblePct),
    }).select().single();
    if (error) throw error;
    res.status(201).json(mapExpense(data));
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.patch('/api/expenses/:id', requireAuth, async (req, res) => {
  try {
    // Admins can always update reimbursed status — payments happen after project finalization
    const bodyKeys = Object.keys(req.body);
    const isReimbursedOnlyUpdate = bodyKeys.length === 1 && req.body.reimbursed !== undefined;
    // Admins may also recategorize a locked expense (category and/or deductible %
    // only) — needed for tax cleanup (e.g. bulk-tagging meals) on finalized projects.
    // Nothing else about a locked expense changes.
    const isCategorizeOnlyUpdate = bodyKeys.length > 0
      && bodyKeys.every(k => k === 'category' || k === 'deductiblePct');
    const lockBypass = req.user.role === 'admin' && (isReimbursedOnlyUpdate || isCategorizeOnlyUpdate);
    if (!lockBypass) {
      if (await isExpenseLocked(req.params.id)) {
        return res.status(403).json({ error: 'Expense is locked — project is complete.' });
      }
    }
    const updates = {};
    const map = {
      description:'description', amount:'amount', projectId:'project_id',
      category:'category', date:'date', submittedBy:'submitted_by',
      paymentType:'payment_type', receiptUrl:'receipt_url', reimbursed:'reimbursed',
      deductiblePct:'deductible_pct',
    };
    Object.keys(map).forEach(k => { if (req.body[k] !== undefined) updates[map[k]] = req.body[k]; });
    // Normalize deductible_pct: '' → null (use category default)
    if (updates.deductible_pct === '' ) updates.deductible_pct = null;
    else if (updates.deductible_pct != null) updates.deductible_pct = Number(updates.deductible_pct);
    const { data, error } = await supabase.from('expenses').update(updates).eq('id', req.params.id).select().single();
    if (error) throw error;
    res.json(mapExpense(data));
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// Batch-flip reimbursement expenses as reimbursed (or not). Used by the payroll
// page so marking a member's reimbursement line paid also clears it on the
// Expenses page. Manager (admin or class_a) — reimbursed status is editable even
// when a project is finalized, since payment happens after finalization.
app.post('/api/expenses/mark-reimbursed', requireAuth, requireManage, async (req, res) => {
  try {
    const { expenseIds, reimbursed } = req.body || {};
    if (!Array.isArray(expenseIds) || !expenseIds.length) return res.status(400).json({ error: 'expenseIds array required' });
    const val = reimbursed !== false; // default true
    const { data, error } = await supabase.from('expenses')
      .update({ reimbursed: val }).in('id', expenseIds).select('id');
    if (error) throw error;
    await auditLog(req.user, val ? 'REIMBURSE_PAID' : 'REIMBURSE_UNMARK', 'expenses', (data || []).map(r => r.id).join(','), { count: (data || []).length });
    res.json({ ok: true, updated: (data || []).length });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.delete('/api/expenses/:id', requireAuth, requireCanDelete, async (req, res) => {
  try {
    if (await isExpenseLocked(req.params.id)) {
      return res.status(403).json({ error: 'Expense is locked — project is complete.' });
    }
    const { error } = await supabase.from('expenses').delete().eq('id', req.params.id);
    if (error) throw error;
    res.json({ ok: true });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ─── PAY STATUS ───────────────────────────────────────────────────────────────

app.post('/api/pay-status', requireAuth, requireManage, async (req, res) => {
  try {
    const { projectId, memberId, paid, payKey: explicitKey, psPctSnapshot } = req.body;
    // Accept an explicit pay_key (used for fee/profit-share rows that don't follow projId_memberId)
    // or fall back to projectId_memberId for production rows.
    const payKey = explicitKey || `${projectId}_${memberId}`;
    const row = { pay_key: payKey, paid };
    // If a profit-share snapshot rate was provided, store it. If unmarking paid, clear it.
    if (paid && psPctSnapshot !== undefined && psPctSnapshot !== null) {
      row.ps_pct_snapshot = psPctSnapshot;
    } else if (!paid) {
      row.ps_pct_snapshot = null;
    }
    const { error } = await supabase
      .from('pay_status')
      .upsert(row, { onConflict: 'pay_key' });
    if (error) throw error;
    res.json({ ok: true });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ─── PROFIT SHARE STATUS ──────────────────────────────────────────────────────

app.post('/api/profit-share-status', requireAuth, requireManage, async (req, res) => {
  try {
    const { quarterKey, memberId, paid, psPct, allocationAmount } = req.body;
    const row = { quarter_key: quarterKey, member_id: memberId, paid };
    // Snapshot % and amount when marking paid so historical quarters stay accurate
    if (paid && psPct !== undefined) row.ps_pct = psPct;
    if (paid && allocationAmount !== undefined) row.allocation_amount = allocationAmount;
    // Clear snapshot when unmarking
    if (!paid) { row.ps_pct = null; row.allocation_amount = null; }
    const { data, error } = await supabase
      .from('profit_share_status')
      .upsert(row, { onConflict: 'quarter_key,member_id' })
      .select().single();
    if (error) throw error;
    res.json({ ok: true, data });
  } catch (e) { res.status(500).json({ error: e.message }); }
});


// ─── PAY LOG ──────────────────────────────────────────────────────────────────

app.get('/api/pay-log', requireAuth, async (req, res) => {
  try {
    const { data, error } = await supabase
      .from('pay_log')
      .select('*')
      .order('paid_at', { ascending: false });
    if (error) throw error;
    res.json(data);
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.post('/api/pay-log', requireAuth, requireManage, async (req, res) => {
  try {
    const {
      memberId, memberName, payType, amount,
      projectId, projectName, dealId, dealName, dealValue, dealNet,
      quarterKey, sourceKey, notes, isManual, paidAt,
    } = req.body;

    if (!memberId || !payType || amount === undefined) {
      return res.status(400).json({ error: 'memberId, payType, and amount are required' });
    }

    const { data, error } = await supabase.from('pay_log').insert({
      member_id:       memberId,
      member_name:     memberName || null,
      pay_type:        payType,
      amount:          amount,
      project_id:      projectId || null,
      project_name:    projectName || null,
      deal_id:         dealId || null,
      deal_name:       dealName || null,
      deal_value:      dealValue || null,
      deal_net:        dealNet || null,
      quarter_key:     quarterKey || null,
      source_key:      sourceKey || null,
      notes:           notes || null,
      created_by_id:   req.user.sub,
      created_by_name: req.user.name,
      is_manual:       isManual || false,
      paid_at:         paidAt || new Date().toISOString(),
    }).select().single();

    if (error) throw error;
    await auditLog(req.user, 'PAY_LOG_ENTRY', 'pay_log', data.id, {
      member: memberName, type: payType, amount, isManual: isManual || false
    });
    res.status(201).json(data);
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.delete('/api/pay-log/:id', requireAuth, requireAdmin, async (req, res) => {
  try {
    const { data: entry } = await supabase.from('pay_log').select('*').eq('id', req.params.id).single();
    if (entry && !entry.is_manual) {
      return res.status(403).json({ error: 'Auto-generated pay log entries cannot be deleted. Unmark the payment as paid instead.' });
    }
    await auditLog(req.user, 'DELETE_PAY_LOG', 'pay_log', req.params.id, {
      member: entry?.member_name, amount: entry?.amount
    });
    const { error } = await supabase.from('pay_log').delete().eq('id', req.params.id);
    if (error) throw error;
    res.json({ ok: true });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// Clear all AUTO-GENERATED pay log entries (is_manual = false) so the client can
// regenerate them correctly from paid statuses. Preserves manual entries and
// surplus disbursements (both is_manual = true). Admin + 2FA only — it rewrites
// financial records. Returns how many were removed.
//
// NOTE: As of the Dec 2026 tax-estimator fix, the app no longer calls this. The
// estimator now derives income from the era-aware earnings functions instead of
// pay_log pay_type, so mislabeled historical rows no longer affect any figure and
// there is no need to rewrite records. Kept for manual/future maintenance use.
app.post('/api/pay-log/clear-auto', requireAuth, requireAdmin, requireOwnerMfa, async (req, res) => {
  try {
    const { data, error } = await supabase.from('pay_log').delete().eq('is_manual', false).select('id');
    if (error) throw error;
    await auditLog(req.user, 'REBUILD_PAYLOG_CLEAR', 'pay_log', 'auto', { removed: (data||[]).length });
    res.json({ ok: true, removed: (data||[]).length });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ─── OPS FUND ENDPOINTS ──────────────────────────────────────────────────────

// Manual adjustments (outflows / corrections against the ops fund)
app.get('/api/ops-adjustments', requireAuth, requireManage, async (req, res) => {
  try {
    const { data, error } = await supabase.from('ops_adjustments').select('*').order('entry_date', { ascending: false });
    if (error) throw error;
    res.json(data.map(mapOpsAdjustment));
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.post('/api/ops-adjustments', requireAuth, requireManage, async (req, res) => {
  try {
    const { label, amount, entryDate, category, notes } = req.body;
    if (!label || amount === undefined || amount === null || isNaN(Number(amount))) {
      return res.status(400).json({ error: 'Label and a numeric amount are required.' });
    }
    if (!entryDate) return res.status(400).json({ error: 'Entry date is required.' });
    const { data, error } = await supabase.from('ops_adjustments').insert({
      label, amount: Number(amount), entry_date: entryDate,
      category: category || null, notes: notes || null, created_by: req.user.sub,
    }).select().single();
    if (error) throw error;
    await auditLog(req.user, 'CREATE_OPS_ADJUSTMENT', 'ops_adjustments', data.id, { label, amount: Number(amount) });
    res.json(mapOpsAdjustment(data));
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.delete('/api/ops-adjustments/:id', requireAuth, requireAdmin, async (req, res) => {
  try {
    const { data: entry } = await supabase.from('ops_adjustments').select('*').eq('id', req.params.id).single();
    await auditLog(req.user, 'DELETE_OPS_ADJUSTMENT', 'ops_adjustments', req.params.id, { label: entry?.label, amount: entry?.amount });
    const { error } = await supabase.from('ops_adjustments').delete().eq('id', req.params.id);
    if (error) throw error;
    res.json({ ok: true });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// Surplus disbursements — distribute ops fund to the team as profit share
app.get('/api/ops-disbursements', requireAuth, requireManage, async (req, res) => {
  try {
    const { data, error } = await supabase.from('ops_disbursements').select('*').order('created_at', { ascending: false });
    if (error) throw error;
    res.json(data.map(mapOpsDisbursement));
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.post('/api/ops-disbursements', requireAuth, requireManage, async (req, res) => {
  try {
    const { label, totalAmount, periodMonth, allocations, notes } = req.body;
    if (!label || !totalAmount || isNaN(Number(totalAmount))) {
      return res.status(400).json({ error: 'Label and a numeric total amount are required.' });
    }
    if (!periodMonth) return res.status(400).json({ error: 'Period month is required.' });
    if (!Array.isArray(allocations) || !allocations.length) {
      return res.status(400).json({ error: 'At least one member allocation is required.' });
    }
    const { data, error } = await supabase.from('ops_disbursements').insert({
      label, total_amount: Number(totalAmount), period_month: periodMonth,
      allocations, notes: notes || null, created_by: req.user.sub,
    }).select().single();
    if (error) throw error;
    // Log each member allocation to the pay log so it appears in payment history
    for (const a of allocations) {
      try {
        await supabase.from('pay_log').insert({
          member_id: a.memberId, member_name: a.memberName,
          pay_type: 'ops_disbursement', amount: a.amount,
          notes: `${label} — ${a.pct}% share`,
          is_manual: true, source_key: `opsdisb_${data.id}_${a.memberId}`,
          paid_at: new Date().toISOString(),
        });
      } catch (le) { /* non-critical — pay log entry */ }
    }
    await auditLog(req.user, 'CREATE_OPS_DISBURSEMENT', 'ops_disbursements', data.id, {
      label, total: Number(totalAmount), members: allocations.length
    });
    res.json(mapOpsDisbursement(data));
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.delete('/api/ops-disbursements/:id', requireAuth, requireAdmin, async (req, res) => {
  try {
    const { data: entry } = await supabase.from('ops_disbursements').select('*').eq('id', req.params.id).single();
    // Remove the linked pay log entries
    await supabase.from('pay_log').delete().like('source_key', `opsdisb_${req.params.id}_%`);
    await auditLog(req.user, 'DELETE_OPS_DISBURSEMENT', 'ops_disbursements', req.params.id, { label: entry?.label });
    const { error } = await supabase.from('ops_disbursements').delete().eq('id', req.params.id);
    if (error) throw error;
    res.json({ ok: true });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ═══════════════════════════════════════════════════════════════════════════
// CREATIVE BOARDS
// ═══════════════════════════════════════════════════════════════════════════

// Helper: attach a signed image URL to an item that has a storage_path.
// Signed URLs are time-limited; the frontend refetches a board if they expire.
async function _attachImageUrl(item) {
  // Accepts a raw row (storage_path) or a mapped item (storagePath)
  const path = item.storage_path || item.storagePath;
  if (!path) return item;
  try {
    const { data, error } = await supabase.storage
      .from('board-images')
      .createSignedUrl(path, 60 * 60 * 24); // 24h
    if (error) console.error('[board image] sign failed for', path, error.message);
    item.imageUrl = data ? data.signedUrl : null;
  } catch (e) { console.error('[board image] sign threw', e.message); item.imageUrl = null; }
  return item;
}

// Compute lock state for a board: returns { locked, holder, stale } where a
// stale lock (no heartbeat within the window) is treated as available.
function _lockState(lockRow, forUserId) {
  if (!lockRow) return { locked: false };
  const age = Date.now() - new Date(lockRow.last_heartbeat).getTime();
  const stale = age > BOARD_LOCK_STALE_MS;
  const mine = lockRow.holder_id === forUserId;
  return {
    locked: !stale && !mine,
    stale,
    mine,
    holderId: lockRow.holder_id,
    holderName: lockRow.holder_name,
    lastHeartbeat: lockRow.last_heartbeat,
    ageMs: age,
  };
}

// ── GALLERY: list all boards (lightweight) ──
app.get('/api/boards', requireAuth, async (req, res) => {
  try {
    const { data, error } = await supabase.from('boards')
      .select('*').order('updated_at', { ascending: false });
    if (error) throw error;
    // Attach item counts + lock state in one pass
    const ids = (data || []).map(b => b.id);
    let counts = {}, locks = {};
    if (ids.length) {
      const { data: itemRows } = await supabase.from('board_items')
        .select('board_id').in('board_id', ids);
      (itemRows || []).forEach(r => { counts[r.board_id] = (counts[r.board_id] || 0) + 1; });
      const { data: lockRows } = await supabase.from('board_locks')
        .select('*').in('board_id', ids);
      (lockRows || []).forEach(r => { locks[r.board_id] = r; });
    }
    // Thumbnails: sign the thumbnail image for each board that has one
    const out = [];
    for (const b of (data || [])) {
      const board = mapBoard(b);
      board.itemCount = counts[b.id] || 0;
      board.lock = _lockState(locks[b.id], req.user.sub);
      if (b.thumbnail_item_id) {
        const { data: thumb } = await supabase.from('board_items')
          .select('storage_path').eq('id', b.thumbnail_item_id).maybeSingle();
        if (thumb && thumb.storage_path) {
          try {
            const { data: su } = await supabase.storage.from('board-images')
              .createSignedUrl(thumb.storage_path, 60 * 60 * 24);
            board.thumbnailUrl = su ? su.signedUrl : null;
          } catch (e) { board.thumbnailUrl = null; }
        }
      }
      out.push(board);
    }
    res.json(out);
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ── Create a board ──
app.post('/api/boards', requireAuth, async (req, res) => {
  try {
    const { name, projectId, description, defaultView } = req.body;
    if (!name || !name.trim()) return res.status(400).json({ error: 'Board name is required.' });
    // Denormalize client from the project
    let client = '';
    if (projectId) {
      const { data: proj } = await supabase.from('projects')
        .select('client, deal_id').eq('id', projectId).maybeSingle();
      if (proj) {
        client = proj.client || '';
        if (!client && proj.deal_id) {
          const { data: deal } = await supabase.from('deals').select('client').eq('id', proj.deal_id).maybeSingle();
          client = deal?.client || '';
        }
      }
    }
    const { data, error } = await supabase.from('boards').insert({
      name: name.trim(), project_id: projectId || null, client,
      description: description || null, default_view: defaultView || 'canvas',
      created_by: req.user.sub,
    }).select().single();
    if (error) throw error;
    await auditLog(req.user, 'CREATE_BOARD', 'boards', data.id, { name: data.name });
    res.json(mapBoard(data));
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ── Get one board with all items (and signed image URLs) + lock state ──
app.get('/api/boards/:id', requireAuth, async (req, res) => {
  try {
    const { data: board, error } = await supabase.from('boards')
      .select('*').eq('id', req.params.id).single();
    if (error || !board) return res.status(404).json({ error: 'Board not found.' });
    const { data: items } = await supabase.from('board_items')
      .select('*').eq('board_id', req.params.id).order('z', { ascending: true });
    const mapped = [];
    for (const it of (items || [])) {
      mapped.push(await _attachImageUrl(mapBoardItem(it)));
    }
    const { data: lockRow } = await supabase.from('board_locks')
      .select('*').eq('board_id', req.params.id).maybeSingle();
    res.json({
      board: mapBoard(board),
      items: mapped,
      lock: _lockState(lockRow, req.user.sub),
    });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ── Update board (name, description, viewport, default view, thumbnail, archive) ──
app.patch('/api/boards/:id', requireAuth, async (req, res) => {
  try {
    const u = {};
    const b = req.body;
    if (b.name !== undefined) u.name = b.name;
    if (b.description !== undefined) u.description = b.description;
    if (b.canvasZoom !== undefined) u.canvas_zoom = b.canvasZoom;
    if (b.canvasPanX !== undefined) u.canvas_pan_x = b.canvasPanX;
    if (b.canvasPanY !== undefined) u.canvas_pan_y = b.canvasPanY;
    if (b.defaultView !== undefined) u.default_view = b.defaultView;
    if (b.thumbnailItemId !== undefined) u.thumbnail_item_id = b.thumbnailItemId;
    if (b.archived !== undefined) u.archived = b.archived;
    if (b.projectId !== undefined) {
      u.project_id = b.projectId || null;
      // Re-denormalize client
      if (b.projectId) {
        const { data: proj } = await supabase.from('projects').select('client, deal_id').eq('id', b.projectId).maybeSingle();
        let client = proj?.client || '';
        if (!client && proj?.deal_id) {
          const { data: deal } = await supabase.from('deals').select('client').eq('id', proj.deal_id).maybeSingle();
          client = deal?.client || '';
        }
        u.client = client;
      } else { u.client = ''; }
    }
    if (!Object.keys(u).length) return res.status(400).json({ error: 'Nothing to update.' });
    const { data, error } = await supabase.from('boards').update(u).eq('id', req.params.id).select().single();
    if (error) throw error;
    res.json(mapBoard(data));
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ── Delete a board (cascades items; also purges its storage objects) ──
app.delete('/api/boards/:id', requireAuth, requireAdmin, async (req, res) => {
  try {
    const { data: board } = await supabase.from('boards').select('name').eq('id', req.params.id).maybeSingle();
    // Collect storage paths to remove from the bucket
    const { data: imgs } = await supabase.from('board_items')
      .select('storage_path').eq('board_id', req.params.id).not('storage_path', 'is', null);
    const paths = (imgs || []).map(r => r.storage_path).filter(Boolean);
    if (paths.length) {
      try { await supabase.storage.from('board-images').remove(paths); } catch (e) { /* non-fatal */ }
    }
    await auditLog(req.user, 'DELETE_BOARD', 'boards', req.params.id, { name: board?.name });
    const { error } = await supabase.from('boards').delete().eq('id', req.params.id);
    if (error) throw error;
    res.json({ ok: true });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ── Create a board item ──
app.post('/api/boards/:id/items', requireAuth, async (req, res) => {
  try {
    const b = req.body;
    if (!b.itemType) return res.status(400).json({ error: 'itemType is required.' });
    const row = {
      board_id: req.params.id,
      item_type: b.itemType,
      x: b.x ?? 0, y: b.y ?? 0,
      w: b.w ?? 220, h: b.h ?? 160,
      z: b.z ?? 0, rotation: b.rotation ?? 0,
      seq_order: b.seqOrder ?? null,
      title: b.title || null, body: b.body || null,
      color: b.color || null, url: b.url || null,
      storage_path: b.storagePath || null,
      image_w: b.imageW || null, image_h: b.imageH || null,
      task_id: b.taskId || null,
      meta: b.meta && typeof b.meta === 'object' ? b.meta : {},
      created_by: req.user.sub,
    };
    const { data, error } = await supabase.from('board_items').insert(row).select().single();
    if (error) throw error;
    // Touch the board's updated_at so the gallery re-sorts
    await supabase.from('boards').update({ updated_at: new Date().toISOString() }).eq('id', req.params.id);
    res.json(await _attachImageUrl(mapBoardItem(data)));
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ── Update a board item ──
app.patch('/api/boards/:id/items/:itemId', requireAuth, async (req, res) => {
  try {
    const b = req.body; const u = {};
    const map = {
      x:'x', y:'y', w:'w', h:'h', z:'z', rotation:'rotation', seqOrder:'seq_order',
      title:'title', body:'body', color:'color', url:'url',
      storagePath:'storage_path', imageW:'image_w', imageH:'image_h', taskId:'task_id',
    };
    for (const [k, col] of Object.entries(map)) {
      if (b[k] !== undefined) u[col] = b[k];
    }
    if (b.meta !== undefined && typeof b.meta === 'object') u.meta = b.meta;
    if (!Object.keys(u).length) return res.status(400).json({ error: 'Nothing to update.' });
    const { data, error } = await supabase.from('board_items')
      .update(u).eq('id', req.params.itemId).eq('board_id', req.params.id).select().single();
    if (error) throw error;
    res.json(await _attachImageUrl(mapBoardItem(data)));
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ── Bulk-update item geometry (drag many / reorder sequence) in one call ──
app.patch('/api/boards/:id/items-bulk', requireAuth, async (req, res) => {
  try {
    const updates = Array.isArray(req.body.updates) ? req.body.updates : [];
    if (!updates.length) return res.json({ ok: true, updated: 0 });
    let n = 0;
    for (const up of updates) {
      if (!up.id) continue;
      const u = {};
      ['x','y','w','h','z','rotation'].forEach(k => { if (up[k] !== undefined) u[k] = up[k]; });
      if (up.seqOrder !== undefined) u.seq_order = up.seqOrder;
      if (!Object.keys(u).length) continue;
      const { error } = await supabase.from('board_items')
        .update(u).eq('id', up.id).eq('board_id', req.params.id);
      if (!error) n++;
    }
    res.json({ ok: true, updated: n });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ── Delete a board item (removes its storage object if it's an image) ──
app.delete('/api/boards/:id/items/:itemId', requireAuth, async (req, res) => {
  try {
    const { data: item } = await supabase.from('board_items')
      .select('storage_path').eq('id', req.params.itemId).eq('board_id', req.params.id).maybeSingle();
    if (item && item.storage_path) {
      try { await supabase.storage.from('board-images').remove([item.storage_path]); } catch (e) { /* non-fatal */ }
    }
    const { error } = await supabase.from('board_items')
      .delete().eq('id', req.params.itemId).eq('board_id', req.params.id);
    if (error) throw error;
    res.json({ ok: true });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ── Upload an image to a board (base64 body → Storage → returns signed URL) ──
// The client compresses/resizes before sending; we still enforce a hard ceiling.
app.post('/api/boards/:id/upload', requireAuth, async (req, res) => {
  try {
    const { dataUrl, mime, imageW, imageH } = req.body;
    if (!dataUrl) return res.status(400).json({ error: 'No image data provided.' });
    const m = /^data:([^;]+);base64,(.+)$/.exec(dataUrl);
    if (!m) return res.status(400).json({ error: 'Malformed image data.' });
    const contentType = mime || m[1] || 'image/jpeg';
    const allowed = ['image/jpeg','image/png','image/webp','image/gif'];
    if (!allowed.includes(contentType)) return res.status(400).json({ error: 'Unsupported image type.' });
    const buffer = Buffer.from(m[2], 'base64');
    const MAX = 15 * 1024 * 1024;
    if (buffer.length > MAX) return res.status(413).json({ error: 'Image exceeds 15 MB after compression. Try a smaller image.' });
    const ext = contentType === 'image/png' ? 'png' : contentType === 'image/webp' ? 'webp' : contentType === 'image/gif' ? 'gif' : 'jpg';
    const path = `${req.params.id}/${Date.now()}_${Math.random().toString(36).slice(2,8)}.${ext}`;
    const { error: upErr } = await supabase.storage.from('board-images')
      .upload(path, buffer, { contentType, upsert: false });
    if (upErr) throw upErr;
    const { data: su } = await supabase.storage.from('board-images').createSignedUrl(path, 60 * 60 * 24);
    res.json({ storagePath: path, imageUrl: su ? su.signedUrl : null, imageW: imageW || null, imageH: imageH || null });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ── Refresh signed URLs for a board's images (when they expire mid-session) ──
app.get('/api/boards/:id/image-urls', requireAuth, async (req, res) => {
  try {
    const { data: items } = await supabase.from('board_items')
      .select('id, storage_path').eq('board_id', req.params.id).not('storage_path', 'is', null);
    const out = {};
    for (const it of (items || [])) {
      try {
        const { data: su } = await supabase.storage.from('board-images').createSignedUrl(it.storage_path, 60 * 60 * 24);
        out[it.id] = su ? su.signedUrl : null;
      } catch (e) { out[it.id] = null; }
    }
    res.json(out);
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ═══════════════════════════════════════════════════════════════════════════
// BOARD SHARE LINKS  (view-only public links, opened at /b/<token>)
// ═══════════════════════════════════════════════════════════════════════════
// A share link is an unguessable token tied to one board. Anyone holding it can
// read that board (minus task cards) through /api/public/boards/:token — nothing
// else. Links expire (default 30 days, or never) and can be deleted to revoke.
const _shareCrypto = require('crypto');
const SHARE_MAX_DAYS = 3650;   // "custom" expiry ceiling (10 years)
// Item types a share link may expose. Task cards are deliberately excluded.
const SHARE_ITEM_TYPES = new Set(['note', 'heading', 'text', 'image', 'link', 'swatch', 'frame']);

function mapBoardShare(s) {
  return {
    id: s.id,
    boardId: s.board_id,
    token: s.token,
    expiresAt: s.expires_at || null,
    expired: !!(s.expires_at && new Date(s.expires_at).getTime() <= Date.now()),
    createdBy: s.created_by_name || null,
    createdAt: s.created_at,
    viewCount: s.view_count || 0,
    lastViewedAt: s.last_viewed_at || null,
  };
}

// expiresAt: ISO date string, or null for "never". Returns { value } or { error }.
function _parseShareExpiry(raw) {
  if (raw === null) return { value: null };
  if (raw === undefined) return { value: new Date(Date.now() + 30 * 864e5).toISOString() };
  const t = new Date(raw).getTime();
  if (!Number.isFinite(t)) return { error: 'Expiry must be a date, or null for never.' };
  if (t <= Date.now()) return { error: 'Expiry must be in the future.' };
  if (t > Date.now() + SHARE_MAX_DAYS * 864e5) return { error: 'Expiry can be at most 10 years away — or choose "Never".' };
  return { value: new Date(t).toISOString() };
}

// ── List a board's share links ──
app.get('/api/boards/:id/shares', requireAuth, async (req, res) => {
  try {
    const { data, error } = await supabase.from('board_shares')
      .select('*').eq('board_id', req.params.id).order('created_at', { ascending: false });
    if (error) throw error;
    res.json((data || []).map(mapBoardShare));
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ── Create a share link ──
app.post('/api/boards/:id/shares', requireAuth, async (req, res) => {
  try {
    const { data: board } = await supabase.from('boards').select('id,name').eq('id', req.params.id).maybeSingle();
    if (!board) return res.status(404).json({ error: 'Board not found.' });
    const exp = _parseShareExpiry((req.body || {}).expiresAt);
    if (exp.error) return res.status(400).json({ error: exp.error });
    const token = _shareCrypto.randomBytes(18).toString('base64url');   // 24 chars, 144 bits
    const { data, error } = await supabase.from('board_shares').insert({
      board_id: board.id, token, expires_at: exp.value,
      created_by: req.user.sub, created_by_name: req.user.name || null,
    }).select().single();
    if (error) throw error;
    await auditLog(req.user, 'CREATE_BOARD_SHARE', 'board_shares', data.id, { board: board.name, expiresAt: exp.value });
    res.json(mapBoardShare(data));
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ── Change a link's expiry ──
app.patch('/api/boards/:id/shares/:shareId', requireAuth, async (req, res) => {
  try {
    if (!('expiresAt' in (req.body || {}))) return res.status(400).json({ error: 'Send expiresAt (a date, or null for never).' });
    const exp = _parseShareExpiry(req.body.expiresAt);
    if (exp.error) return res.status(400).json({ error: exp.error });
    const { data, error } = await supabase.from('board_shares').update({ expires_at: exp.value })
      .eq('id', req.params.shareId).eq('board_id', req.params.id).select().maybeSingle();
    if (error) throw error;
    if (!data) return res.status(404).json({ error: 'Share link not found.' });
    await auditLog(req.user, 'UPDATE_BOARD_SHARE', 'board_shares', data.id, { expiresAt: exp.value });
    res.json(mapBoardShare(data));
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ── Delete (revoke) a link — it stops working immediately ──
app.delete('/api/boards/:id/shares/:shareId', requireAuth, async (req, res) => {
  try {
    const { data, error } = await supabase.from('board_shares').delete()
      .eq('id', req.params.shareId).eq('board_id', req.params.id).select().maybeSingle();
    if (error) throw error;
    if (!data) return res.status(404).json({ error: 'Share link not found.' });
    await auditLog(req.user, 'DELETE_BOARD_SHARE', 'board_shares', data.id, {});
    res.json({ ok: true });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ── PUBLIC: read a shared board (no login) ──
const _shareHits = new Map();   // ip → { count, resetAt }
setInterval(() => { const now = Date.now(); _shareHits.forEach((v, k) => { if (now > v.resetAt) _shareHits.delete(k); }); }, 5 * 60 * 1000);

app.get('/api/public/boards/:token', async (req, res) => {
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('X-Robots-Tag', 'noindex, nofollow');
  try {
    const ip = req.headers['x-forwarded-for']?.split(',')[0]?.trim() || req.socket.remoteAddress || 'unknown';
    const now = Date.now();
    let rec = _shareHits.get(ip);
    if (!rec || now > rec.resetAt) rec = { count: 0, resetAt: now + 60 * 1000 };
    rec.count++; _shareHits.set(ip, rec);
    if (rec.count > 60) return res.status(429).json({ error: 'Too many requests — wait a minute and try again.' });

    const token = String(req.params.token || '');
    if (!/^[A-Za-z0-9_-]{16,64}$/.test(token)) return res.status(404).json({ error: 'This link is not valid.' });
    const { data: share } = await supabase.from('board_shares').select('*').eq('token', token).maybeSingle();
    if (!share) return res.status(404).json({ error: 'This link is not valid or has been turned off.' });
    if (share.expires_at && new Date(share.expires_at).getTime() <= now) {
      return res.status(410).json({ error: 'This link has expired. Ask whoever sent it for a new one.' });
    }
    const { data: board } = await supabase.from('boards').select('*').eq('id', share.board_id).maybeSingle();
    if (!board) return res.status(404).json({ error: 'This board no longer exists.' });
    const { data: rows } = await supabase.from('board_items')
      .select('*').eq('board_id', board.id).order('z', { ascending: true });

    const items = [];
    let lastEdit = board.updated_at;
    for (const r of (rows || [])) {
      if (r.updated_at && r.updated_at > lastEdit) lastEdit = r.updated_at;
      if (!SHARE_ITEM_TYPES.has(r.item_type)) continue;
      const it = mapBoardItem(r);
      await _attachImageUrl(it);
      items.push({
        id: it.id, itemType: it.itemType, x: it.x, y: it.y, w: it.w, h: it.h, z: it.z,
        seqOrder: it.seqOrder, title: it.title, body: it.body, color: it.color,
        url: it.url, imageUrl: it.imageUrl || null, imageW: it.imageW, imageH: it.imageH,
        fontSize: (it.meta && it.meta.fontSize) || null, createdAt: it.createdAt,
      });
    }
    // Best-effort view counter
    supabase.from('board_shares').update({ view_count: (share.view_count || 0) + 1, last_viewed_at: new Date().toISOString() })
      .eq('id', share.id).then(() => {}, () => {});

    res.json({
      board: { name: board.name, client: board.client || '', description: board.description || '',
               defaultView: board.default_view || 'canvas', updatedAt: lastEdit },
      items,
      expiresAt: share.expires_at || null,
      fetchedAt: new Date().toISOString(),
    });
  } catch (e) { res.status(500).json({ error: 'Could not load this board right now.' }); }
});

// ═══════════════════════════════════════════════════════════════════════════
// BOARD LOCKS  (soft, self-healing single-editor lock)
// ═══════════════════════════════════════════════════════════════════════════

// Claim the editing lock. Succeeds if no lock, the lock is mine, or the existing
// lock is stale (abandoned). Pass force=true to take over a stale lock explicitly.
app.post('/api/boards/:id/lock', requireAuth, async (req, res) => {
  try {
    const force = !!req.body.force;
    const { data: existing } = await supabase.from('board_locks')
      .select('*').eq('board_id', req.params.id).maybeSingle();
    const st = _lockState(existing, req.user.sub);
    if (existing && st.locked && !st.stale && !force) {
      // Someone else holds a live lock
      return res.status(409).json({
        locked: true, holderId: existing.holder_id, holderName: existing.holder_name,
        lastHeartbeat: existing.last_heartbeat,
      });
    }
    // Acquire or take over
    const { data: me } = await supabase.from('team_members').select('name').eq('id', req.user.sub).maybeSingle();
    const row = {
      board_id: req.params.id,
      holder_id: req.user.sub,
      holder_name: me?.name || 'Someone',
      acquired_at: new Date().toISOString(),
      last_heartbeat: new Date().toISOString(),
    };
    const { error } = await supabase.from('board_locks')
      .upsert(row, { onConflict: 'board_id' });
    if (error) throw error;
    if (existing && existing.holder_id !== req.user.sub) {
      await auditLog(req.user, 'TAKEOVER_BOARD_LOCK', 'boards', req.params.id, { from: existing.holder_name });
    }
    res.json({ ok: true, holderId: req.user.sub, holderName: row.holder_name });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// Heartbeat — keep my lock alive. Returns 409 if someone else took it over.
app.post('/api/boards/:id/heartbeat', requireAuth, async (req, res) => {
  try {
    const { data: existing } = await supabase.from('board_locks')
      .select('*').eq('board_id', req.params.id).maybeSingle();
    if (!existing || existing.holder_id !== req.user.sub) {
      return res.status(409).json({ lost: true, holderName: existing?.holder_name || null });
    }
    await supabase.from('board_locks')
      .update({ last_heartbeat: new Date().toISOString() }).eq('board_id', req.params.id);
    res.json({ ok: true });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// Release my lock (on close / navigate away).
app.post('/api/boards/:id/unlock', requireAuth, async (req, res) => {
  try {
    await supabase.from('board_locks')
      .delete().eq('board_id', req.params.id).eq('holder_id', req.user.sub);
    res.json({ ok: true });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// Beacon unlock — called from beforeunload via navigator.sendBeacon, which cannot
// set an Authorization header, so the JWT is passed in the body. Best-effort; the
// 90s heartbeat-staleness model is the real safety net if this never arrives.
app.post('/api/boards/:id/unlock-beacon', async (req, res) => {
  try {
    const token = req.body && req.body.token;
    if (!token) return res.status(204).end();
    let user;
    try { user = verifyToken(token); } catch (e) { return res.status(204).end(); }
    await supabase.from('board_locks')
      .delete().eq('board_id', req.params.id).eq('holder_id', user.sub);
    res.status(204).end();
  } catch (e) { res.status(204).end(); }
});

// ─── AUDIT LOG ENDPOINT ──────────────────────────────────────────────────────

app.get('/api/audit-log', requireAuth, requireAdmin, async (req, res) => {
  try {
    const { data, error } = await supabase
      .from('audit_log')
      .select('*')
      .order('created_at', { ascending: false })
      .limit(200);
    if (error) throw error;
    res.json(data);
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ─── TEAM MEMBERS ─────────────────────────────────────────────────────────────

app.post('/api/team', requireAuth, requireAdmin, async (req, res) => {
  try {
    const { name, role, profitSharePct, active, color, pin, monthCap, psEffectiveMonth, isOwner, residentState } = req.body;
    if (!pin) return res.status(400).json({ error: 'PIN is required for new members' });
    const pin_hash = await bcrypt.hash(String(pin), 10);
    // Seed the rate history so a new member's profit share only counts from their
    // start month forward (not retroactively across earlier periods).
    const effMonth = psEffectiveMonth ||
      (new Date().getFullYear() + '-' + String(new Date().getMonth()+1).padStart(2,'0'));
    const psHistory = (profitSharePct || 0) > 0
      ? [{ effectiveMonth: effMonth, pct: profitSharePct }]
      : [];
    const { data, error } = await supabase.from('team_members').insert({
      name, role: role || '', profit_share_pct: profitSharePct || 0,
      ps_rate_history: psHistory,
      month_cap: monthCap != null ? parseInt(monthCap) : 180,
      active: active !== false, color: color || '#c9a84c',
      auth_role: 'member', pin_hash, is_owner: !!isOwner, resident_state: residentState || null,
    }).select().single();
    if (error) throw error;
    res.status(201).json(mapTeamMember(data));
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.patch('/api/team/:id', requireAuth, requireAdmin, async (req, res) => {
  try {
    // Prevent admins from demoting themselves
    if (req.params.id === req.user.sub && req.body.authRole && req.body.authRole !== 'admin') {
      return res.status(400).json({ error: "You cannot remove your own admin access" });
    }
    // NOTE: profit share % changes are no longer hard-blocked when paid PS exists.
    // Rates are effective-dated (ps_rate_history) so a change only affects the current
    // month forward; prior periods keep the rate that was in effect then, and already-paid
    // distributions keep their snapshotted rate. See ps_rate_history handling below.
    const updates = {};
    if (req.body.name           !== undefined) updates.name             = req.body.name;
    if (req.body.role           !== undefined) updates.role             = req.body.role;
    if (req.body.monthCap       !== undefined) updates.month_cap        = parseInt(req.body.monthCap)||180;
    if (req.body.active         !== undefined) updates.active           = req.body.active;
    if (req.body.isOwner        !== undefined) updates.is_owner         = !!req.body.isOwner;
    if (req.body.residentState  !== undefined) updates.resident_state   = req.body.residentState || null;
    if (req.body.authRole !== undefined) {
      const validRoles = ['admin','class_a','class_b','va'];
      if (!validRoles.includes(req.body.authRole)) return res.status(400).json({ error: 'Invalid role' });
      updates.auth_role = req.body.authRole;
    }
    if (req.body.pin) updates.pin_hash = await bcrypt.hash(String(req.body.pin), 10);

    const { data: current } = await supabase.from('team_members').select('*').eq('id', req.params.id).single();

    // 2FA only applies to admins in this app. If a member is being changed OUT of
    // the admin role, clear their authenticator so they aren't left stuck at a
    // login code prompt (and so stale secrets don't linger). No-op if already off.
    if (req.body.authRole !== undefined && req.body.authRole !== 'admin'
        && current && current.totp_enabled) {
      updates.totp_enabled = false;
      updates.totp_secret = null;
      updates.totp_verified_at = null;
      await auditLog(req.user, 'CLEAR_2FA_ON_DEMOTE', 'team_members', req.params.id, {
        name: current.name, newRole: req.body.authRole,
      });
    }

    // ── Effective-dated profit share rate change (calendar-locked) ────────────
    // A rate change only ever takes effect from the CURRENT month forward. Closed
    // months (anything before the current month) are locked and never recalculated.
    // We ignore any client-supplied effectiveMonth that points at a past month.
    if (req.body.profitSharePct !== undefined && current) {
      const newPct = req.body.profitSharePct;
      const curMonth = new Date().getFullYear() + '-' + String(new Date().getMonth()+1).padStart(2,'0');
      // Effective month is the current month (a change is always "this period forward").
      // A future effectiveMonth is allowed (scheduling ahead); a past one is clamped to now.
      let effMonth = req.body.psEffectiveMonth || curMonth;
      if (effMonth < curMonth) effMonth = curMonth;
      if (current.profit_share_pct !== newPct || req.body.psEffectiveMonth) {
        updates.profit_share_pct = newPct;
        let history = Array.isArray(current.ps_rate_history) ? [...current.ps_rate_history] : [];
        if (!history.length) {
          // Pre-migration safety: freeze prior periods at the existing scalar rate
          history.push({ effectiveMonth: '2000-01', pct: current.profit_share_pct || 0 });
        }
        // Replace any segment already starting at this effective month, then add the new one.
        history = history.filter(h => h.effectiveMonth !== effMonth);
        history.push({ effectiveMonth: effMonth, pct: newPct });
        history.sort((a,b) => a.effectiveMonth < b.effectiveMonth ? -1 : 1);
        updates.ps_rate_history = history;
        await auditLog(req.user, 'EDIT_TEAM_PS_PCT', 'team_members', req.params.id, {
          name: current.name, from: current.profit_share_pct, to: newPct, effectiveMonth: effMonth
        });
      }
    }
    // Allow direct replacement of the full history (used by the rate-history editor).
    // The editor is the only way to touch closed periods, and it's admin-gated + audited.
    if (req.body.psRateHistory !== undefined && Array.isArray(req.body.psRateHistory)) {
      const hist = req.body.psRateHistory
        .filter(h => h && typeof h.effectiveMonth === 'string' && typeof h.pct === 'number')
        .sort((a,b) => a.effectiveMonth < b.effectiveMonth ? -1 : 1);
      updates.ps_rate_history = hist;
      if (hist.length) updates.profit_share_pct = hist[hist.length-1].pct;
      await auditLog(req.user, 'EDIT_TEAM_PS_HISTORY', 'team_members', req.params.id, {
        name: current?.name, segments: hist.length
      });
    }

    const { data, error } = await supabase.from('team_members').update(updates).eq('id', req.params.id).select().single();
    if (error) throw error;
    res.json(mapTeamMember(data));
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.delete('/api/team/:id', requireAuth, requireAdmin, async (req, res) => {
  // Prevent self-deletion
  if (req.params.id === req.user.sub) return res.status(400).json({ error: "You cannot remove yourself" });
  try {
    const { error } = await supabase.from('team_members').delete().eq('id', req.params.id);
    if (error) throw error;
    res.json({ ok: true });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ─── PENDING EXPENSES (bulk import from Drive) ────────────────────────────────

/**
 * Preview a Drive folder — lists all receipt-eligible files so the UI can show
 * a count before the user confirms processing.
 * Body: { folderUrl: "https://drive.google.com/drive/folders/..." }
 * Returns: { folderId, folderName, files: [{ id, name, mimeType, size }], skipped }
 */
app.post('/api/expenses/bulk-preview', requireAuth, async (req, res) => {
  try {
    const { folderUrl } = req.body || {};
    if (!folderUrl) return res.status(400).json({ error: 'folderUrl is required' });

    const folderId = parseDriveFolderId(folderUrl);
    if (!folderId) return res.status(400).json({ error: 'Could not parse folder ID from URL' });

    const drive = await getDriveClient();

    // Get folder name for UI display
    let folderName = folderId;
    try {
      const meta = await drive.files.get({ fileId: folderId, fields: 'name', supportsAllDrives: true });
      folderName = meta.data.name || folderId;
    } catch (ex) {
      return res.status(404).json({ error: 'Folder not found or service account does not have access' });
    }

    // List files in folder (non-recursive for v1)
    const listResp = await drive.files.list({
      q: `'${folderId}' in parents and trashed=false`,
      fields: 'files(id,name,mimeType,size)',
      pageSize: 200,
      supportsAllDrives: true,
      includeItemsFromAllDrives: true,
    });

    const allFiles = listResp.data.files || [];
    const files = allFiles.filter(f =>
      f.mimeType && (f.mimeType.startsWith('image/') || f.mimeType === 'application/pdf')
    );
    const skipped = allFiles.length - files.length;

    res.json({ folderId, folderName, files, skipped });
  } catch (e) {
    console.error('Bulk preview error:', e);
    res.status(500).json({ error: e.message });
  }
});

/**
 * Process a batch of Drive file IDs — for each: download, AI-extract,
 * create a pending_expenses row.
 * Body: { fileIds: [string], defaultProjectId?: string, submittedBy?: string }
 * Returns: { processed: [{fileId, pendingId, vendor, amount, error?}], failed: [...] }
 */
app.post('/api/expenses/bulk-import', requireAuth, async (req, res) => {
  try {
    const { fileIds, defaultProjectId, submittedBy } = req.body || {};
    if (!Array.isArray(fileIds) || !fileIds.length) {
      return res.status(400).json({ error: 'fileIds array required' });
    }
    if (fileIds.length > 50) {
      return res.status(400).json({ error: 'Maximum 50 files per batch' });
    }

    const drive = await getDriveClient();
    const processed = [];
    const failed = [];

    // Process in series — Vision calls are sequential to avoid rate limiting
    for (const fileId of fileIds) {
      try {
        // Get metadata
        const metaResp = await drive.files.get({
          fileId,
          fields: 'id,name,mimeType,size,webViewLink,createdTime',
          supportsAllDrives: true,
        });
        const meta = metaResp.data;

        // Download file bytes
        const bytesResp = await drive.files.get(
          { fileId, alt: 'media', supportsAllDrives: true },
          { responseType: 'arraybuffer' }
        );
        const base64 = Buffer.from(bytesResp.data).toString('base64');

        // AI-extract
        let extracted = { vendor: null, amount: null, expense_date: null, category: null, notes: null, confidence: 'low' };
        if (process.env.ANTHROPIC_API_KEY) {
          try {
            extracted = await extractReceiptDetails({
              base64,
              mimeType: meta.mimeType,
              emailSubject: meta.name,
              emailBody: '',
            });
          } catch (ex) {
            console.error(`AI extraction failed for ${meta.name}:`, ex.message);
          }
        }

        // Make Drive file shareable so the review link works
        try {
          await drive.permissions.create({
            fileId,
            requestBody: { role: 'reader', type: 'anyone' },
            supportsAllDrives: true,
          });
        } catch (ex) {
          // Non-fatal: link may still work if user has Drive access
        }

        // Create pending row
        const { data, error } = await supabase.from('pending_expenses').insert({
          source: 'drive-bulk',
          sender_email: null,
          sender_name: null,
          subject: meta.name,
          body_snippet: `Imported from Drive${defaultProjectId ? ` · default project pre-set` : ''}`,
          vendor: extracted.vendor,
          amount: extracted.amount,
          expense_date: extracted.expense_date,
          category: extracted.category,
          suggested_notes: extracted.notes,
          ai_confidence: extracted.confidence,
          receipt_url: meta.webViewLink,
          receipt_filename: meta.name,
          status: 'pending',
        }).select().single();
        if (error) throw error;

        processed.push({
          fileId,
          pendingId: data.id,
          filename: meta.name,
          vendor: extracted.vendor,
          amount: extracted.amount,
          confidence: extracted.confidence,
        });
      } catch (ex) {
        console.error(`Bulk import failed for file ${fileId}:`, ex.message);
        failed.push({ fileId, error: ex.message });
      }
    }

    // If defaultProjectId was provided, tag newly created rows (stored in suggested_notes for now;
    // the UI pre-fills the project dropdown with this)
    if (defaultProjectId && processed.length) {
      // We don't have a project_id column on pending_expenses by design (project is assigned at approval).
      // The UI honors defaultProjectId client-side to pre-fill the dropdowns after bulk import.
    }

    await auditLog(req.user, 'BULK_IMPORT_RECEIPTS', 'pending_expenses', null, {
      processed: processed.length, failed: failed.length,
    });

    res.json({ processed, failed, defaultProjectId });
  } catch (e) {
    console.error('Bulk import error:', e);
    res.status(500).json({ error: e.message });
  }
});

// Parse a Drive folder ID from either a full URL or raw ID
function parseDriveFolderId(input) {
  if (!input) return null;
  const trimmed = String(input).trim();
  // Bare ID
  if (/^[a-zA-Z0-9_-]{20,}$/.test(trimmed)) return trimmed;
  // URL forms:
  //   https://drive.google.com/drive/folders/<ID>
  //   https://drive.google.com/drive/folders/<ID>?usp=sharing
  //   https://drive.google.com/drive/u/0/folders/<ID>
  const m = trimmed.match(/\/folders\/([a-zA-Z0-9_-]+)/);
  if (m) return m[1];
  // id= query param fallback
  const q = trimmed.match(/[?&]id=([a-zA-Z0-9_-]+)/);
  if (q) return q[1];
  return null;
}

app.get('/api/pending-expenses', requireAuth, async (req, res) => {
  try {
    const { data, error } = await supabase
      .from('pending_expenses')
      .select('*')
      .eq('status', 'pending')
      .order('created_at', { ascending: false });
    if (error) throw error;
    res.json(data.map(mapPendingExpense));
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.patch('/api/pending-expenses/:id', requireAuth, async (req, res) => {
  try {
    const updates = {};
    if (req.body.vendor         !== undefined) updates.vendor          = req.body.vendor;
    if (req.body.amount         !== undefined) updates.amount          = req.body.amount;
    if (req.body.expenseDate    !== undefined) updates.expense_date    = req.body.expenseDate;
    if (req.body.category       !== undefined) updates.category        = req.body.category;
    if (req.body.suggestedNotes !== undefined) updates.suggested_notes = req.body.suggestedNotes;
    const { data, error } = await supabase
      .from('pending_expenses')
      .update(updates).eq('id', req.params.id).select().single();
    if (error) throw error;
    res.json(mapPendingExpense(data));
  } catch (e) { res.status(500).json({ error: e.message }); }
});

/**
 * Promote a pending expense into the real expenses table.
 * Body: { projectId, submittedBy, paymentType, description?, category?, amount?, date? }
 * The pending row gets marked approved with a reference to the new expense.
 */
app.post('/api/pending-expenses/:id/approve', requireAuth, async (req, res) => {
  try {
    const { data: pending, error: fetchErr } = await supabase
      .from('pending_expenses').select('*').eq('id', req.params.id).single();
    if (fetchErr || !pending) return res.status(404).json({ error: 'Pending expense not found' });
    if (pending.status !== 'pending') return res.status(400).json({ error: 'Already reviewed' });

    const { projectId, submittedBy, paymentType } = req.body;
    if (!projectId || !submittedBy || !paymentType) {
      return res.status(400).json({ error: 'projectId, submittedBy, paymentType required' });
    }
    // Block if project is finalized
    const { data: proj } = await supabase.from('projects').select('name,payouts_finalized').eq('id', projectId).single();
    if (proj?.payouts_finalized) {
      return res.status(403).json({ error: `Project "${proj.name}" is finalized — cannot add expenses.` });
    }

    const description = req.body.description || pending.vendor || pending.subject || 'Receipt';
    const ALLOWED_CATEGORIES = ['software','contractor','assets','advertising','printing','travel','equipment','other'];
    const rawCategory = req.body.category || pending.category || 'other';
    const category = ALLOWED_CATEGORIES.includes(rawCategory) ? rawCategory : 'other';
    const amount      = req.body.amount != null ? req.body.amount : pending.amount;
    const date        = req.body.date        || pending.expense_date || new Date().toISOString().split('T')[0];
    if (amount == null) return res.status(400).json({ error: 'amount is required' });

    const { data: expense, error: insErr } = await supabase.from('expenses').insert({
      description, amount, project_id: projectId, category, date,
      submitted_by: submittedBy, payment_type: paymentType,
      receipt_url: pending.receipt_url, reimbursed: false,
    }).select().single();
    if (insErr) throw insErr;

    await supabase.from('pending_expenses').update({
      status: 'approved',
      reviewed_by: req.user.sub,
      reviewed_at: new Date().toISOString(),
      promoted_expense_id: expense.id,
    }).eq('id', req.params.id);

    await auditLog(req.user, 'APPROVE_PENDING_EXPENSE', 'pending_expenses', req.params.id, {
      expense_id: expense.id, amount, description,
    });

    res.json(mapExpense(expense));
  } catch (e) {
    console.error('Approve error:', e);
    res.status(500).json({ error: e.message });
  }
});

app.post('/api/pending-expenses/:id/reject', requireAuth, async (req, res) => {
  try {
    const { error } = await supabase.from('pending_expenses').update({
      status: 'rejected',
      reviewed_by: req.user.sub,
      reviewed_at: new Date().toISOString(),
      reject_reason: req.body.reason || null,
    }).eq('id', req.params.id);
    if (error) throw error;
    await auditLog(req.user, 'REJECT_PENDING_EXPENSE', 'pending_expenses', req.params.id, { reason: req.body.reason });
    res.json({ ok: true });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ─── DRIVE + AI HELPERS ──────────────────────────────────────────────────────

let _driveClient = null;
let _driveRootFolderId = null;
async function getDriveClient() {
  if (_driveClient) return _driveClient;
  const { google } = require('googleapis');
  if (!process.env.GOOGLE_SERVICE_ACCOUNT_JSON) {
    throw new Error('GOOGLE_SERVICE_ACCOUNT_JSON not set');
  }
  const creds = JSON.parse(process.env.GOOGLE_SERVICE_ACCOUNT_JSON);
  const auth = new google.auth.JWT({
    email: creds.client_email,
    key: creds.private_key,
    scopes: ['https://www.googleapis.com/auth/drive'],
  });
  _driveClient = google.drive({ version: 'v3', auth });
  _driveRootFolderId = process.env.DRIVE_RECEIPTS_ROOT_ID;
  if (!_driveRootFolderId) throw new Error('DRIVE_RECEIPTS_ROOT_ID not set');
  return _driveClient;
}

async function ensureDriveSubfolder(path) {
  const drive = await getDriveClient();
  const parts = path.split('/').filter(Boolean);
  let parentId = _driveRootFolderId;
  for (const part of parts) {
    const q = `'${parentId}' in parents and name='${part}' and mimeType='application/vnd.google-apps.folder' and trashed=false`;
    const list = await drive.files.list({ q, fields: 'files(id,name)' });
    if (list.data.files && list.data.files.length) {
      parentId = list.data.files[0].id;
    } else {
      const created = await drive.files.create({
        requestBody: {
          name: part, mimeType: 'application/vnd.google-apps.folder', parents: [parentId],
        },
        fields: 'id',
      });
      parentId = created.data.id;
    }
  }
  return parentId;
}

async function uploadToDrive({ filename, mimeType, base64, subfolder }) {
  const drive = await getDriveClient();
  const folderId = await ensureDriveSubfolder(subfolder);
  const buffer = Buffer.from(base64, 'base64');
  const { Readable } = require('stream');
  const stream = Readable.from(buffer);
  const { data } = await drive.files.create({
    requestBody: { name: filename, parents: [folderId] },
    media: { mimeType, body: stream },
    fields: 'id,webViewLink',
  });
  // Make link-shareable
  await drive.permissions.create({
    fileId: data.id,
    requestBody: { role: 'reader', type: 'anyone' },
  });
  return { id: data.id, webViewLink: data.webViewLink };
}

async function extractReceiptDetails({ base64, mimeType, emailSubject, emailBody }) {
  const Anthropic = require('@anthropic-ai/sdk');
  const client = new Anthropic.default({ apiKey: process.env.ANTHROPIC_API_KEY });

  const EXPENSE_CATEGORIES = ['software','contractor','assets','advertising','printing','travel','equipment','other'];

  const systemPrompt = `You are an accounting assistant. Extract expense details from a receipt image.
Return ONLY a JSON object with these fields (no markdown, no prose):
{
  "vendor": string or null,
  "amount": number or null (total including tax, in USD),
  "expense_date": string or null (YYYY-MM-DD),
  "category": one of ${JSON.stringify(EXPENSE_CATEGORIES)} or null,
  "notes": short string summarizing what was purchased or null,
  "confidence": "high" | "medium" | "low"
}
If you cannot determine a field, use null. Only use "high" confidence when the amount and vendor are clearly legible.`;

  const content = [];
  if (mimeType === 'application/pdf') {
    content.push({
      type: 'document',
      source: { type: 'base64', media_type: 'application/pdf', data: base64 },
    });
  } else {
    content.push({
      type: 'image',
      source: { type: 'base64', media_type: mimeType, data: base64 },
    });
  }
  content.push({
    type: 'text',
    text: `Email subject: ${emailSubject || '(none)'}\nEmail body excerpt: ${(emailBody || '').substring(0, 500)}\n\nExtract the receipt details.`,
  });

  const resp = await client.messages.create({
    model: 'claude-opus-4-5',
    max_tokens: 500,
    system: systemPrompt,
    messages: [{ role: 'user', content }],
  });

  const text = resp.content.find(c => c.type === 'text')?.text || '{}';
  const clean = text.replace(/```json|```/g, '').trim();
  try {
    const parsed = JSON.parse(clean);
    return {
      vendor:       parsed.vendor || null,
      amount:       typeof parsed.amount === 'number' ? parsed.amount : null,
      expense_date: parsed.expense_date || null,
      category:     parsed.category || null,
      notes:        parsed.notes || null,
      confidence:   parsed.confidence || 'low',
    };
  } catch {
    return { vendor: null, amount: null, expense_date: null, category: null, notes: null, confidence: 'low' };
  }
}

// ─── PAYROLL ──────────────────────────────────────────────────────────────────

/**
 * Return all unpaid line items in a date range, grouped by member.
 * Query: ?from=YYYY-MM-DD&to=YYYY-MM-DD
 *
 * Line items surfaced:
 *   - Production pool allocations (tasks on projects with linked paid deals, grouped by member)
 *   - Special fees (deal buckets with assignedTo)
 *   - Profit share distributions (by month)
 * Only items WITHOUT a matching pay_status entry marked paid are returned.
 */
app.get('/api/payroll/unpaid', requireAuth, requireManage, async (req, res) => {
  try {
    const fromStr = req.query.from;
    const toStr   = req.query.to;
    if (!fromStr || !toStr) return res.status(400).json({ error: 'from and to query params required (YYYY-MM-DD)' });

    // Fetch everything we need
    const [{ data: team }, { data: deals }, { data: projects }, { data: tasks }, { data: payStatus }] = await Promise.all([
      supabase.from('team_members').select('id,name,role,color,profit_share_pct').eq('active', true),
      supabase.from('deals').select('*'),
      supabase.from('projects').select('*'),
      supabase.from('tasks').select('*'),
      supabase.from('pay_status').select('*'),
    ]);

    const paidSet = new Set(payStatus.filter(p => p.paid).map(p => p.pay_key || `${p.project_id}_${p.member_id}`));

    const items = []; // { memberId, memberName, type, label, amount, payKey, projectId?, projectName? }

    // Production pool + special fees per completed+paid project in range
    for (const proj of projects) {
      const deal = deals.find(d => d.id === proj.deal_id);
      if (!deal) continue;
      if (deal.stage !== 'Closed Won' || deal.invoice_status !== 'paid') continue;
      if (proj.status !== 'complete') continue;
      // Only include if project was completed (end_date or close_date) in range
      // Using close_date as the proxy since project lacks a completed_at
      const ref = deal.close_date || proj.end_date;
      if (!ref) continue;
      const refDate = ref.length === 7 ? ref + '-01' : ref;
      if (refDate < fromStr || refDate > toStr) continue;

      const projTasks = tasks.filter(t => t.project_id === proj.id);
      const totalHours = projTasks.reduce((s, t) => s + (t.est_hours || 0), 0);
      const netRev = Number(deal.value || 0) - Number(deal.expenses || 0);
      const pb = (deal.buckets || []).find(b => b.name === 'Production Pool');
      const pool = pb ? netRev * pb.pct / 100 : 0;

      // Production pool — by member hours share
      if (totalHours > 0 && pool > 0) {
        const memberHours = {};
        projTasks.forEach(t => {
          if (!t.assignee_id) return;
          memberHours[t.assignee_id] = (memberHours[t.assignee_id] || 0) + (t.est_hours || 0);
        });
        for (const [mid, hrs] of Object.entries(memberHours)) {
          const payKey = `${proj.id}_${mid}`;
          if (paidSet.has(payKey)) continue;
          const member = team.find(m => m.id === mid);
          if (!member) continue;
          items.push({
            memberId: mid, memberName: member.name,
            type: 'production',
            label: `${proj.name} — production pool (${hrs}h)`,
            projectId: proj.id, projectName: proj.name,
            amount: Math.round(pool * (hrs / totalHours) * 100) / 100,
            payKey,
          });
        }
      }

      // Special fees
      const fees = (deal.buckets || []).filter(b => b.isPersonal && b.assignedTo);
      for (const fee of fees) {
        const amt = netRev * (fee.pct || 0) / 100;
        if (amt <= 0) continue;
        const feeKeyBase = fee.name.replace(/\s/g, '_');
        const payKey = `${proj.id}_fee_${feeKeyBase}_${fee.assignedTo}`;
        if (paidSet.has(payKey)) continue;
        const member = team.find(m => m.id === fee.assignedTo);
        if (!member) continue;
        items.push({
          memberId: fee.assignedTo, memberName: member.name,
          type: 'fee',
          label: `${proj.name} — ${fee.name}`,
          projectId: proj.id, projectName: proj.name,
          amount: Math.round(amt * 100) / 100,
          payKey,
        });
      }
    }

    // Group by member
    const grouped = {};
    for (const it of items) {
      if (!grouped[it.memberId]) grouped[it.memberId] = { memberId: it.memberId, memberName: it.memberName, items: [], total: 0 };
      grouped[it.memberId].items.push(it);
      grouped[it.memberId].total += it.amount;
    }
    Object.values(grouped).forEach(g => { g.total = Math.round(g.total * 100) / 100; });

    res.json({ from: fromStr, to: toStr, members: Object.values(grouped) });
  } catch (e) {
    console.error('Payroll unpaid error:', e);
    res.status(500).json({ error: e.message });
  }
});

/**
 * Batch-mark a list of pay keys as paid and create a pay_log entry for each.
 * Body: { items: [{ memberId, payKey, amount, projectId?, label }] }
 */
app.post('/api/payroll/mark-paid', requireAuth, requireManage, async (req, res) => {
  try {
    const { items } = req.body || {};
    if (!Array.isArray(items) || !items.length) return res.status(400).json({ error: 'items array required' });

    const results = [];
    for (const it of items) {
      if (!it.payKey || !it.memberId || it.amount == null) continue;
      // pay_status upsert
      const parts = it.payKey.split('_');
      const projectId = it.projectId || parts[0];
      await supabase.from('pay_status').upsert({
        pay_key: it.payKey, project_id: projectId, member_id: it.memberId, paid: true,
      }, { onConflict: 'pay_key' });

      // pay_log entry
      const member = it.memberName || '';
      const { data: logRow } = await supabase.from('pay_log').insert({
        member_id: it.memberId, member_name: member,
        pay_type: it.type || 'production',
        amount: it.amount,
        project_id: projectId,
        project_name: it.projectName || null,
        source_key: it.payKey,
        notes: it.label || 'Payroll batch',
        is_manual: false,
        created_by_id: req.user.sub,
        created_by_name: req.user.name,
      }).select().single();

      await auditLog(req.user, 'PAYROLL_MARK_PAID', 'pay_status', it.payKey, {
        amount: it.amount, member_id: it.memberId, project_id: projectId,
      });
      results.push({ payKey: it.payKey, payLogId: logRow?.id });
    }

    res.json({ ok: true, processed: results.length, results });
  } catch (e) {
    console.error('Mark paid error:', e);
    res.status(500).json({ error: e.message });
  }
});

/**
 * Generate per-member docx pay stubs for a list of items.
 * Body: { from, to, members: [{ memberName, items: [{ label, amount, type }], total }] }
 * Returns: { files: [{ memberName, filename, base64 }] }
 */
app.post('/api/payroll/generate-docx', requireAuth, requireManage, async (req, res) => {
  try {
    const { from, to, members } = req.body || {};
    if (!Array.isArray(members) || !members.length) {
      return res.status(400).json({ error: 'members array required' });
    }

    const docx = require('docx');
    const { Document, Packer, Paragraph, TextRun, Table, TableRow, TableCell, HeadingLevel, AlignmentType, BorderStyle, WidthType } = docx;

    const files = [];
    // Table column widths in DXA (twips). Page width ~9360 minus margins ~1440 = ~7920 usable.
    // Cols: Description 55%, Type 15%, Status 12%, Amount 18%
    const COL = { desc: 4356, type: 1188, status: 950, amt: 1426 };
    const totalWidth = COL.desc + COL.type + COL.status + COL.amt;

    for (const mem of members) {
      const headerRow = new TableRow({
        tableHeader: true,
        children: [
          new TableCell({ children: [new Paragraph({ children: [new TextRun({ text: 'Description', bold: true })] })], width: { size: COL.desc, type: WidthType.DXA }, shading: { fill: 'F2F2F2' } }),
          new TableCell({ children: [new Paragraph({ children: [new TextRun({ text: 'Type', bold: true })] })], width: { size: COL.type, type: WidthType.DXA }, shading: { fill: 'F2F2F2' } }),
          new TableCell({ children: [new Paragraph({ children: [new TextRun({ text: 'Status', bold: true })] })], width: { size: COL.status, type: WidthType.DXA }, shading: { fill: 'F2F2F2' } }),
          new TableCell({ children: [new Paragraph({ alignment: AlignmentType.RIGHT, children: [new TextRun({ text: 'Amount', bold: true })] })], width: { size: COL.amt, type: WidthType.DXA }, shading: { fill: 'F2F2F2' } }),
        ],
      });
      const rows = [headerRow];

      for (const it of (mem.items || [])) {
        rows.push(new TableRow({
          children: [
            new TableCell({ children: [new Paragraph(it.label || '')], width: { size: COL.desc, type: WidthType.DXA } }),
            new TableCell({ children: [new Paragraph(it.type || '')], width: { size: COL.type, type: WidthType.DXA } }),
            new TableCell({ children: [new Paragraph(it.paid === false ? 'Unpaid' : it.paid === true ? 'Paid' : '—')], width: { size: COL.status, type: WidthType.DXA } }),
            new TableCell({ children: [new Paragraph({ alignment: AlignmentType.RIGHT, children: [new TextRun(`$${Number(it.amount || 0).toFixed(2)}`)] })], width: { size: COL.amt, type: WidthType.DXA } }),
          ],
        }));
      }

      // Total row — must have same 4 columns as the header
      rows.push(new TableRow({
        children: [
          new TableCell({ children: [new Paragraph({ children: [new TextRun({ text: 'Total', bold: true })] })], width: { size: COL.desc, type: WidthType.DXA }, shading: { fill: 'F9F9F9' } }),
          new TableCell({ children: [new Paragraph('')], width: { size: COL.type, type: WidthType.DXA }, shading: { fill: 'F9F9F9' } }),
          new TableCell({ children: [new Paragraph('')], width: { size: COL.status, type: WidthType.DXA }, shading: { fill: 'F9F9F9' } }),
          new TableCell({ children: [new Paragraph({ alignment: AlignmentType.RIGHT, children: [new TextRun({ text: `$${Number(mem.total || 0).toFixed(2)}`, bold: true })] })], width: { size: COL.amt, type: WidthType.DXA }, shading: { fill: 'F9F9F9' } }),
        ],
      }));

      const doc = new Document({
        sections: [{
          children: [
            new Paragraph({ children: [new TextRun({ text: 'Creative Juice Agency', bold: true, size: 32 })] }),
            new Paragraph({ children: [new TextRun({ text: 'Pay Summary', size: 24 })] }),
            new Paragraph({ children: [new TextRun({ text: ' ' })] }),
            new Paragraph({ children: [new TextRun({ text: `Paid to: ${mem.memberName || ''}`, bold: true })] }),
            new Paragraph({ children: [new TextRun({ text: `Period: ${from || ''} to ${to || ''}` })] }),
            new Paragraph({ children: [new TextRun({ text: `Generated: ${new Date().toLocaleDateString('en-US', { year:'numeric', month:'long', day:'numeric' })}` })] }),
            new Paragraph({ children: [new TextRun({ text: ' ' })] }),
            new Table({
              rows,
              width: { size: totalWidth, type: WidthType.DXA },
              columnWidths: [COL.desc, COL.type, COL.status, COL.amt],
            }),
            new Paragraph({ children: [new TextRun({ text: ' ' })] }),
            new Paragraph({ children: [new TextRun({ text: 'Thank you for your work.', italics: true })] }),
          ],
        }],
      });
      const buffer = await Packer.toBuffer(doc);
      const safe = String(mem.memberName || 'member').replace(/[^A-Za-z0-9_-]/g, '_');
      files.push({
        memberName: mem.memberName,
        filename: `PayStub_${safe}_${from}_to_${to}.docx`,
        base64: buffer.toString('base64'),
      });
    }

    res.json({ files });
  } catch (e) {
    console.error('Payroll docx error:', e);
    res.status(500).json({ error: e.message });
  }
});

// ─── CLIENTS ─────────────────────────────────────────────────────────────────

// Levenshtein distance for fuzzy-match safeguard
function _levenshtein(a, b) {
  if (!a || !b) return Math.max((a||'').length, (b||'').length);
  a = a.toLowerCase(); b = b.toLowerCase();
  const m = a.length, n = b.length;
  const dp = Array.from({length: m+1}, () => new Array(n+1).fill(0));
  for (let i = 0; i <= m; i++) dp[i][0] = i;
  for (let j = 0; j <= n; j++) dp[0][j] = j;
  for (let i = 1; i <= m; i++) {
    for (let j = 1; j <= n; j++) {
      if (a[i-1] === b[j-1]) dp[i][j] = dp[i-1][j-1];
      else dp[i][j] = 1 + Math.min(dp[i-1][j], dp[i][j-1], dp[i-1][j-1]);
    }
  }
  return dp[m][n];
}

app.get('/api/clients', requireAuth, async (req, res) => {
  try {
    const { data, error } = await supabase
      .from('clients')
      .select('*')
      .eq('active', true)
      .order('name');
    if (error) throw error;
    res.json(data.map(mapClient));
  } catch (e) { res.status(500).json({ error: e.message }); }
});

/**
 * Validate a new client name against existing ones.
 * Returns { exact: {id,name}|null, similar: [{id,name,distance}] }
 */
app.post('/api/clients/validate-name', requireAuth, async (req, res) => {
  try {
    const { name } = req.body;
    if (!name || !name.trim()) return res.status(400).json({ error: 'name required' });
    const { data: existing } = await supabase.from('clients').select('id,name').eq('active', true);
    const n = name.trim();
    const exact = existing.find(c => c.name.toLowerCase() === n.toLowerCase());
    if (exact) return res.json({ exact, similar: [] });
    const similar = existing
      .map(c => ({ ...c, distance: _levenshtein(n, c.name) }))
      .filter(c => c.distance > 0 && c.distance <= 2)
      .sort((a, b) => a.distance - b.distance)
      .slice(0, 5);
    res.json({ exact: null, similar });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.post('/api/clients', requireAuth, async (req, res) => {
  try {
    const { name, notes, portalLinks, state } = req.body;
    if (!name || !name.trim()) return res.status(400).json({ error: 'name required' });
    const { data, error } = await supabase.from('clients').insert({
      name: name.trim(), notes: notes || null, active: true,
      portal_links: Array.isArray(portalLinks) ? portalLinks : [],
      state: state ? String(state).toUpperCase() : null,
    }).select().single();
    if (error) {
      if (error.code === '23505') return res.status(409).json({ error: 'Client with this name already exists' });
      throw error;
    }
    await auditLog(req.user, 'CREATE_CLIENT', 'clients', data.id, { name });
    res.status(201).json(mapClient(data));
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.patch('/api/clients/:id', requireAuth, async (req, res) => {
  try {
    const updates = {};
    if (req.body.name         !== undefined) updates.name          = req.body.name;
    if (req.body.notes        !== undefined) updates.notes         = req.body.notes;
    if (req.body.active       !== undefined) updates.active        = req.body.active;
    if (req.body.portalActive !== undefined) updates.portal_active = req.body.portalActive;
    if (req.body.portalLinks  !== undefined) updates.portal_links  = Array.isArray(req.body.portalLinks) ? req.body.portalLinks : [];
    if (req.body.state        !== undefined) updates.state         = req.body.state ? String(req.body.state).toUpperCase() : null;
    if (req.body.pin !== undefined) {
      if (req.body.pin === null || req.body.pin === '') {
        updates.pin_hash = null;
        updates.portal_active = false;
      } else {
        const pinStr = String(req.body.pin);
        if (pinStr.length < 6) return res.status(400).json({ error: 'PIN must be at least 6 digits' });
        updates.pin_hash = await bcrypt.hash(pinStr, 10);
      }
    }
    updates.updated_at = new Date().toISOString();
    const { data, error } = await supabase.from('clients').update(updates).eq('id', req.params.id).select().single();
    if (error) throw error;
    await auditLog(req.user, 'UPDATE_CLIENT', 'clients', req.params.id, { fields: Object.keys(updates) });
    res.json(mapClient(data));
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.delete('/api/clients/:id', requireAuth, requireCanDelete, async (req, res) => {
  try {
    // Soft delete: mark inactive rather than remove
    const { error } = await supabase.from('clients').update({ active: false }).eq('id', req.params.id);
    if (error) throw error;
    await auditLog(req.user, 'DELETE_CLIENT', 'clients', req.params.id, {});
    res.json({ ok: true });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ─── DELIVERABLE TYPES ───────────────────────────────────────────────────────

app.get('/api/deliverable-types', requireAuth, async (req, res) => {
  try {
    const { data, error } = await supabase.from('deliverable_types').select('id,name,project_id,active,publishable,default_assignee_id,default_est_hours,default_tag').eq('active', true).order('name');
    if (error) throw error;
    res.json(data.map(mapDeliverableType));
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.post('/api/deliverable-types', requireAuth, async (req, res) => {
  try {
    const { name, projectId, publishable, defaultAssigneeId, defaultEstHours, defaultTag } = req.body;
    if (!name || !name.trim()) return res.status(400).json({ error: 'name required' });
    const row = {
      name: name.trim(),
      project_id: projectId || null,
      publishable: !!publishable,
      active: true,
      default_assignee_id: defaultAssigneeId || null,
      default_est_hours:   defaultEstHours != null && defaultEstHours !== '' ? parseFloat(defaultEstHours) : null,
      default_tag:         defaultTag || null,
    };
    // Insert then re-fetch separately to avoid schema cache stripping new columns
    const { data: inserted, error: insertError } = await supabase
      .from('deliverable_types').insert(row).select('id').single();
    if (insertError) {
      if (insertError.code === '23505') return res.status(409).json({ error: 'Deliverable type with this name already exists' });
      throw insertError;
    }
    const { data, error: selectError } = await supabase
      .from('deliverable_types').select('*').eq('id', inserted.id).single();
    if (selectError) throw selectError;
    res.status(201).json(mapDeliverableType(data));
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.patch('/api/deliverable-types/:id', requireAuth, async (req, res) => {
  try {
    const updates = {};
    if (req.body.name              !== undefined) updates.name               = req.body.name;
    if (req.body.active            !== undefined) updates.active             = req.body.active;
    if (req.body.publishable       !== undefined) updates.publishable        = !!req.body.publishable;
    if (req.body.defaultAssigneeId !== undefined) updates.default_assignee_id = req.body.defaultAssigneeId || null;
    if (req.body.defaultEstHours   !== undefined) updates.default_est_hours  = req.body.defaultEstHours != null && req.body.defaultEstHours !== '' ? parseFloat(req.body.defaultEstHours) : null;
    if (req.body.defaultTag        !== undefined) updates.default_tag        = req.body.defaultTag || null;
    if (!Object.keys(updates).length) return res.status(400).json({ error: 'No valid fields to update' });

    console.log('[PATCH deliverable-types] id:', req.params.id, 'updates:', JSON.stringify(updates));

    // Step 1: update (don't rely on its return — schema cache may omit new columns)
    const { error: updateError } = await supabase
      .from('deliverable_types')
      .update(updates)
      .eq('id', req.params.id);

    if (updateError) {
      console.error('[PATCH deliverable-types] update error:', updateError);
      throw updateError;
    }

    // Step 2: separate select to get fresh row with all columns
    const { data, error: selectError } = await supabase
      .from('deliverable_types')
      .select('*')
      .eq('id', req.params.id)
      .single();

    if (selectError) throw selectError;
    if (!data) return res.status(404).json({ error: 'Type not found' });

    console.log('[PATCH deliverable-types] fetched after update:', JSON.stringify(data));
    res.json(mapDeliverableType(data));
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.delete('/api/deliverable-types/:id', requireAuth, requireCanDelete, async (req, res) => {
  try {
    // Soft-delete so historical deliverables still reference a name
    const { error } = await supabase.from('deliverable_types').update({ active: false }).eq('id', req.params.id);
    if (error) throw error;
    res.json({ ok: true });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ─── DELIVERABLES ────────────────────────────────────────────────────────────

app.get('/api/deliverables', requireAuth, async (req, res) => {
  try {
    const q = supabase.from('deliverables').select('*').order('sort_order', { ascending: true }).order('created_at');
    const { projectId } = req.query;
    if (projectId) q.eq('project_id', projectId);
    const { data, error } = await q;
    if (error) throw error;
    res.json(data.map(mapDeliverable));
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.post('/api/deliverables', requireAuth, async (req, res) => {
  try {
    const { projectId, typeId, name, description, publishDate, sortOrder } = req.body;
    if (!projectId) return res.status(400).json({ error: 'projectId required' });
    if (!name || !name.trim()) return res.status(400).json({ error: 'name required' });
    // Project lock check
    const { data: proj } = await supabase.from('projects').select('name,payouts_finalized').eq('id', projectId).single();
    if (proj?.payouts_finalized) return res.status(403).json({ error: `Project "${proj.name}" is finalized.` });
    const { data, error } = await supabase.from('deliverables').insert({
      project_id: projectId,
      type_id: typeId || null,
      name: name.trim(),
      description: description || null,
      publish_date: publishDate || null,
      sort_order: sortOrder || 0,
      status: 'planned',
    }).select().single();
    if (error) throw error;
    res.status(201).json(mapDeliverable(data));
  } catch (e) { res.status(500).json({ error: e.message }); }
});

/**
 * Bulk-create deliverables from quota wizard.
 * Body: {
 *   projectId: uuid,
 *   quotas: [ { typeId, quantity, publishDate? } ]
 * }
 * For each quota, creates N rows with auto-generated names like "Sizzle 1", "Sizzle 2"…
 * Auto-numbering picks up from max existing N for that type on that project.
 */
app.post('/api/deliverables/bulk', requireAuth, async (req, res) => {
  try {
    const { projectId, quotas, autoCreateTasks = true } = req.body;
    if (!projectId) return res.status(400).json({ error: 'projectId required' });
    if (!Array.isArray(quotas) || !quotas.length) return res.status(400).json({ error: 'quotas array required' });

    // Project lock check + fetch end_date for task due date defaulting
    const { data: proj } = await supabase.from('projects').select('name,payouts_finalized,publishes_content,end_date').eq('id', projectId).single();
    if (!proj) return res.status(404).json({ error: 'Project not found' });
    if (proj.payouts_finalized) return res.status(403).json({ error: `Project "${proj.name}" is finalized.` });

    // Fetch existing deliverables on this project to find next auto-number per type
    const { data: existing } = await supabase.from('deliverables').select('name,type_id').eq('project_id', projectId);

    // Fetch deliverable types referenced to get names + publishable flag
    const typeIds = quotas.map(q => q.typeId).filter(Boolean);
    const { data: types } = await supabase.from('deliverable_types').select('id,name,project_id,active,publishable,default_assignee_id,default_est_hours,default_tag').in('id', typeIds);
    const typeMap = new Map((types || []).map(t => [t.id, t]));

    const toInsert = [];
    // Keep a parallel array so we can match deliverables back to their source type after insert
    const insertMeta = [];
    for (const q of quotas) {
      const qty = parseInt(q.quantity, 10);
      if (!qty || qty < 1 || qty > 100) continue; // skip invalid
      const type = q.typeId ? typeMap.get(q.typeId) : null;
      const typeName = type ? type.name : 'Deliverable';
      const publishable = type ? type.publishable : false;

      // Find highest existing number for this type name on this project
      // Match pattern: "TypeName N" where N is a number
      const escapedTypeName = typeName.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
      const numRegex = new RegExp(`^${escapedTypeName}\\s+(\\d+)$`, 'i');
      let maxNum = 0;
      (existing || []).filter(d => d.type_id === q.typeId).forEach(d => {
        const m = numRegex.exec(d.name || '');
        if (m) {
          const n = parseInt(m[1], 10);
          if (n > maxNum) maxNum = n;
        }
      });

      // Only set publish_date if project publishes content AND type is publishable
      const usePublishDate = proj.publishes_content && publishable && q.publishDate;

      for (let i = 1; i <= qty; i++) {
        toInsert.push({
          project_id: projectId,
          type_id: q.typeId || null,
          name: `${typeName} ${maxNum + i}`,
          publish_date: usePublishDate ? q.publishDate : null,
          status: 'planned',
          sort_order: maxNum + i,
        });
        insertMeta.push({ publishable, typeName, typeId: q.typeId || null });
      }
    }

    if (!toInsert.length) return res.status(400).json({ error: 'No valid quantities provided' });

    const { data: newDelivs, error } = await supabase.from('deliverables').insert(toInsert).select();
    if (error) throw error;

    // ── Auto-create one task per deliverable and link them ──
    let newTasks = [];
    let missingDefaults = []; // types that have no defaults configured
    if (autoCreateTasks && newDelivs && newDelivs.length) {
      // Check all types have defaults configured — collect warnings
      const usedTypeIds = [...new Set(newDelivs.map((d,idx) => insertMeta[idx]?.typeId).filter(Boolean))];
      usedTypeIds.forEach(tid => {
        const t = typeMap.get(tid);
        if (t && !t.default_tag) {
          missingDefaults.push(t.name);
        }
      });

      const tasksToInsert = newDelivs.map((d, idx) => {
        const meta = insertMeta[idx] || {};
        const typeRec = meta.typeId ? typeMap.get(meta.typeId) : null;
        // Pull from type defaults, fall back to sensible values
        const tag          = typeRec?.default_tag        || (meta.publishable ? 'post-production' : 'production');
        const assigneeId   = typeRec?.default_assignee_id || null;
        const estHours     = typeRec?.default_est_hours   != null ? parseFloat(typeRec.default_est_hours) : 0;
        // Auto-created tasks inherit publishable flag from the deliverable type
        const publishable  = !!(typeRec?.publishable);
        return {
          title:        d.name,
          project_id:   projectId,
          assignee_id:  assigneeId,
          due_date:     proj.end_date || null,
          publish_date: proj.end_date || null,
          priority:     'med',
          status:       'todo',
          est_hours:    estHours,
          tag,
          publishable,
          notes:        null,
        };
      });

      const { data: insertedTasks, error: tErr } = await supabase.from('tasks').insert(tasksToInsert).select();
      if (tErr) {
        console.error('Auto-task creation failed:', tErr.message, tErr);
      } else {
        newTasks = insertedTasks || [];
        const links = newTasks.map((t, idx) => ({
          task_id:        t.id,
          deliverable_id: newDelivs[idx].id,
        }));
        if (links.length) {
          const { error: lErr } = await supabase.from('task_deliverables').insert(links);
          if (lErr) console.error('Auto-link creation failed:', lErr.message, lErr);
        }
      }
    }

    await auditLog(req.user, 'BULK_CREATE_DELIVERABLES', 'deliverables', projectId, {
      count: newDelivs.length, quotas: quotas.map(q => ({ typeId: q.typeId, quantity: q.quantity })),
      autoTasksCreated: newTasks.length,
    });
    res.status(201).json({
      deliverables: newDelivs.map(mapDeliverable),
      tasks: newTasks.map(mapTask),
      links: newTasks.map((t, idx) => ({ taskId: t.id, deliverableId: newDelivs[idx].id })),
      missingDefaults, // type names that had no default_tag set — frontend shows warning
    });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.patch('/api/deliverables/:id', requireAuth, async (req, res) => {
  try {
    const updates = {};
    if (req.body.name        !== undefined) updates.name         = req.body.name;
    if (req.body.description !== undefined) updates.description  = req.body.description;
    if (req.body.typeId      !== undefined) updates.type_id      = req.body.typeId || null;
    if (req.body.publishDate !== undefined) updates.publish_date = req.body.publishDate || null;
    if (req.body.status      !== undefined) updates.status       = req.body.status;
    if (req.body.sortOrder   !== undefined) updates.sort_order   = req.body.sortOrder;
    updates.updated_at = new Date().toISOString();
    const { data, error } = await supabase.from('deliverables').update(updates).eq('id', req.params.id).select().single();
    if (error) throw error;
    res.json(mapDeliverable(data));
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.delete('/api/deliverables/:id', requireAuth, requireCanDelete, async (req, res) => {
  try {
    const { error } = await supabase.from('deliverables').delete().eq('id', req.params.id);
    if (error) throw error;
    res.json({ ok: true });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ─── TASK ↔ DELIVERABLE LINKS ────────────────────────────────────────────────

app.get('/api/task-deliverables', requireAuth, async (req, res) => {
  try {
    const { data, error } = await supabase.from('task_deliverables').select('*');
    if (error) throw error;
    res.json(data.map(r => ({ taskId: r.task_id, deliverableId: r.deliverable_id })));
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.post('/api/tasks/:taskId/deliverables', requireAuth, async (req, res) => {
  try {
    const { deliverableId } = req.body;
    if (!deliverableId) return res.status(400).json({ error: 'deliverableId required' });
    // Upsert — ignore duplicate
    const { error } = await supabase.from('task_deliverables').upsert({
      task_id: req.params.taskId,
      deliverable_id: deliverableId,
    }, { onConflict: 'task_id,deliverable_id' });
    if (error) throw error;
    // Recompute deliverable status
    await _recomputeDeliverableStatus(deliverableId);
    res.json({ ok: true });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.delete('/api/tasks/:taskId/deliverables/:deliverableId', requireAuth, async (req, res) => {
  try {
    const { error } = await supabase.from('task_deliverables').delete()
      .eq('task_id', req.params.taskId).eq('deliverable_id', req.params.deliverableId);
    if (error) throw error;
    await _recomputeDeliverableStatus(req.params.deliverableId);
    res.json({ ok: true });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

/**
 * Recompute a deliverable's status based on linked tasks.
 * Rules:
 *   - 0 tasks linked → planned
 *   - Any task 'progress' or 'review' → in_progress
 *   - All tasks 'done' + no publish_date → published
 *   - All tasks 'done' + publish_date in past → published
 *   - All tasks 'done' + publish_date in future → in_review
 *   - If manually set to 'cancelled', preserve that
 */
async function _recomputeDeliverableStatus(deliverableId) {
  const { data: deliv } = await supabase.from('deliverables').select('*').eq('id', deliverableId).single();
  if (!deliv || deliv.status === 'cancelled') return;
  const { data: links } = await supabase.from('task_deliverables').select('task_id').eq('deliverable_id', deliverableId);
  if (!links || links.length === 0) {
    if (deliv.status !== 'planned') {
      await supabase.from('deliverables').update({ status: 'planned', updated_at: new Date().toISOString() }).eq('id', deliverableId);
    }
    return;
  }
  const ids = links.map(l => l.task_id);
  const { data: tasks } = await supabase.from('tasks').select('id,status,publish_date,due_date,publishable').in('id', ids);

  // "Delivered" means every task is done or in review — review counts because
  // it means work is in client's hands, not waiting on us.
  const allDelivered = tasks.every(t => t.status === 'done' || t.status === 'review');
  const anyProgress  = tasks.some(t => t.status === 'progress');

  let newStatus = deliv.status;
  const today = new Date().toISOString().split('T')[0];

  if (allDelivered) {
    // Use the LATEST task publish date as the authoritative publish date.
    // Task dates are actively maintained; deliverable dates may be stale defaults.
    // If no tasks have a publish date, fall back to due dates, then deliverable's own date.
    const taskPublishDates = tasks.map(t => t.publish_date).filter(Boolean);
    const taskDueDates     = tasks.map(t => t.due_date).filter(Boolean);

    let effectivePublishDate = null;
    if (taskPublishDates.length > 0) {
      // Latest task publish date — if the most recent has passed, work is live
      effectivePublishDate = taskPublishDates.sort().slice(-1)[0];
    } else if (taskDueDates.length > 0) {
      effectivePublishDate = taskDueDates.sort().slice(-1)[0];
    } else {
      effectivePublishDate = deliv.publish_date || null;
    }

    // Update the deliverable's publish_date to match so it stays in sync
    if (effectivePublishDate && effectivePublishDate !== deliv.publish_date) {
      await supabase.from('deliverables')
        .update({ publish_date: effectivePublishDate, updated_at: new Date().toISOString() })
        .eq('id', deliverableId);
    }

    // Published when: no publish date set, OR the effective date has passed
    if (!effectivePublishDate || effectivePublishDate <= today) {
      newStatus = 'published';
    } else {
      newStatus = 'in_review'; // work done, waiting for publish date
    }
  } else if (anyProgress) {
    newStatus = 'in_progress';
  } else if (tasks.some(t => t.status !== 'todo')) {
    newStatus = 'in_progress';
  } else {
    newStatus = 'planned';
  }

  if (newStatus !== deliv.status) {
    await supabase.from('deliverables')
      .update({ status: newStatus, updated_at: new Date().toISOString() })
      .eq('id', deliverableId);
  }
}

// ─── TASK COMMENTS ───────────────────────────────────────────────────────────

app.get('/api/tasks/:taskId/comments', requireAuth, async (req, res) => {
  try {
    const { data, error } = await supabase.from('task_comments')
      .select('*').eq('task_id', req.params.taskId).order('created_at', { ascending: true });
    if (error) throw error;
    res.json(data.map(mapTaskComment));
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.post('/api/tasks/:taskId/comments', requireAuth, async (req, res) => {
  try {
    const { body } = req.body;
    if (!body || !body.trim()) return res.status(400).json({ error: 'body required' });
    const { data, error } = await supabase.from('task_comments').insert({
      task_id: req.params.taskId,
      author_id: req.user.sub,
      author_name: req.user.name || 'Team',
      body: body.trim(),
    }).select().single();
    if (error) throw error;
    res.status(201).json(mapTaskComment(data));
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.patch('/api/comments/:id', requireAuth, async (req, res) => {
  try {
    const { data: existing } = await supabase.from('task_comments').select('author_id').eq('id', req.params.id).single();
    if (!existing) return res.status(404).json({ error: 'Comment not found' });
    if (existing.author_id !== req.user.sub && req.user.role !== 'admin') {
      return res.status(403).json({ error: 'Can only edit your own comments' });
    }
    const { body } = req.body;
    if (!body || !body.trim()) return res.status(400).json({ error: 'body required' });
    const { data, error } = await supabase.from('task_comments').update({
      body: body.trim(),
      edited_at: new Date().toISOString(),
    }).eq('id', req.params.id).select().single();
    if (error) throw error;
    res.json(mapTaskComment(data));
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.delete('/api/comments/:id', requireAuth, async (req, res) => {
  try {
    const { data: existing } = await supabase.from('task_comments').select('author_id').eq('id', req.params.id).single();
    if (!existing) return res.status(404).json({ error: 'Comment not found' });
    if (existing.author_id !== req.user.sub && req.user.role !== 'admin') {
      return res.status(403).json({ error: 'Can only delete your own comments' });
    }
    const { error } = await supabase.from('task_comments').delete().eq('id', req.params.id);
    if (error) throw error;
    res.json({ ok: true });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ─── CLIENT PORTAL ───────────────────────────────────────────────────────────

const PORTAL_JWT_SECRET = process.env.JWT_SECRET; // reuse same secret
const PORTAL_TOKEN_TTL = '7d';

// Rate limit: 5 failed attempts per IP per 15 min for portal login
const portalLoginAttempts = new Map();
function portalLoginRateLimit(req, res, next) {
  const ip = req.headers['x-forwarded-for'] || req.socket.remoteAddress || 'unknown';
  const now = Date.now();
  const entry = portalLoginAttempts.get(ip) || { count: 0, reset: now + 15*60*1000 };
  if (now > entry.reset) { entry.count = 0; entry.reset = now + 15*60*1000; }
  if (entry.count >= 5) {
    return res.status(429).json({ error: 'Too many attempts. Try again in 15 minutes.' });
  }
  entry.count++;
  portalLoginAttempts.set(ip, entry);
  next();
}

app.post('/api/portal/login', portalLoginRateLimit, async (req, res) => {
  try {
    const { pin } = req.body;
    if (!pin || String(pin).length < 6) return res.status(400).json({ error: 'PIN required (6+ digits)' });
    const pinStr = String(pin);

    // Find client with matching PIN — must check all active clients with portal enabled
    const { data: candidates } = await supabase.from('clients')
      .select('id,name,pin_hash,portal_active,active').eq('portal_active', true).eq('active', true);

    let matchedClient = null;
    for (const c of candidates || []) {
      if (!c.pin_hash) continue;
      // eslint-disable-next-line no-await-in-loop
      const ok = await bcrypt.compare(pinStr, c.pin_hash);
      if (ok) { matchedClient = c; break; }
    }
    if (!matchedClient) return res.status(401).json({ error: 'Invalid PIN' });

    const token = jwt.sign({
      scope: 'portal',
      clientId: matchedClient.id,
      clientName: matchedClient.name,
    }, PORTAL_JWT_SECRET, { expiresIn: PORTAL_TOKEN_TTL });

    res.json({ token, client: { id: matchedClient.id, name: matchedClient.name } });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// Middleware: verify portal token
function requirePortalAuth(req, res, next) {
  const auth = req.headers.authorization || '';
  const token = auth.startsWith('Bearer ') ? auth.slice(7) : null;
  if (!token) return res.status(401).json({ error: 'Not authenticated' });
  try {
    const payload = jwt.verify(token, PORTAL_JWT_SECRET);
    if (payload.scope !== 'portal') return res.status(403).json({ error: 'Invalid token scope' });
    req.portalClient = payload;
    next();
  } catch (e) { return res.status(401).json({ error: 'Invalid token' }); }
}

/**
 * Get all data this client is allowed to see.
 * Returns: projects (stripped), deliverables, task_deliverables, tasks (minimal), deliverable_types
 * Explicitly excludes: assignees, hours, amounts, comments, expenses, audit, team, deals, pay info.
 */
app.get('/api/portal/data', requirePortalAuth, async (req, res) => {
  try {
    const clientId = req.portalClient.clientId;

    // Fetch the full client record to get portal_links
    const { data: clientRow } = await supabase.from('clients').select('id,name,portal_links').eq('id', clientId).single();
    const portalLinks = Array.isArray(clientRow?.portal_links) ? clientRow.portal_links : [];

    // Find all deals for this client → then projects for those deals
    const { data: deals } = await supabase.from('deals').select('id,name').eq('client_id', clientId);
    const dealIds = (deals || []).map(d => d.id);
    if (!dealIds.length) {
      return res.json({ client: { id: clientId, name: req.portalClient.clientName, portalLinks }, projects: [], deliverables: [], deliverableTypes: [] });
    }

    const { data: projects } = await supabase.from('projects').select('id,name,start_date,end_date,status,deal_id,publishes_content,edit_hours_budget')
      .in('deal_id', dealIds).eq('archived', false);
    const projectIds = (projects || []).map(p => p.id);

    const [ { data: deliverables }, { data: dTypes } ] = await Promise.all([
      projectIds.length ? supabase.from('deliverables').select('*').in('project_id', projectIds) : Promise.resolve({ data: [] }),
      supabase.from('deliverable_types').select('id,name,project_id,publishable').eq('active', true),
    ]);

    // Fetch tasks and links, but strip admin-tagged tasks from what the client sees
    let tLinks = [], tRows = [], allTasksForBudget = [];
    if (projectIds.length) {
      const [linksResp, tasksResp] = await Promise.all([
        supabase.from('task_deliverables').select('task_id,deliverable_id'),
        supabase.from('tasks').select('id,title,status,due_date,publish_date,project_id,tag,publishable,est_hours,updated_at,created_at').in('project_id', projectIds),
      ]);
      if (tasksResp.error) console.error('[portal/data] tasks error:', tasksResp.error);
      if (linksResp.error) console.error('[portal/data] links error:', linksResp.error);
      allTasksForBudget = tasksResp.data || [];
      // Strip admin-tagged tasks from client view — clients don't need to see internal admin work
      tRows = allTasksForBudget.filter(t => t.tag !== 'admin');
      const taskIdSet = new Set(tRows.map(t => t.id));
      tLinks = (linksResp.data || []).filter(l => taskIdSet.has(l.task_id));
    }

    // Compute edit hours used per project (sum of est_hours on post-production tasks)
    const hoursUsedByProject = {};
    allTasksForBudget.forEach(t => {
      if (t.tag !== 'post-production') return;
      const h = parseFloat(t.est_hours) || 0;
      hoursUsedByProject[t.project_id] = (hoursUsedByProject[t.project_id] || 0) + h;
    });

    res.json({
      client: { id: clientId, name: req.portalClient.clientName, portalLinks },
      projects: (projects || []).map(p => ({
        id: p.id, name: p.name,
        startDate: p.start_date, endDate: p.end_date,
        status: p.status,
        publishesContent: p.publishes_content || false,
        editHoursBudget: p.edit_hours_budget != null ? parseFloat(p.edit_hours_budget) : null,
        editHoursUsed: hoursUsedByProject[p.id] || 0,
      })),
      deliverables: (deliverables || []).map(mapDeliverable),
      deliverableTypes: (dTypes || []).filter(t => t.project_id === null || projectIds.includes(t.project_id))
        .map(t => ({ id: t.id, name: t.name, projectId: t.project_id, publishable: t.publishable || false })),
      taskDeliverables: tLinks.map(l => ({ taskId: l.task_id, deliverableId: l.deliverable_id })),
      // Stripped task info — NO assignee, hours, pay, notes. Tag used client-side to filter admin.
      tasks: tRows.map(t => ({
        id: t.id, title: t.title, status: t.status,
        due: t.due_date, publishDate: t.publish_date, projectId: t.project_id,
        tag: t.tag,
        publishable: !!t.publishable,
        estHours: parseFloat(t.est_hours) || 0,
        updatedAt: t.updated_at || t.created_at || null,
      })),
    });
  } catch (e) { res.status(500).json({ error: e.message }); }
});



function mapOpsAdjustment(a) {
  return {
    id: a.id,
    label: a.label,
    amount: Number(a.amount),
    entryDate: a.entry_date,
    category: a.category || null,
    notes: a.notes || null,
    createdBy: a.created_by || null,
    createdAt: a.created_at,
  };
}

function mapOpsDisbursement(d) {
  return {
    id: d.id,
    label: d.label,
    totalAmount: Number(d.total_amount),
    periodMonth: d.period_month,
    allocations: Array.isArray(d.allocations) ? d.allocations : [],
    notes: d.notes || null,
    createdBy: d.created_by || null,
    createdAt: d.created_at,
  };
}

function mapBoard(b) {
  return {
    id: b.id,
    name: b.name,
    projectId: b.project_id || null,
    client: b.client || '',
    description: b.description || null,
    canvasZoom: b.canvas_zoom != null ? Number(b.canvas_zoom) : 1,
    canvasPanX: b.canvas_pan_x != null ? Number(b.canvas_pan_x) : 0,
    canvasPanY: b.canvas_pan_y != null ? Number(b.canvas_pan_y) : 0,
    defaultView: b.default_view || 'canvas',
    thumbnailItemId: b.thumbnail_item_id || null,
    archived: !!b.archived,
    createdBy: b.created_by || null,
    createdAt: b.created_at,
    updatedAt: b.updated_at,
  };
}

function mapBoardItem(it) {
  return {
    id: it.id,
    boardId: it.board_id,
    itemType: it.item_type,
    x: Number(it.x), y: Number(it.y),
    w: Number(it.w), h: Number(it.h),
    z: it.z || 0,
    rotation: Number(it.rotation || 0),
    seqOrder: it.seq_order,
    title: it.title || null,
    body: it.body || null,
    color: it.color || null,
    url: it.url || null,
    storagePath: it.storage_path || null,
    imageW: it.image_w || null,
    imageH: it.image_h || null,
    taskId: it.task_id || null,
    meta: it.meta && typeof it.meta === 'object' ? it.meta : {},
    createdBy: it.created_by || null,
    createdAt: it.created_at,
    updatedAt: it.updated_at,
    // imageUrl is attached by the endpoint (signed URL) when storage_path is set
  };
}

// How long (ms) a board lock may go without a heartbeat before it's considered
// abandoned and another user may take it over.
const BOARD_LOCK_STALE_MS = 90 * 1000;

function mapTeamMember(m) {
  return {
    id:             m.id,
    name:           m.name,
    role:           m.role,
    color:          m.color,
    profitSharePct: m.profit_share_pct,
    psRateHistory:  Array.isArray(m.ps_rate_history) ? m.ps_rate_history : [],
    monthCap:       m.month_cap != null ? m.month_cap : 180,
    active:         m.active,
    authRole:       m.auth_role,
    totpEnabled:    !!m.totp_enabled,
    isOwner:        !!m.is_owner,
    residentState:  m.resident_state || null,
  };
}

function mapWorkDay(w) {
  return {
    id:       w.id,
    memberId: w.member_id,
    date:     w.work_date,
    state:    w.state,
    worked:   w.worked === true,     // did this day count as actually worked (tax apportionment)
    note:     w.note || null,
  };
}

function mapDeal(d) {
  return {
    id:            d.id,
    name:          d.name,
    client:        d.client,
    clientId:      d.client_id || null,
    value:         d.value,
    expenses:      0,
    stage:         d.stage,
    owner:         d.owner,
    closeDate:     d.close_date,
    invoiceStatus: d.invoice_status || 'none',
    buckets:       d.buckets || [],
    prob:          d.prob || 0,
    isRetainer:    !!d.is_retainer,
    clientState:      d.client_state || null,
    clientStateSplit: d.client_state_split || null,
  };
}

function mapProject(p) {
  return {
    id:               p.id,
    name:             p.name,
    dealId:           p.deal_id,
    client:           p.client,
    startDate:        p.start_date,
    endDate:          p.end_date,
    status:           p.status,
    archived:         p.archived || false,
    payoutsFinalized: p.payouts_finalized || false,
    publishesContent: p.publishes_content || false,
    editHoursBudget:  p.edit_hours_budget != null ? parseFloat(p.edit_hours_budget) : null,
  };
}

function mapTask(t) {
  return {
    id:          t.id,
    title:       t.title,
    projectId:   t.project_id,
    assigneeId:  t.assignee_id,
    due:         t.due_date,
    publishDate: t.publish_date || null,
    priority:    t.priority,
    status:      t.status,
    estHours:    t.est_hours || 0,
    tag:         t.tag || null,
    publishable: !!t.publishable,
    notes:       t.notes || null,
    parentId:    t.parent_id || null,
    updatedAt:   t.updated_at || t.created_at || null,
    completedAt: t.completed_at || null,
    createdAt:   t.created_at || null,
  };
}

function mapClient(c) {
  return {
    id:           c.id,
    name:         c.name,
    active:       c.active,
    notes:        c.notes,
    portalActive: c.portal_active || false,
    hasPin:       !!c.pin_hash,
    portalLinks:  Array.isArray(c.portal_links) ? c.portal_links : [],
    state:        c.state || null,   // client-benefit state for partnership tax sourcing
    createdAt:    c.created_at,
  };
}

function mapDeliverableType(t) {
  return {
    id:                t.id,
    name:              t.name,
    projectId:         t.project_id,
    active:            t.active,
    publishable:       t.publishable || false,
    defaultAssigneeId: t.default_assignee_id || null,
    defaultEstHours:   t.default_est_hours != null ? parseFloat(t.default_est_hours) : null,
    defaultTag:        t.default_tag || null,
  };
}

function mapDeliverable(d) {
  return {
    id:          d.id,
    projectId:   d.project_id,
    typeId:      d.type_id,
    name:        d.name,
    description: d.description,
    publishDate: d.publish_date,
    status:      d.status,
    sortOrder:   d.sort_order || 0,
    createdAt:   d.created_at,
    updatedAt:   d.updated_at,
  };
}

function mapTaskComment(c) {
  return {
    id:         c.id,
    taskId:     c.task_id,
    authorId:   c.author_id,
    authorName: c.author_name,
    body:       c.body,
    createdAt:  c.created_at,
    editedAt:   c.edited_at,
  };
}

function mapExpense(e) {
  return {
    id:          e.id,
    description: e.description,
    amount:      e.amount,
    projectId:   e.project_id,
    category:    e.category,
    date:        e.date,
    submittedBy: e.submitted_by,
    paymentType: e.payment_type,
    receiptUrl:  e.receipt_url,
    reimbursed:  e.reimbursed || false,
    deductiblePct: e.deductible_pct != null ? Number(e.deductible_pct) : null,
  };
}

function mapPendingExpense(p) {
  return {
    id:               p.id,
    createdAt:        p.created_at,
    source:           p.source,
    senderEmail:      p.sender_email,
    senderName:       p.sender_name,
    subject:          p.subject,
    bodySnippet:      p.body_snippet,
    vendor:           p.vendor,
    amount:           p.amount,
    expenseDate:      p.expense_date,
    category:         p.category,
    suggestedNotes:   p.suggested_notes,
    aiConfidence:     p.ai_confidence,
    receiptUrl:       p.receipt_url,
    receiptFilename:  p.receipt_filename,
    status:           p.status,
    reviewedBy:       p.reviewed_by,
    reviewedAt:       p.reviewed_at,
    rejectReason:     p.reject_reason,
  };
}

// ─── DEAL ROW BUILDER ─────────────────────────────────────────────────────────

function dealToRow(body, partial = false) {
  const row = {};
  if (!partial || body.name          !== undefined) row.name           = body.name;
  if (!partial || body.client        !== undefined) row.client         = body.client;
  if (!partial || body.clientId      !== undefined) row.client_id      = body.clientId || null;
  if (!partial || body.value         !== undefined) row.value          = body.value;
  if (!partial || body.expenses      !== undefined) row.expenses       = body.expenses || 0;
  if (!partial || body.stage         !== undefined) row.stage          = body.stage;
  if (!partial || body.owner         !== undefined) row.owner          = body.owner;
  if (!partial || body.closeDate     !== undefined) row.close_date     = body.closeDate || null;
  if (!partial || body.invoiceStatus !== undefined) row.invoice_status = body.invoiceStatus || 'none';
  if (!partial || body.buckets       !== undefined) row.buckets        = body.buckets || [];
  if (!partial || body.prob          !== undefined) row.prob           = body.prob || 0;
  // Client-benefit state(s) for market-based sourcing (partnership apportionment).
  // clientState: single 2-letter code where the client receives the benefit.
  // clientStateSplit: optional {CODE: percent} for a client spanning multiple states
  // (must sum to ~100; when present it overrides clientState for sourcing).
  if (!partial || body.clientState      !== undefined) row.client_state       = body.clientState || null;
  if (!partial || body.clientStateSplit !== undefined) row.client_state_split = body.clientStateSplit || null;
  // Auto-flag as retainer if stage is Retainer; otherwise respect explicit value
  if (body.stage === 'Retainer') {
    row.is_retainer = true;
  } else if (!partial || body.isRetainer !== undefined) {
    row.is_retainer = !!body.isRetainer;
  }
  return row;
}

// ─── QUOTES ──────────────────────────────────────────────────────────────────

function mapQuote(q, lineItems = []) {
  return {
    id:          q.id,
    name:        q.name,
    client:      q.client,
    status:      q.status,
    overheadPct: parseFloat(q.overhead_pct) || 20,
    notes:       q.notes || null,
    dealId:      q.deal_id || null,
    createdBy:   q.created_by || null,
    createdAt:   q.created_at,
    updatedAt:   q.updated_at,
    lineItems:   lineItems.map(mapQuoteLineItem),
  };
}

function mapQuoteLineItem(li) {
  return {
    id:                 li.id,
    quoteId:            li.quote_id,
    description:        li.description,
    deliverableTypeId:  li.deliverable_type_id || null,
    quantity:           parseFloat(li.quantity) || 1,
    hoursPerUnit:       parseFloat(li.hours_per_unit) || 0,
    ratePerHour:        parseFloat(li.rate_per_hour) || 70,
    rateLabel:          li.rate_label || 'Production Pool',
    sortOrder:          li.sort_order || 0,
  };
}

// GET all quotes with line items
app.get('/api/quotes', requireAuth, async (req, res) => {
  try {
    const { data: quotes, error: qErr } = await supabase
      .from('quotes').select('*').order('created_at', { ascending: false });
    if (qErr) throw qErr;
    const { data: lines, error: lErr } = await supabase
      .from('quote_line_items').select('*').order('sort_order');
    if (lErr) throw lErr;
    const linesByQuote = {};
    (lines || []).forEach(l => {
      if (!linesByQuote[l.quote_id]) linesByQuote[l.quote_id] = [];
      linesByQuote[l.quote_id].push(l);
    });
    res.json((quotes || []).map(q => mapQuote(q, linesByQuote[q.id] || [])));
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// POST create quote
app.post('/api/quotes', requireAuth, async (req, res) => {
  try {
    const { name, client, status, overheadPct, notes, lineItems } = req.body;
    if (!name?.trim()) return res.status(400).json({ error: 'name required' });
    const { data: q, error: qErr } = await supabase.from('quotes').insert({
      name: name.trim(), client: client || '',
      status: status || 'draft',
      overhead_pct: overheadPct ?? 20,
      notes: notes || null,
      created_by: req.user?.id || null,
    }).select().single();
    if (qErr) throw qErr;
    let savedLines = [];
    if (lineItems?.length) {
      const rows = lineItems.map((li, i) => ({
        quote_id: q.id, description: li.description, quantity: li.quantity || 1,
        hours_per_unit: li.hoursPerUnit || 0, rate_per_hour: li.ratePerHour || 70,
        rate_label: li.rateLabel || 'Production Pool',
        deliverable_type_id: li.deliverableTypeId || null,
        sort_order: i,
      }));
      const { data: lines, error: lErr } = await supabase.from('quote_line_items').insert(rows).select();
      if (lErr) throw lErr;
      savedLines = lines || [];
    }
    res.status(201).json(mapQuote(q, savedLines));
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// PATCH update quote
app.patch('/api/quotes/:id', requireAuth, async (req, res) => {
  try {
    const updates = { updated_at: new Date().toISOString() };
    if (req.body.name        !== undefined) updates.name         = req.body.name;
    if (req.body.client      !== undefined) updates.client       = req.body.client;
    if (req.body.status      !== undefined) updates.status       = req.body.status;
    if (req.body.overheadPct !== undefined) updates.overhead_pct = req.body.overheadPct;
    if (req.body.notes       !== undefined) updates.notes        = req.body.notes || null;
    if (req.body.dealId      !== undefined) updates.deal_id      = req.body.dealId || null;
    const { data: q, error } = await supabase.from('quotes').update(updates).eq('id', req.params.id).select().single();
    if (error) throw error;
    // Replace line items if provided
    if (req.body.lineItems !== undefined) {
      await supabase.from('quote_line_items').delete().eq('quote_id', req.params.id);
      if (req.body.lineItems.length) {
        const rows = req.body.lineItems.map((li, i) => ({
          quote_id: req.params.id, description: li.description,
          quantity: li.quantity || 1, hours_per_unit: li.hoursPerUnit || 0,
          rate_per_hour: li.ratePerHour || 70,
          rate_label: li.rateLabel || 'Production Pool',
          deliverable_type_id: li.deliverableTypeId || null,
          sort_order: i,
        }));
        await supabase.from('quote_line_items').insert(rows);
      }
    }
    const { data: lines } = await supabase.from('quote_line_items').select('*')
      .eq('quote_id', req.params.id).order('sort_order');
    res.json(mapQuote(q, lines || []));
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// DELETE quote
app.delete('/api/quotes/:id', requireAuth, requireCanDelete, async (req, res) => {
  try {
    const { error } = await supabase.from('quotes').delete().eq('id', req.params.id);
    if (error) throw error;
    res.json({ ok: true });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ─── RETAINER CONTRACTS ──────────────────────────────────────────────────────

function mapRetainerContract(c, buckets = []) {
  return {
    id:          c.id,
    name:        c.name,
    client:      c.client,
    startMonth:  c.start_month,
    endMonth:    c.end_month,
    totalValue:  c.total_value != null ? parseFloat(c.total_value) : null,
    notes:       c.notes || null,
    createdAt:   c.created_at,
    buckets:     buckets.map(mapRetainerBucket),
  };
}

function mapRetainerBucket(b) {
  return {
    id:                 b.id,
    contractId:         b.contract_id,
    name:               b.name,
    unit:               b.unit || 'items',
    unitType:           b.unit_type || 'count',
    contractedQty:      b.contracted_qty || 0,
    deliverableTypeId:  b.deliverable_type_id || null,
    taskTag:            b.task_tag || 'post-production',
    manualConsumed:     b.manual_consumed || 0,
    phaseLabel:         b.phase_label || null,
    phaseStartMonth:    b.phase_start_month || null,
    phaseEndMonth:      b.phase_end_month || null,
    sortOrder:          b.sort_order || 0,
    notes:              b.notes || null,
  };
}

// GET all retainer contracts with buckets
app.get('/api/retainer-contracts', requireAuth, async (req, res) => {
  try {
    const { data: contracts, error: cErr } = await supabase
      .from('retainer_contracts').select('*').order('start_month');
    if (cErr) throw cErr;
    const { data: buckets, error: bErr } = await supabase
      .from('retainer_buckets').select('*').order('sort_order');
    if (bErr) throw bErr;
    const bucketsByContract = {};
    (buckets || []).forEach(b => {
      if (!bucketsByContract[b.contract_id]) bucketsByContract[b.contract_id] = [];
      bucketsByContract[b.contract_id].push(b);
    });
    res.json((contracts || []).map(c => mapRetainerContract(c, bucketsByContract[c.id] || [])));
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// POST create retainer contract
app.post('/api/retainer-contracts', requireAuth, async (req, res) => {
  try {
    const { name, client, startMonth, endMonth, totalValue, notes } = req.body;
    if (!name?.trim()) return res.status(400).json({ error: 'name required' });
    const { data: c, error } = await supabase.from('retainer_contracts').insert({
      name: name.trim(), client: client || '',
      start_month: startMonth, end_month: endMonth,
      total_value: totalValue || null,
      notes: notes || null,
    }).select().single();
    if (error) throw error;
    res.status(201).json(mapRetainerContract(c, []));
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// PATCH update retainer contract
app.patch('/api/retainer-contracts/:id', requireAuth, async (req, res) => {
  try {
    const updates = { updated_at: new Date().toISOString() };
    if (req.body.name       !== undefined) updates.name        = req.body.name;
    if (req.body.client     !== undefined) updates.client      = req.body.client;
    if (req.body.startMonth !== undefined) updates.start_month = req.body.startMonth;
    if (req.body.endMonth   !== undefined) updates.end_month   = req.body.endMonth;
    if (req.body.totalValue !== undefined) updates.total_value = req.body.totalValue || null;
    if (req.body.notes      !== undefined) updates.notes       = req.body.notes || null;
    const { data: c, error } = await supabase.from('retainer_contracts').update(updates)
      .eq('id', req.params.id).select().single();
    if (error) throw error;
    const { data: buckets } = await supabase.from('retainer_buckets').select('*')
      .eq('contract_id', req.params.id).order('sort_order');
    res.json(mapRetainerContract(c, buckets || []));
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// DELETE retainer contract (cascades to buckets)
app.delete('/api/retainer-contracts/:id', requireAuth, requireCanDelete, async (req, res) => {
  try {
    const { error } = await supabase.from('retainer_contracts').delete().eq('id', req.params.id);
    if (error) throw error;
    res.json({ ok: true });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// POST create bucket
app.post('/api/retainer-contracts/:contractId/buckets', requireAuth, async (req, res) => {
  try {
    const { name, unit, unitType, contractedQty, deliverableTypeId, manualConsumed,
            phaseLabel, phaseStartMonth, phaseEndMonth, sortOrder, notes } = req.body;
    const { data: b, error } = await supabase.from('retainer_buckets').insert({
      contract_id: req.params.contractId,
      name: name || 'New Bucket', unit: unit || 'items',
      unit_type: unitType || 'count',
      task_tag: req.body.taskTag || 'post-production',
      contracted_qty: contractedQty || 0,
      deliverable_type_id: deliverableTypeId || null,
      manual_consumed: manualConsumed || 0,
      phase_label: phaseLabel || null,
      phase_start_month: phaseStartMonth || null,
      phase_end_month: phaseEndMonth || null,
      sort_order: sortOrder || 0,
      notes: notes || null,
    }).select().single();
    if (error) throw error;
    res.status(201).json(mapRetainerBucket(b));
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// PATCH update bucket
app.patch('/api/retainer-buckets/:id', requireAuth, async (req, res) => {
  try {
    const updates = {};
    ['name','unit','notes','phase_label','phase_start_month','phase_end_month'].forEach(f => {
      const k = f.replace(/_([a-z])/g, (_,c)=>c.toUpperCase());
      if (req.body[k] !== undefined) updates[f] = req.body[k] || null;
    });
    if (req.body.contractedQty      !== undefined) updates.contracted_qty       = req.body.contractedQty;
    if (req.body.unitType           !== undefined) updates.unit_type             = req.body.unitType;
    if (req.body.taskTag            !== undefined) updates.task_tag              = req.body.taskTag || 'post-production';
    if (req.body.deliverableTypeId  !== undefined) updates.deliverable_type_id  = req.body.deliverableTypeId || null;
    if (req.body.manualConsumed     !== undefined) updates.manual_consumed      = req.body.manualConsumed || 0;
    if (req.body.sortOrder          !== undefined) updates.sort_order           = req.body.sortOrder;
    if (req.body.name               !== undefined) updates.name                 = req.body.name;
    if (req.body.unit               !== undefined) updates.unit                 = req.body.unit;
    const { data: b, error } = await supabase.from('retainer_buckets').update(updates)
      .eq('id', req.params.id).select().single();
    if (error) throw error;
    res.json(mapRetainerBucket(b));
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// DELETE bucket
app.delete('/api/retainer-buckets/:id', requireAuth, requireCanDelete, async (req, res) => {
  try {
    const { error } = await supabase.from('retainer_buckets').delete().eq('id', req.params.id);
    if (error) throw error;
    res.json({ ok: true });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ─── PERSONAL OPS LINK ───────────────────────────────────────────────────────
// Lets Kyle's separate Personal Ops app show his CJA tasks, and optionally mark
// them done / move due dates. One-way: this app never calls Personal Ops.
//
// Off unless these Vercel env vars are set:
//   LINK_MEMBER_ID  team member id whose tasks are shared (see /api/team)
//   LINK_READ_KEY   long random string — allows reading that member's tasks
//   LINK_WRITE_KEY  (optional) different long random string — also allows
//                   changing status / due date on that member's tasks
// Requests send the key in an "X-Link-Key" header (server-to-server only).
const crypto = require('crypto');
function _linkKeyMatches(given, expected) {
  if (!given || !expected) return false;
  const a = Buffer.from(String(given)), b = Buffer.from(String(expected));
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}
function _linkAccess(req) {
  const key = req.headers['x-link-key'];
  if (_linkKeyMatches(key, process.env.LINK_WRITE_KEY)) return 'write';
  if (_linkKeyMatches(key, process.env.LINK_READ_KEY)) return 'read';
  return null;
}
function requireLink(level) {
  return (req, res, next) => {
    if (!process.env.LINK_MEMBER_ID || !process.env.LINK_READ_KEY) {
      return res.status(503).json({ error: 'Personal Ops link is not configured on CJA' });
    }
    const access = _linkAccess(req);
    if (!access) return res.status(401).json({ error: 'Invalid link key' });
    if (level === 'write' && access !== 'write') return res.status(403).json({ error: 'This key is read-only' });
    req.linkAccess = access;
    next();
  };
}

// Tasks assigned to the linked member: everything not done, plus anything due
// or created in the last 60 days so recent history shows on the calendar.
app.get('/api/link/tasks', requireLink('read'), async (req, res) => {
  try {
    const memberId = process.env.LINK_MEMBER_ID;
    const since = new Date(Date.now() - 60 * 86400000).toISOString().slice(0, 10);
    const { data: tasks, error } = await supabase.from('tasks')
      .select('id,title,project_id,parent_id,due_date,publish_date,priority,status,est_hours,tag,updated_at,created_at')
      .eq('assignee_id', memberId)
      .or(`status.neq.done,due_date.gte.${since},created_at.gte.${since}`)
      .order('due_date', { ascending: true, nullsFirst: false });
    if (error) throw error;
    const projIds = [...new Set((tasks || []).map(t => t.project_id).filter(Boolean))];
    const parentIds = [...new Set((tasks || []).map(t => t.parent_id).filter(Boolean))];
    let projects = [], parents = [];
    if (projIds.length) {
      const r = await supabase.from('projects').select('id,name,client,status,archived,payouts_finalized').in('id', projIds);
      projects = r.data || [];
    }
    if (parentIds.length) {
      const r = await supabase.from('tasks').select('id,title').in('id', parentIds);
      parents = r.data || [];
    }
    const pMap = new Map(projects.map(p => [p.id, p]));
    const parentMap = new Map(parents.map(p => [p.id, p.title]));
    res.json({
      canEdit: req.linkAccess === 'write',
      tasks: (tasks || []).filter(t => !pMap.get(t.project_id)?.archived).map(t => {
        const p = pMap.get(t.project_id);
        return {
          id: t.id, title: t.title, due: t.due_date, publishDate: t.publish_date,
          priority: t.priority, status: t.status, estHours: Number(t.est_hours) || 0, tag: t.tag || null,
          parentTitle: t.parent_id ? (parentMap.get(t.parent_id) || null) : null,
          projectId: t.project_id, projectName: p?.name || null, client: p?.client || '',
          locked: !!p?.payouts_finalized,
          updatedAt: t.updated_at || t.created_at || null,
        };
      }),
    });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// Change status and/or due date — nothing else. Same lock + deliverable rules
// as editing inside CJA, and every change is written to the audit log.
app.patch('/api/link/tasks/:id', requireLink('write'), async (req, res) => {
  try {
    const memberId = process.env.LINK_MEMBER_ID;
    const VALID_STATUS = ['todo', 'progress', 'review', 'done'];
    const updates = {};
    if (req.body.status !== undefined) {
      if (!VALID_STATUS.includes(req.body.status)) return res.status(400).json({ error: 'Invalid status' });
      updates.status = req.body.status;
    }
    if (req.body.dueDate !== undefined) {
      const d = req.body.dueDate;
      if (d !== null && !/^\d{4}-\d{2}-\d{2}$/.test(String(d))) return res.status(400).json({ error: 'dueDate must be YYYY-MM-DD or null' });
      updates.due_date = d;
    }
    if (!Object.keys(updates).length) return res.status(400).json({ error: 'Only status and dueDate can be changed' });

    const { data: task } = await supabase.from('tasks').select('id,title,assignee_id,project_id,status,due_date').eq('id', req.params.id).maybeSingle();
    if (!task || task.assignee_id !== memberId) return res.status(404).json({ error: 'Task not found' });
    if (task.project_id) {
      const { data: proj } = await supabase.from('projects').select('name,payouts_finalized').eq('id', task.project_id).maybeSingle();
      if (proj?.payouts_finalized) {
        return res.status(403).json({ error: `"${proj.name}" has finalized payouts — this task is locked in CJA.` });
      }
    }
    const { data, error } = await supabase.from('tasks').update(updates).eq('id', task.id).select().single();
    if (error) throw error;

    if (updates.status !== undefined) {
      const { data: links } = await supabase.from('task_deliverables').select('deliverable_id').eq('task_id', task.id);
      for (const l of links || []) {
        // eslint-disable-next-line no-await-in-loop
        await _recomputeDeliverableStatus(l.deliverable_id);
      }
    }

    const { data: member } = await supabase.from('team_members').select('name').eq('id', memberId).maybeSingle();
    const changes = {};
    if (updates.status !== undefined) changes.status = { from: task.status, to: data.status };
    if (updates.due_date !== undefined) changes.due_date = { from: task.due_date, to: data.due_date };
    await auditLog({ sub: memberId, name: `${member?.name || 'Linked member'} (via Personal Ops)` },
      'LINK_EDIT_TASK', 'tasks', task.id, { title: task.title, ...changes });

    res.json({ id: data.id, status: data.status, due: data.due_date });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ─── START ────────────────────────────────────────────────────────────────────
// ═══════════════════════════════════════════════════════════════════════════
// PASSKEYS — Face ID / Touch ID sign-in (WebAuthn)
// ═══════════════════════════════════════════════════════════════════════════
// The private key never leaves the phone; only the public key is stored here.
// Signing in with a passkey proves device possession AND user verification
// (Face ID / Touch ID), so for an admin it counts as a two-factor sign-in.
// A passkey belongs to one web address (the "RP ID"), taken from the page origin.
const swa = require('@simplewebauthn/server');
const CHALLENGE_TTL_MS = 5 * 60 * 1000;

// Clamp arbitrary input to a safe single-line string.
function _pkStr(v, max) { return String(v == null ? '' : v).replace(/[\u0000-\u001f\u007f]/g, '').slice(0, max || 200); }

// The web address the request came from. Must match the host it was sent to, so a
// page on another site can never borrow this API for its own passkeys.
function _passkeyRP(req) {
  const origin = String(req.headers.origin || '');
  if (!origin) return null;
  let u; try { u = new URL(origin); } catch (e) { return null; }
  const host = String(req.headers['x-forwarded-host'] || req.headers.host || '').split(',')[0].trim().split(':')[0].toLowerCase();
  if (!host || u.hostname.toLowerCase() !== host) return null;
  if (u.protocol !== 'https:' && u.hostname !== 'localhost') return null;
  return { rpID: u.hostname, origin: u.origin };
}
const _b64u = buf => Buffer.from(buf).toString('base64url');
const _fromB64u = s => new Uint8Array(Buffer.from(String(s), 'base64url'));
async function _saveChallenge(challenge, kind, memberId) {
  // tidy expired ones as we go
  await supabase.from('auth_challenges').delete().lt('expires_at', new Date().toISOString());
  const { error } = await supabase.from('auth_challenges').insert({ challenge, kind, member_id: memberId || null, expires_at: new Date(Date.now() + CHALLENGE_TTL_MS).toISOString() });
  if (error) throw error;
}
// Single use: the challenge is deleted as it is checked
async function _takeChallenge(challenge, kind) {
  if (!challenge) return null;
  const { data } = await supabase.from('auth_challenges').delete().eq('challenge', challenge).eq('kind', kind).select().maybeSingle();
  if (!data || new Date(data.expires_at) < new Date()) return null;
  return data;
}
function _clientChallenge(response) {
  try { return JSON.parse(Buffer.from(response.response.clientDataJSON, 'base64url').toString('utf8')).challenge; } catch (e) { return null; }
}
function mapPasskey(r) { return { id: r.id, deviceName: r.device_name || 'Passkey', rpId: r.rp_id, createdAt: r.created_at, lastUsedAt: r.last_used_at }; }

// ── Register this device (must already be signed in; admin needs a 2FA session) ──
app.post('/api/auth/passkey/register-options', requireAuth, async (req, res) => {
  try {
    if (req.user.role === 'admin' && req.user.mfa !== true) return res.status(403).json({ error: 'Sign in with your authenticator code first, then turn on Face ID.', mfaRequired: true });
    const rp = _passkeyRP(req); if (!rp) return res.status(400).json({ error: 'Face ID sign-in only works from the app\'s own web address.' });
    const { data: member } = await supabase.from('team_members').select('id, name').eq('id', req.user.sub).single();
    const { data: existing } = await supabase.from('auth_passkeys').select('credential_id, transports').eq('member_id', member.id).eq('rp_id', rp.rpID);
    const options = await swa.generateRegistrationOptions({
      rpName: 'Creative Juice Agency', rpID: rp.rpID,
      userName: member.name, userDisplayName: member.name, userID: new TextEncoder().encode(member.id),
      attestationType: 'none',
      excludeCredentials: (existing || []).map(c => ({ id: c.credential_id, transports: c.transports || undefined })),
      authenticatorSelection: { residentKey: 'required', userVerification: 'required' },
    });
    await _saveChallenge(options.challenge, 'register', member.id);
    res.json(options);
  } catch (e) { res.status(500).json({ error: e.message }); }
});
app.post('/api/auth/passkey/register-verify', requireAuth, async (req, res) => {
  try {
    const rp = _passkeyRP(req); if (!rp) return res.status(400).json({ error: 'Face ID sign-in only works from the app\'s own web address.' });
    const { response, deviceName } = req.body || {};
    if (!response || !response.response) return res.status(400).json({ error: 'Missing passkey response.' });
    const ch = await _takeChallenge(_clientChallenge(response), 'register');
    if (!ch || ch.member_id !== req.user.sub) return res.status(400).json({ error: 'That request expired — try again.' });
    let v;
    try {
      v = await swa.verifyRegistrationResponse({ response, expectedChallenge: ch.challenge, expectedOrigin: rp.origin, expectedRPID: rp.rpID, requireUserVerification: true });
    } catch (e) { return res.status(400).json({ error: 'Could not verify this device: ' + e.message }); }
    if (!v.verified || !v.registrationInfo) return res.status(400).json({ error: 'Could not verify this device.' });
    const c = v.registrationInfo.credential;
    const { data, error } = await supabase.from('auth_passkeys').insert({
      member_id: req.user.sub, credential_id: c.id, public_key: _b64u(c.publicKey), counter: c.counter || 0,
      transports: c.transports || [], device_name: _pkStr(deviceName, 60).trim() || 'This device', rp_id: rp.rpID,
    }).select().single();
    if (error) throw error;
    await auditLog(req.user, 'ADD_PASSKEY', 'auth_passkeys', data.id, { device: data.device_name });
    res.json(mapPasskey(data));
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ── Sign in with Face ID ──
// The account picker selects who is signing in; we scope the challenge to that
// member's passkeys (allowCredentials) so, on a shared device, Face ID only
// offers the picked person's passkey and never signs in as someone else.
// memberId is optional — without it, any passkey on the device is accepted.
app.post('/api/auth/passkey/login-options', passkeyRateLimit, async (req, res) => {
  try {
    const rp = _passkeyRP(req); if (!rp) return res.status(400).json({ error: 'Face ID sign-in only works from the app\'s own web address.' });
    const { memberId } = req.body || {};
    let allowCredentials = [];
    if (memberId) {
      const { data: keys } = await supabase.from('auth_passkeys')
        .select('credential_id, transports').eq('member_id', memberId).eq('rp_id', rp.rpID);
      if (!keys || !keys.length) return res.status(404).json({ error: 'No passkey is set up for this account on this device.', noPasskey: true });
      allowCredentials = keys.map(k => ({ id: k.credential_id, transports: k.transports || undefined }));
    }
    const options = await swa.generateAuthenticationOptions({ rpID: rp.rpID, userVerification: 'required', allowCredentials });
    await _saveChallenge(options.challenge, 'login', memberId || null);
    res.json(options);
  } catch (e) { res.status(500).json({ error: e.message }); }
});
app.post('/api/auth/passkey/login-verify', passkeyRateLimit, async (req, res) => {
  try {
    const rp = _passkeyRP(req); if (!rp) return res.status(400).json({ error: 'Face ID sign-in only works from the app\'s own web address.' });
    const { response } = req.body || {};
    if (!response || !response.id || !response.response) return res.status(400).json({ error: 'Missing passkey response.' });
    const ch = await _takeChallenge(_clientChallenge(response), 'login');
    if (!ch) return res.status(400).json({ error: 'That sign-in expired — try again.' });
    const { data: pk } = await supabase.from('auth_passkeys').select('*').eq('credential_id', response.id).eq('rp_id', rp.rpID).maybeSingle();
    if (!pk) return res.status(401).json({ error: 'This passkey isn\'t registered here any more. Sign in with your PIN and turn on Face ID again.' });
    // If the challenge was scoped to a picked account, the passkey must belong to it.
    if (ch.member_id && ch.member_id !== pk.member_id) return res.status(401).json({ error: 'That passkey belongs to a different account.' });
    const { data: member } = await supabase.from('team_members')
      .select('id, name, auth_role, color, active, totp_enabled').eq('id', pk.member_id).single();
    if (!member || !member.active) return res.status(403).json({ error: 'Account is inactive' });
    let v;
    try {
      v = await swa.verifyAuthenticationResponse({ response, expectedChallenge: ch.challenge, expectedOrigin: rp.origin, expectedRPID: rp.rpID,
        credential: { id: pk.credential_id, publicKey: _fromB64u(pk.public_key), counter: Number(pk.counter) || 0, transports: pk.transports || undefined },
        requireUserVerification: true });
    } catch (e) { return res.status(401).json({ error: 'Face ID sign-in failed: ' + e.message }); }
    if (!v.verified) return res.status(401).json({ error: 'Face ID sign-in failed.' });
    await supabase.from('auth_passkeys').update({ counter: v.authenticationInfo.newCounter || 0, last_used_at: new Date().toISOString() }).eq('id', pk.id);
    await supabase.from('team_members').update({ pin_failed_attempts: 0, pin_locked_until: null }).eq('id', member.id);
    await auditLog({ sub: member.id, name: member.name }, 'LOGIN_PASSKEY', 'team_members', member.id, { device: pk.device_name });
    // Device possession + Face ID = two factors
    res.json({
      token: signToken(member, { mfa: member.auth_role === 'admin' }),
      member: { id: member.id, name: member.name, authRole: member.auth_role, color: member.color, totpEnabled: !!member.totp_enabled },
      totpSetupRequired: false,
    });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ── Your registered devices ──
app.get('/api/auth/passkeys', requireAuth, async (req, res) => {
  try {
    const { data, error } = await supabase.from('auth_passkeys').select('*').eq('member_id', req.user.sub).order('created_at');
    if (error) throw error;
    res.json((data || []).map(mapPasskey));
  } catch (e) { res.status(500).json({ error: e.message }); }
});
app.delete('/api/auth/passkeys/:id', requireAuth, async (req, res) => {
  try {
    const { data, error } = await supabase.from('auth_passkeys').delete().eq('id', req.params.id).eq('member_id', req.user.sub).select('id, device_name').maybeSingle();
    if (error) throw error;
    if (!data) return res.status(404).json({ error: 'Device not found.' });
    await auditLog(req.user, 'REMOVE_PASSKEY', 'auth_passkeys', data.id, { device: data.device_name });
    res.json({ ok: true });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ═══════════════════════════════════════════════════════════════════════════
// WORK-LOCATION LOG (state income tax)
// ═══════════════════════════════════════════════════════════════════════════
// Records which state each member worked in per day. Days-worked per state is
// the basis for apportioning partnership income across states. A member may edit
// their own days; an admin may edit anyone's.
function _canEditWorkDays(req, memberId) {
  return req.user.role === 'admin' || req.user.sub === memberId;
}
const _US_STATES = new Set(['AL','AK','AZ','AR','CA','CO','CT','DE','FL','GA','HI','ID','IL','IN','IA','KS','KY','LA','ME','MD','MA','MI','MN','MS','MO','MT','NE','NV','NH','NJ','NM','NY','NC','ND','OH','OK','OR','PA','RI','SC','SD','TN','TX','UT','VT','VA','WA','WV','WI','WY','DC']);

// Batch upsert: set a state for a member across a list of dates (drag-to-fill).
// Body: { memberId, state, dates:['YYYY-MM-DD',...], note? }
app.post('/api/work-days', requireAuth, async (req, res) => {
  try {
    const { memberId, state, dates, note, worked } = req.body || {};
    if (!memberId || !state || !Array.isArray(dates) || !dates.length) {
      return res.status(400).json({ error: 'memberId, state, and a non-empty dates array are required' });
    }
    if (!_canEditWorkDays(req, memberId)) return res.status(403).json({ error: 'You can only edit your own work days' });
    const st = String(state).toUpperCase();
    // 'INTL' = international presence (recorded for accuracy; work apportioned to
    // resident state by the app, no foreign tax). Otherwise must be a US state.
    if (st !== 'INTL' && !_US_STATES.has(st)) return res.status(400).json({ error: 'Invalid state code' });
    const row = d => {
      const r = { member_id: memberId, work_date: d, state: st, note: note || null, updated_at: new Date().toISOString() };
      if (worked !== undefined) r.worked = !!worked;   // only set when caller specifies, so painting location alone doesn't flip the flag
      return r;
    };
    const rows = dates.slice(0, 400).map(row);
    const { data, error } = await supabase.from('work_days')
      .upsert(rows, { onConflict: 'member_id,work_date' }).select();
    if (error) throw error;
    await auditLog(req.user, 'SET_WORK_DAYS', 'work_days', memberId, { state: st, count: rows.length });
    res.json((data || []).map(mapWorkDay));
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// Clear a member's work-day assignments for a list of dates.
// Body: { memberId, dates:['YYYY-MM-DD',...] }
app.post('/api/work-days/clear', requireAuth, async (req, res) => {
  try {
    const { memberId, dates } = req.body || {};
    if (!memberId || !Array.isArray(dates) || !dates.length) {
      return res.status(400).json({ error: 'memberId and a non-empty dates array are required' });
    }
    if (!_canEditWorkDays(req, memberId)) return res.status(403).json({ error: 'You can only edit your own work days' });
    const { error } = await supabase.from('work_days')
      .delete().eq('member_id', memberId).in('work_date', dates.slice(0, 400));
    if (error) throw error;
    await auditLog(req.user, 'CLEAR_WORK_DAYS', 'work_days', memberId, { count: dates.length });
    res.json({ ok: true });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.listen(PORT, () => console.log(`CJ Agency API running on :${PORT}`));

module.exports = app;
