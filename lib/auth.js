const jwt = require('jsonwebtoken');
require('dotenv').config();

const SECRET  = process.env.JWT_SECRET;
const EXPIRES = process.env.JWT_EXPIRES_IN || '8h';

if (!SECRET) throw new Error('JWT_SECRET is not set');

/**
 * Sign a JWT for a logged-in team member.
 * Payload contains the minimum needed to re-identify the user.
 */
function signToken(member, { mfa = false } = {}) {
  // mfa: true only when this sign-in was confirmed with a second factor
  // (authenticator code, or a passkey — device possession + Face ID).
  // Admin-only sensitive routes can require it via requireOwnerMfa.
  return jwt.sign(
    { sub: member.id, name: member.name, role: member.auth_role, mfa: !!mfa },
    SECRET,
    { expiresIn: EXPIRES }
  );
}

/**
 * Verify a JWT and return its decoded payload.
 * Throws if invalid or expired.
 */
function verifyToken(token) {
  return jwt.verify(token, SECRET);
}

/**
 * Express middleware — requires a valid Bearer token.
 * Attaches decoded payload to req.user.
 */
function requireAuth(req, res, next) {
  const header = req.headers['authorization'] || '';
  const token  = header.startsWith('Bearer ') ? header.slice(7) : null;
  if (!token) return res.status(401).json({ error: 'Authentication required' });
  try {
    req.user = verifyToken(token);
    next();
  } catch {
    return res.status(401).json({ error: 'Invalid or expired token' });
  }
}

/**
 * Express middleware — requires admin role.
 * Must be used after requireAuth.
 */
function requireAdmin(req, res, next) {
  if (req.user?.role !== 'admin') {
    return res.status(403).json({ error: 'Admin access required' });
  }
  next();
}

/**
 * Express middleware — Admin signed in with a second factor. Guards sensitive
 * routes. Tokens issued before 2FA was set up don't carry mfa:true, so the user
 * is asked to sign in again with their authenticator code or passkey.
 * Must be used after requireAuth.
 */
function requireOwnerMfa(req, res, next) {
  if (req.user?.role !== 'admin') {
    return res.status(403).json({ error: 'Admin access required' });
  }
  if (req.user?.mfa !== true) {
    return res.status(403).json({ error: 'Sign in with your authenticator code to open this.', mfaRequired: true });
  }
  next();
}

/**
 * Express middleware — admin or class_a. Class A can do everything an admin can
 * EXCEPT delete records and manage team/audit (those stay requireAdmin).
 * Use for create/edit and finance routes that Class A should reach.
 * Must be used after requireAuth.
 */
function requireManage(req, res, next) {
  if (req.user?.role !== 'admin' && req.user?.role !== 'class_a') {
    return res.status(403).json({ error: 'This action requires Admin or Class A access' });
  }
  next();
}

/**
 * Express middleware — delete is admin-only ("everything except delete" for
 * Class A). Must be used after requireAuth.
 */
function requireCanDelete(req, res, next) {
  if (req.user?.role !== 'admin') {
    return res.status(403).json({ error: 'Deleting records requires Admin access' });
  }
  next();
}

module.exports = { signToken, verifyToken, requireAuth, requireAdmin, requireOwnerMfa, requireManage, requireCanDelete };
