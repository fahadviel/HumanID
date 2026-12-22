/**
 * Educational reference model, not a production identity provider.
 * Compact signed envelopes are intentionally not JWTs or W3C VCs.
 * In production use audited standards implementations, trusted key metadata,
 * distributed atomic replay control, and a durable issuer status service.
 */
import { randomUUID, sign, verify } from 'node:crypto';

const MAX_LIFETIME = 300; // short-lived presentation, in seconds
const MAX_ENVELOPE_BYTES = 4096;
const FIELDS = ['iss', 'sub', 'aud', 'scope', 'iat', 'exp', 'jti'];
const text = (v) => typeof v === 'string' && v.length > 0 && v.length <= 256;
const epoch = () => Math.floor(Date.now() / 1000);
const fail = (reason) => ({ ok: false, reason });

export function validateClaims(c, now = epoch()) {
  if (c === null || typeof c !== 'object' || Array.isArray(c)) return false;
  if (Object.keys(c).sort().join(',') !== [...FIELDS].sort().join(',')) return false;
  if (![c.iss, c.sub, c.aud, c.jti].every(text)) return false;
  if (!Array.isArray(c.scope) || c.scope.length === 0 || c.scope.length > 12 ||
      !c.scope.every(text) || new Set(c.scope).size !== c.scope.length) return false;
  if (![c.iat, c.exp, now].every(Number.isSafeInteger)) return false;
  return c.iat <= now && now < c.exp && c.exp > c.iat &&
    c.exp - c.iat <= MAX_LIFETIME;
}

/** Issuer-side function. Signing keys never cross the trust boundary. */
export function issueClaim({ issuer, subject, audience, scope, ttl = 120 }, privateKey, now = epoch()) {
  if (privateKey?.type !== 'private' || privateKey.asymmetricKeyType !== 'ed25519') {
    throw new TypeError('Expected Ed25519 issuer private key');
  }
  const claims = { iss: issuer, sub: subject, aud: audience, scope,
    iat: now, exp: now + ttl, jti: randomUUID() };
  if (!validateClaims(claims, now)) throw new TypeError('Invalid claim input');
  const payload = Buffer.from(JSON.stringify(claims), 'utf8').toString('base64url');
  const signature = sign(null, Buffer.from(payload, 'ascii'), privateKey).toString('base64url');
  const envelope = payload + '.' + signature;
  if (Buffer.byteLength(envelope) > MAX_ENVELOPE_BYTES) throw new RangeError('Envelope too large');
  return envelope;
}

/** Local simulation of an atomic one-time presentation store. */
export class ReplayStore {
  #seen = new Map();
  #max;
  constructor(maxEntries = 10000) { this.#max = maxEntries; }
  consume(id, exp, now) {
    for (const [key, expiry] of this.#seen) if (expiry <= now) this.#seen.delete(key);
    if (this.#seen.has(id) || this.#seen.size >= this.#max) return false;
    this.#seen.set(id, exp); return true;
  }
}

function canonicalBase64url(value) {
  return typeof value === 'string' && /^[A-Za-z0-9_-]+$/.test(value) &&
    Buffer.from(value, 'base64url').toString('base64url') === value;
}

/**
 * Verifier boundary. Trust is configured by the verifier - never taken from
 * an arbitrary key or URL embedded in an envelope. Failure is closed.
 */
export function verifyClaim(envelope, {
  trustedIssuers, expectedAudience, requiredScope, expectedSubject, replayStore,
  isRevoked, now = epoch()
}) {
  if (typeof envelope !== 'string' || Buffer.byteLength(envelope) > MAX_ENVELOPE_BYTES) return fail('malformed');
  const pieces = envelope.split('.');
  if (pieces.length !== 2 || !pieces.every(canonicalBase64url)) return fail('malformed');
  const [payload, signature] = pieces;
  let c;
  try { c = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8')); }
  catch { return fail('malformed'); }
  if (!validateClaims(c, now)) return fail('invalid-claims');
  // An issuer identifier merely selects a key in a locally trusted map.
  const key = trustedIssuers.get(c.iss);
  if (key?.type !== 'public' || key.asymmetricKeyType !== 'ed25519') return fail('untrusted-issuer');
  try {
    if (Buffer.from(signature, 'base64url').length !== 64 ||
        !verify(null, Buffer.from(payload, 'ascii'), key, Buffer.from(signature, 'base64url'))) {
      return fail('invalid-signature');
    }
    if (!text(expectedAudience) || c.aud !== expectedAudience) return fail('wrong-audience');
    if (!text(expectedSubject) || c.sub !== expectedSubject) return fail('wrong-subject');
    if (!text(requiredScope) || !c.scope.includes(requiredScope)) return fail('insufficient-scope');
    // Require a definite, synchronous status response in this local demo.
    if (isRevoked(c.iss, c.jti) !== false) return fail('revoked-or-status-unavailable');
    if (!replayStore.consume(JSON.stringify([c.iss, c.jti]), c.exp, now)) return fail('replay-or-capacity');
  } catch { return fail('verification-unavailable'); }
  return { ok: true, claims: c };
}
