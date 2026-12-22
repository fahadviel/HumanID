import { test } from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { issueClaim, verifyClaim, ReplayStore } from '../src/claims.mjs';
import { readProfile } from '../src/authorization.mjs';

const now = 1760000000;
function fixture() {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const token = issueClaim({ issuer: 'issuer', subject: 's', audience: 'api', scope: ['profile:read'], ttl: 30 }, privateKey, now);
  const opts = { trustedIssuers: new Map([['issuer', publicKey]]), expectedAudience: 'api',
    expectedSubject: 's', requiredScope: 'profile:read', isRevoked: () => false, replayStore: new ReplayStore(), now };
  return { token, opts, privateKey };
}
test('trusted, valid, scoped presentation is accepted once', () => {
  const { token, opts } = fixture();
  assert.equal(verifyClaim(token, opts).ok, true);
  assert.equal(verifyClaim(token, opts).reason, 'replay-or-capacity');
});
test('expired claim rejected at exact expiration', () => {
  const { token, opts } = fixture();
  assert.equal(verifyClaim(token, { ...opts, now: now + 30 }).reason, 'invalid-claims');
});
test('future issuance rejected', () => {
  const { token, opts } = fixture();
  assert.equal(verifyClaim(token, { ...opts, now: now - 1 }).ok, false);
});
test('wrong audience, subject, and scope denied', () => {
  const { token, opts } = fixture();
  for (const override of [{ expectedAudience: 'other' }, { expectedSubject: 'other' }, { requiredScope: 'profile:write' }]) {
    assert.equal(verifyClaim(token, { ...opts, ...override }).ok, false);
  }
});
test('unknown issuer denied', () => {
  const { token, opts } = fixture();
  assert.equal(verifyClaim(token, { ...opts, trustedIssuers: new Map() }).reason, 'untrusted-issuer');
});
test('modified signed payload denied', () => {
  const { token, opts } = fixture();
  const [payload, signature] = token.split('.');
  const claims = JSON.parse(Buffer.from(payload, 'base64url').toString());
  claims.scope.push('profile:write');
  const tampered = Buffer.from(JSON.stringify(claims)).toString('base64url') + '.' + signature;
  assert.equal(verifyClaim(tampered, opts).reason, 'invalid-signature');
});
test('revocation or failed status check fails closed', () => {
  const { token, opts } = fixture();
  assert.equal(verifyClaim(token, { ...opts, isRevoked: () => true }).ok, false);
  assert.equal(verifyClaim(token, { ...opts, isRevoked: undefined }).ok, false);
  assert.equal(verifyClaim(token, { ...opts, isRevoked: () => { throw Error('offline'); } }).ok, false);
  assert.equal(verifyClaim(token, { ...opts, isRevoked: async () => false }).ok, false);
});
test('malformed and oversized input is rejected', () => {
  const { opts } = fixture();
  for (const invalid of [null, 'a', 'a.b.c', 'x'.repeat(4097)]) {
    assert.equal(verifyClaim(invalid, opts).reason, 'malformed');
  }
});
test('replay store fails closed when capacity reached and evicts expired records', () => {
  const s = new ReplayStore(1);
  assert.equal(s.consume('a', now + 1, now), true);
  assert.equal(s.consume('b', now + 10, now), false);
  assert.equal(s.consume('b', now + 10, now + 1), true);
});
const actor = { id: 'reader', tenant: 'tenant-a' };
const profile = { id: 'p1', ownerId: 'owner', tenant: 'tenant-a', visibility: 'public',
  displayName: 'Demo', publicHandle: 'demo', email: 'hidden@example.invalid', organisation: 'Example',
  secret: 'must never be returned' };
const grant = { tenant: 'tenant-a', profileId: 'p1', ownerId: 'owner', granteeId: 'reader',
  fields: ['email', 'secret'], expiresAt: now + 10, revoked: false };
const read = (overrides = {}) => readProfile({ actor, profile, grants: [], now, ...overrides });
test('public response uses a strict property allowlist', () => {
  assert.deepEqual(read().data, { displayName: 'Demo', publicHandle: 'demo' });
});
test('consent permits only named allowlisted fields', () => {
  assert.deepEqual(read({ grants: [grant] }).data, { displayName: 'Demo', publicHandle: 'demo', email: 'hidden@example.invalid' });
});
test('cross-tenant actor denied even with grant', () => {
  assert.equal(read({ actor: { ...actor, tenant: 'tenant-b' }, grants: [grant] }).allowed, false);
});
test('expired, revoked or unrelated grant discloses no extra fields', () => {
  for (const g of [{ ...grant, expiresAt: now }, { ...grant, revoked: true }, { ...grant, profileId: 'other' }]) {
    assert.equal('email' in read({ grants: [g] }).data, false);
  }
});
test('connection-only and private profiles fail closed', () => {
  assert.equal(read({ profile: { ...profile, visibility: 'connections' } }).allowed, false);
  assert.equal(read({ profile: { ...profile, visibility: 'private' }, grants: [grant] }).allowed, false);
});
test('owner still cannot read internal server-only properties', () => {
  assert.equal('secret' in read({ actor: { id: 'owner', tenant: 'tenant-a' } }).data, false);
});
