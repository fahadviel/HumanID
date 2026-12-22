import { generateKeyPairSync } from 'node:crypto';
import { issueClaim, verifyClaim, ReplayStore } from './claims.mjs';
import { readProfile } from './authorization.mjs';

const { publicKey, privateKey } = generateKeyPairSync('ed25519');
const presentation = issueClaim({
  issuer: 'demo-issuer', subject: 'account-124',
  audience: 'demo-verifier', scope: ['profile:read']
}, privateKey);
const opts = {
  trustedIssuers: new Map([['demo-issuer', publicKey]]),
  expectedAudience: 'demo-verifier', expectedSubject: 'account-124',
  requiredScope: 'profile:read', isRevoked: () => false, replayStore: new ReplayStore()
};
console.log('First verification:', verifyClaim(presentation, opts).ok);
console.log('Second verification:', verifyClaim(presentation, opts).reason);
const publicView = readProfile({
  actor: { id: 'reader', tenant: 'demo' },
  profile: { id: 'account-124', ownerId: 'account-124', tenant: 'demo', visibility: 'public',
    displayName: 'Example Person', publicHandle: 'example', email: 'private@example.invalid' },
  grants: []
});
console.log('Public view:', publicView.data);
