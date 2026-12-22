/** Explicit deny-by-default, object/property-level authorization policy. */
const PUBLIC_FIELDS = ['displayName', 'publicHandle'];
const CONSENT_FIELDS = ['email', 'organisation'];
const nonempty = v => typeof v === 'string' && v.length > 0;

export function readProfile({ actor, profile, grants, now = Math.floor(Date.now() / 1000) }) {
  if (!nonempty(actor?.id) || !nonempty(actor?.tenant) || !nonempty(profile?.id) ||
      actor.tenant !== profile.tenant || !Number.isSafeInteger(now)) {
    return { allowed: false, reason: 'not-found-or-denied' };
  }
  const fields = new Set();
  if (actor.id === profile.ownerId) {
    for (const f of [...PUBLIC_FIELDS, ...CONSENT_FIELDS]) fields.add(f);
  } else {
    if (profile.visibility !== 'public' && profile.visibility !== 'connections') {
      return { allowed: false, reason: 'not-found-or-denied' };
    }
    const valid = grants.filter(g => g.tenant === actor.tenant &&
      g.profileId === profile.id && g.ownerId === profile.ownerId &&
      g.granteeId === actor.id && g.revoked === false &&
      Number.isSafeInteger(g.expiresAt) && now < g.expiresAt && Array.isArray(g.fields));
    if (profile.visibility === 'connections' && !valid.length) {
      return { allowed: false, reason: 'not-found-or-denied' };
    }
    for (const f of PUBLIC_FIELDS) fields.add(f);
    for (const g of valid) for (const f of g.fields) if (CONSENT_FIELDS.includes(f)) fields.add(f);
  }
  return { allowed: true, data: Object.fromEntries(
    [...fields].filter(f => Object.hasOwn(profile, f)).map(f => [f, profile[f]])
  ) };
}
