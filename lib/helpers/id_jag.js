import { createRemoteJWKSet, jwtVerify } from 'jose';

import instance from './weak_cache.js';
import * as JWT from './jwt.js';
import nanoid from './nanoid.js';
import epochTime from './epoch_time.js';

export const ID_JAG_TYPE = 'oauth-id-jag+jwt';
export const ID_JAG_TOKEN_TYPE_URN = 'urn:ietf:params:oauth:token-type:id-jag';
export const ACCESS_TOKEN_TYPE_URN = 'urn:ietf:params:oauth:token-type:access_token';
export const TOKEN_EXCHANGE_GRANT_TYPE = 'urn:ietf:params:oauth:grant-type:token-exchange';
export const JWT_BEARER_GRANT_TYPE = 'urn:ietf:params:oauth:grant-type:jwt-bearer';

const DISCOVERY_TTL_MS = 5 * 60 * 1000; // 5 minutes

/**
 * Returns per-provider caches for identity chaining.
 * Storing in the provider instance ensures each provider has its own cache
 * and the caches are GC'd when the provider is GC'd.
 */
function getIdJagCaches(provider) {
  const inst = instance(provider);
  if (!inst.idJagCaches) {
    inst.idJagCaches = {
      // Map<issuer, { jwksUri: string, fetchedAt: number }>
      discoveryCache: new Map(),
      // Map<jwksUri, RemoteJWKSet>
      jwksSets: new Map(),
    };
  }
  return inst.idJagCaches;
}

async function fetchDiscovery(issuer, discoveryCache) {
  const cached = discoveryCache.get(issuer);
  if (cached && Date.now() - cached.fetchedAt < DISCOVERY_TTL_MS) {
    return cached.jwksUri;
  }

  const discoveryUrl = `${issuer.replace(/\/$/, '')}/.well-known/openid-configuration`;
  const response = await fetch(discoveryUrl);
  if (!response.ok) {
    throw new Error(`Failed to fetch discovery document from ${discoveryUrl}: ${response.status}`);
  }
  const doc = await response.json();
  if (!doc.jwks_uri || typeof doc.jwks_uri !== 'string') {
    throw new Error(`Invalid discovery document from ${issuer}: missing jwks_uri`);
  }

  discoveryCache.set(issuer, { jwksUri: doc.jwks_uri, fetchedAt: Date.now() });
  return doc.jwks_uri;
}

export async function getIssuerJwks(issuer, provider) {
  const { discoveryCache, jwksSets } = getIdJagCaches(provider);
  const jwksUri = await fetchDiscovery(issuer, discoveryCache);
  if (!jwksSets.has(jwksUri)) {
    jwksSets.set(jwksUri, createRemoteJWKSet(new URL(jwksUri)));
  }
  return jwksSets.get(jwksUri);
}

export async function issueIdJag(provider, {
  sub,
  clientId,
  audience,
  scope,
  resource,
  authorizationDetails,
  acr,
  amr,
  authTime,
  dpopJkt,
  ttl,
}) {
  const { keystore, configuration } = instance(provider);

  // Pick the first available asymmetric signing alg (ID-JAG must be verifiable via public key)
  const alg = configuration.idTokenSigningAlgValues.find((a) => !a.startsWith('HS'));
  if (!alg) {
    throw new Error('No asymmetric signing algorithm available for ID-JAG issuance');
  }

  const [jwk] = keystore.selectForSign({ alg, use: 'sig' });
  if (!jwk) {
    throw new Error(`No key available for signing with algorithm ${alg}`);
  }
  const key = keystore.getKeyObject(jwk);

  const jti = nanoid();
  const now = epochTime();

  const payload = {
    jti,
    sub,
    client_id: clientId,
    aud: audience,
    iat: now,
    exp: now + ttl,
  };

  if (scope) payload.scope = scope;
  if (resource) payload.resource = resource;
  if (authorizationDetails) payload.authorization_details = authorizationDetails;
  if (acr) payload.acr = acr;
  if (amr) payload.amr = amr;
  if (authTime) payload.auth_time = authTime;
  if (dpopJkt) payload.cnf = { jkt: dpopJkt };

  return JWT.sign(payload, key, alg, {
    typ: ID_JAG_TYPE,
    issuer: provider.issuer,
    fields: jwk.kid ? { kid: jwk.kid } : undefined,
  });
}

export async function validateIdJag(assertion, issuer, audience, clockTolerance = 0, provider) {
  const JWKS = await getIssuerJwks(issuer, provider);

  let payload;
  try {
    const result = await jwtVerify(assertion, JWKS, {
      issuer,
      audience,
      clockTolerance,
      typ: ID_JAG_TYPE,
    });
    payload = result.payload;
  } catch (err) {
    const message = err.message || 'ID-JAG validation failed';
    throw Object.assign(new Error(message), { code: 'invalid_grant', error: 'invalid_grant' });
  }

  // Validate required claims
  if (typeof payload.sub !== 'string' || !payload.sub) {
    throw Object.assign(new Error('ID-JAG missing sub claim'), { code: 'invalid_grant', error: 'invalid_grant' });
  }
  if (typeof payload.client_id !== 'string' || !payload.client_id) {
    throw Object.assign(new Error('ID-JAG missing client_id claim'), { code: 'invalid_grant', error: 'invalid_grant' });
  }
  if (typeof payload.jti !== 'string' || !payload.jti) {
    throw Object.assign(new Error('ID-JAG missing jti claim'), { code: 'invalid_grant', error: 'invalid_grant' });
  }

  return payload;
}
