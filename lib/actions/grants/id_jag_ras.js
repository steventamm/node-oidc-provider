import { decodeProtectedHeader, decodeJwt } from 'jose';

import { InvalidGrant, InvalidTarget } from '../../helpers/errors.js';
import presence from '../../helpers/validate_presence.js';
import instance from '../../helpers/weak_cache.js';
import dpopValidate from '../../helpers/validate_dpop.js';
import epochTime from '../../helpers/epoch_time.js';
import checkResource from '../../shared/check_resource.js';
import {
  checkMtlsCert,
  checkDpopRequired,
  createAccessToken,
  applyMtlsBinding,
  applyDpopBinding,
  buildTokenResponse,
} from '../../helpers/grant_common.js';
import {
  validateIdJag,
  JWT_BEARER_GRANT_TYPE,
} from '../../helpers/id_jag.js';

export const grantType = JWT_BEARER_GRANT_TYPE;

const gty = 'urn:ietf:params:oauth:grant-type:jwt-bearer';

export const handler = async function identityChainingRasHandler(ctx) {
  presence(ctx, 'assertion');

  const {
    findAccount,
    clockTolerance,
    features: {
      mTLS: { getCertificate },
      dPoP: { allowReplay },
      identityChaining: { getTrustedIssuers },
    },
  } = instance(ctx.oidc.provider).configuration;

  const { assertion } = ctx.oidc.params;

  // Decode header without verification to get iss and typ
  let header;
  let unverifiedPayload;
  try {
    header = decodeProtectedHeader(assertion);
    unverifiedPayload = decodeJwt(assertion);
  } catch {
    throw new InvalidGrant('assertion is not a valid JWT');
  }

  // Validate typ header
  if (header.typ !== 'oauth-id-jag+jwt') {
    throw new InvalidGrant('assertion typ must be oauth-id-jag+jwt');
  }

  const { iss } = unverifiedPayload;
  if (!iss || typeof iss !== 'string') {
    throw new InvalidGrant('assertion is missing iss claim');
  }

  // Verify issuer is trusted
  const trustedIssuers = await getTrustedIssuers(ctx, ctx.oidc.client);
  if (!Array.isArray(trustedIssuers) || !trustedIssuers.includes(iss)) {
    throw new InvalidGrant('assertion issuer is not trusted');
  }

  // The audience of the ID-JAG must be this provider's issuer
  const expectedAudience = ctx.oidc.issuer;

  // Validate the JWT signature and standard claims
  let assertionPayload;
  try {
    assertionPayload = await validateIdJag(assertion, iss, expectedAudience, clockTolerance, ctx.oidc.provider);
  } catch (err) {
    throw new InvalidGrant(err.message || 'assertion validation failed');
  }

  // Replay detection: prevent jti reuse
  const { ReplayDetection } = ctx.oidc.provider;
  const exp = assertionPayload.exp || (epochTime() + 60);
  const unique = await ReplayDetection.unique(iss, assertionPayload.jti, exp);
  if (!unique) {
    throw new InvalidGrant('assertion jti has already been used (replay detected)');
  }

  // Look up the account identified by the assertion's sub
  const accountId = assertionPayload.aud_sub || assertionPayload.sub;
  const account = await findAccount(ctx, accountId, assertionPayload);
  if (!account) {
    throw new InvalidGrant('assertion sub does not correspond to a known account');
  }

  ctx.oidc.entity('Account', account);

  // Validate DPoP if present; if assertion has cnf.jkt, require matching DPoP
  const dPoP = await dpopValidate(ctx);
  const cert = checkMtlsCert(ctx, getCertificate);
  checkDpopRequired(ctx, dPoP);

  // If the assertion binds a DPoP key, ensure the current request uses that key
  if (assertionPayload.cnf?.jkt) {
    if (!dPoP) {
      throw new InvalidGrant('assertion contains cnf.jkt binding but no DPoP proof was provided');
    }
    if (dPoP.thumbprint !== assertionPayload.cnf.jkt) {
      throw new InvalidGrant('DPoP proof key thumbprint does not match assertion cnf.jkt');
    }
  }

  // Resolve resource indicators (populates ctx.oidc.resourceServers)
  await checkResource(ctx, () => {});

  const at = createAccessToken(ctx, ctx.oidc.provider.AccessToken, {
    accountId: account.accountId,
    expiresWithSession: false,
    grantId: undefined,
    sessionUid: undefined,
    sid: undefined,
  }, gty);

  applyMtlsBinding(at, cert);
  await applyDpopBinding(ctx, dPoP, at, allowReplay);

  // Determine scope from assertion, falling back to the request parameter
  const scope = assertionPayload.scope || ctx.oidc.params.scope || '';

  // Bind to resource server or set OIDC scope
  const { 0: resourceServer, length } = Object.values(ctx.oidc.resourceServers);
  if (resourceServer) {
    if (length !== 1) {
      throw new InvalidTarget('only a single resource indicator value is supported for this grant type');
    }
    at.resourceServer = resourceServer;
    at.scope = scope.split(' ').filter(Boolean)
      .filter(Set.prototype.has.bind(new Set(resourceServer.scope.split(' '))))
      .join(' ') || undefined;
  } else {
    at.scope = scope || undefined;
  }

  ctx.oidc.entity('AccessToken', at);
  const accessToken = await at.save();

  ctx.body = buildTokenResponse(at, accessToken, { source: { scope } });
};

export const parameters = new Set(['assertion', 'scope', 'resource']);
