import { InvalidGrant, InvalidRequest, UnsupportedTokenType } from '../../helpers/errors.js';
import presence from '../../helpers/validate_presence.js';
import instance from '../../helpers/weak_cache.js';
import dpopValidate from '../../helpers/validate_dpop.js';
import {
  issueIdJag,
  ID_JAG_TOKEN_TYPE_URN,
  ACCESS_TOKEN_TYPE_URN,
  TOKEN_EXCHANGE_GRANT_TYPE,
} from '../../helpers/id_jag.js';

export const grantType = TOKEN_EXCHANGE_GRANT_TYPE;

export const handler = async function identityChainingIdpHandler(ctx) {
  presence(ctx, 'subject_token', 'subject_token_type');

  const {
    features: {
      identityChaining: { issueIdentityAssertion, assertionTTL },
      dPoP: { allowReplay },
    },
  } = instance(ctx.oidc.provider).configuration;

  const { subject_token_type, requested_token_type, subject_token } = ctx.oidc.params;

  if (subject_token_type !== ACCESS_TOKEN_TYPE_URN) {
    throw new InvalidRequest('unsupported subject_token_type, must be urn:ietf:params:oauth:token-type:access_token');
  }

  if (requested_token_type !== undefined && requested_token_type !== ID_JAG_TOKEN_TYPE_URN) {
    throw new UnsupportedTokenType('unsupported requested_token_type');
  }

  // Validate the subject access token
  const accessToken = await ctx.oidc.provider.AccessToken.find(subject_token);
  if (!accessToken) {
    throw new InvalidGrant('subject_token not found');
  }
  if (accessToken.isExpired) {
    throw new InvalidGrant('subject_token is expired');
  }
  if (accessToken.clientId !== ctx.oidc.client.clientId) {
    throw new InvalidGrant('subject_token client mismatch');
  }

  ctx.oidc.entity('AccessToken', accessToken);

  // Validate DPoP if present (for `cnf.jkt` binding in the assertion)
  const dPoP = await dpopValidate(ctx);

  // Determine the target audience
  const audience = ctx.oidc.params.audience || ctx.oidc.params.resource;
  if (!audience) {
    throw new InvalidRequest('audience or resource parameter is required');
  }

  // Let the implementation decide whether to allow issuance
  // Should throw errors.AccessDenied (or any error) to reject
  await issueIdentityAssertion(ctx);

  // Build the ID-JAG
  const idJag = await issueIdJag(ctx.oidc.provider, {
    sub: accessToken.accountId,
    clientId: ctx.oidc.client.clientId,
    audience,
    scope: typeof ctx.oidc.params.scope === 'string' ? ctx.oidc.params.scope : undefined,
    resource: ctx.oidc.params.resource,
    acr: accessToken.acr,
    amr: accessToken.amr,
    authTime: accessToken.authTime,
    dpopJkt: dPoP ? dPoP.thumbprint : undefined,
    ttl: assertionTTL,
  });

  ctx.body = {
    access_token: idJag,
    issued_token_type: ID_JAG_TOKEN_TYPE_URN,
    token_type: 'N_A',
    expires_in: assertionTTL,
  };
};

export const parameters = new Set([
  'subject_token',
  'subject_token_type',
  'requested_token_type',
  'audience',
  'resource',
  'scope',
]);
