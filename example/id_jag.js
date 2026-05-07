// example/id_jag.js
//
// Demonstrates the OAuth Identity Assertion Authorization Grant (ID-JAG)
// end-to-end in two steps.
//
// Primary spec: draft-ietf-oauth-identity-assertion-authz-grant
//   https://datatracker.ietf.org/doc/draft-ietf-oauth-identity-assertion-authz-grant/
// Related framework: draft-ietf-oauth-identity-chaining
//   https://datatracker.ietf.org/doc/draft-ietf-oauth-identity-chaining/
//
// The ID-JAG profile defines a concrete, interoperable grant that lets a
// service acting as a downstream Resource Application (RA) obtain access to
// another service's resources without involving an end-user interaction, by
// chaining the identity from an upstream Identity Provider (IdP).
//
//   Step 1 — IdP role (Token Exchange, RFC 8693):
//     A service (idp-service) exchanges its local access token for an
//     Identity Assertion JWT (ID-JAG) bound to a specific downstream audience.
//     The ID-JAG is signed by this provider and carries the original subject
//     identity, the requesting client, and the target audience.
//
//   Step 2 — RAS role (JWT Bearer, RFC 7523 / draft-ietf-oauth-identity-assertion-authz-grant):
//     The downstream service (ras-service) presents the ID-JAG as a
//     jwt-bearer assertion to obtain its own local access token from the
//     Resource Authorization Server (RAS).
//
// This example runs a single provider that acts as both IdP and RAS,
// which keeps the setup self-contained. In production the IdP and RAS
// are typically separate providers; the only change needed is pointing
// getTrustedIssuers at the actual upstream IdP's issuer URL.
//
// Run:  node example/identity_chaining.js

import { createServer } from 'node:http';

import Provider from '../lib/index.js'; // from 'oidc-provider'

// ── Provider configuration ─────────────────────────────────────────────────────

const ISSUER = 'http://localhost:3000';

const provider = new Provider(ISSUER, {
  scopes: ['openid', 'api:read'],

  // Accept any accountId — in production this queries your user store.
  findAccount(_ctx, id) {
    return { accountId: id, async claims() { return { sub: id }; } };
  },

  features: {
    identityChaining: {
      enabled: true,

      // Lifetime (seconds) of ID-JAGs issued by this provider.
      assertionTTL: 60,

      // IdP policy hook — throw AccessDenied to block issuance.
      async issueIdentityAssertion(_ctx) {
        // Add audience allow-listing, rate limiting, etc. here.
      },

      // RAS: issuers whose ID-JAGs this provider trusts.
      // Using the provider's own issuer makes this example self-contained.
      async getTrustedIssuers(_ctx, _client) {
        return [ISSUER];
      },
    },
  },

  clients: [
    {
      // IdP-side client — exchanges access tokens for ID-JAGs.
      client_id: 'idp-service',
      client_secret: 'idp-secret',
      grant_types: ['urn:ietf:params:oauth:grant-type:token-exchange'],
      response_types: [],
      redirect_uris: [],
      id_token_signed_response_alg: 'ES256',
    },
    {
      // RAS-side client — presents ID-JAGs to obtain local access tokens.
      client_id: 'ras-service',
      client_secret: 'ras-secret',
      grant_types: ['urn:ietf:params:oauth:grant-type:jwt-bearer'],
      response_types: [],
      redirect_uris: [],
      id_token_signed_response_alg: 'ES256',
    },
  ],

  jwks: {
    keys: [
      // P-256 signing key — generate fresh keys for production use.
      {
        kty: 'EC',
        crv: 'P-256',
        x: 'FWZ9rSkLt6Dx9E3pxLybhdM6xgR5obGsj5_pqmnz5J4',
        y: '_n8G69C-A2Xl4xUW2lF0i8ZGZnk_KPYrhv4GbTGu5G4',
        d: 'K9xfPv773dZR22TVUB80xouzdF7qCg5cWjPjkHyv7Ws',
        use: 'sig',
      },
    ],
  },
});

// ── Start server ───────────────────────────────────────────────────────────────

const server = createServer(provider.callback());
await new Promise((resolve) => server.listen(3000, resolve));
console.log(`Provider running at ${ISSUER}\n`);

// ── Step 0: Mint a local access token ─────────────────────────────────────────
//
// In a real deployment this token is the result of the client completing an
// authorization_code (or client_credentials) flow. We create one directly
// here to keep the example focused on the identity chaining steps.

const idpClient = await provider.Client.find('idp-service');
const at = new provider.AccessToken({
  accountId: 'alice',
  client: idpClient,
  expiresWithSession: false,
  grantId: undefined,
  gty: 'authorization_code',
  sessionUid: undefined,
  sid: undefined,
});
at.scope = 'openid api:read';
const subjectToken = await at.save();

console.log('Starting access token (result of prior authorization_code flow):');
console.log(`  ${subjectToken.slice(0, 24)}…\n`);

// ── Step 1 — Token Exchange (IdP issues an ID-JAG) ────────────────────────────

const exchangeRes = await fetch(`${ISSUER}/token`, {
  method: 'POST',
  headers: {
    'Content-Type': 'application/x-www-form-urlencoded',
    Authorization: `Basic ${Buffer.from('idp-service:idp-secret').toString('base64')}`,
  },
  body: new URLSearchParams({
    grant_type: 'urn:ietf:params:oauth:grant-type:token-exchange',
    subject_token: subjectToken,
    subject_token_type: 'urn:ietf:params:oauth:token-type:access_token',
    // audience must equal the RAS's issuer URL — it becomes the ID-JAG's aud claim,
    // and the RAS rejects any assertion whose aud does not match its own issuer.
    // When IdP and RAS are separate providers, set this to the RAS's issuer URL.
    audience: ISSUER,
    scope: 'api:read',
  }),
});

const exchangeBody = await exchangeRes.json();

if (exchangeRes.status !== 200) {
  console.error('Token exchange failed:', exchangeBody);
  process.exit(1);
}

const [rawHeader, rawPayload] = exchangeBody.access_token.split('.');
const idJagHeader = JSON.parse(Buffer.from(rawHeader, 'base64url'));
const idJagPayload = JSON.parse(Buffer.from(rawPayload, 'base64url'));

console.log('Step 1 — Token Exchange response:');
console.log('  issued_token_type:', exchangeBody.issued_token_type);
console.log('  token_type:       ', exchangeBody.token_type);
console.log('  expires_in:       ', exchangeBody.expires_in);
console.log('  ID-JAG header:    ', idJagHeader);
console.log('  ID-JAG payload:   ', idJagPayload);
console.log();

// ── Step 2 — JWT Bearer (RAS issues a local access token) ─────────────────────

const bearerRes = await fetch(`${ISSUER}/token`, {
  method: 'POST',
  headers: {
    'Content-Type': 'application/x-www-form-urlencoded',
    Authorization: `Basic ${Buffer.from('ras-service:ras-secret').toString('base64')}`,
  },
  body: new URLSearchParams({
    grant_type: 'urn:ietf:params:oauth:grant-type:jwt-bearer',
    assertion: exchangeBody.access_token,
    scope: 'api:read',
  }),
});

const bearerBody = await bearerRes.json();

if (bearerRes.status !== 200) {
  console.error('JWT Bearer grant failed:', bearerBody);
  process.exit(1);
}

console.log('Step 2 — JWT Bearer response:');
console.log('  token_type:  ', bearerBody.token_type);
console.log('  expires_in:  ', bearerBody.expires_in);
console.log('  scope:       ', bearerBody.scope);
console.log(`  access_token: ${bearerBody.access_token.slice(0, 24)}…`);

// ── Teardown ───────────────────────────────────────────────────────────────────

server.close();
