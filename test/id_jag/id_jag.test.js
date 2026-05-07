import { generateKeyPair, exportJWK, SignJWT } from 'jose';
import { expect } from 'chai';
import sinon from 'sinon';
import nanoid from '../../lib/helpers/nanoid.js';
import epochTime from '../../lib/helpers/epoch_time.js';

import bootstrap, { mock } from '../test_helper.js';

const route = '/token';
const TRUSTED_ISSUER = 'https://remote-idp.example.com';

// Key material for simulating a remote IdP
let remoteSigningKey;
let remotePublicJwk;

before(async () => {
  const { privateKey, publicKey } = await generateKeyPair('RS256', { extractable: true });
  remoteSigningKey = privateKey;
  remotePublicJwk = { ...(await exportJWK(publicKey)), kid: 'test-kid', use: 'sig', alg: 'RS256' };
});

async function signIdJag({
  sub = 'user-123',
  clientId = 'ras_client',
  aud,
  scope,
  jti = nanoid(),
  exp,
} = {}) {
  const now = epochTime();
  const payload = {
    iss: TRUSTED_ISSUER,
    sub,
    client_id: clientId,
    aud,
    iat: now,
    exp: exp ?? now + 30,
    jti,
  };
  if (scope) payload.scope = scope;

  return new SignJWT(payload)
    .setProtectedHeader({ alg: 'RS256', typ: 'oauth-id-jag+jwt', kid: 'test-kid' })
    .sign(remoteSigningKey);
}

function setupRemoteMocks() {
  mock(TRUSTED_ISSUER)
    .intercept({ path: '/.well-known/openid-configuration' })
    .reply(200, JSON.stringify({ jwks_uri: `${TRUSTED_ISSUER}/jwks` }))
    .persist();

  mock(TRUSTED_ISSUER)
    .intercept({ path: '/jwks' })
    .reply(200, JSON.stringify({ keys: [remotePublicJwk] }))
    .persist();
}

describe('identity chaining', () => {
  before(bootstrap(import.meta.url));

  describe('IdP role (token-exchange)', () => {
    let accessToken;

    beforeEach(async function () {
      // Allow assertion issuance for all requests
      i(this.provider).features.identityChaining.issueIdentityAssertion = async () => {};

      // Create a real access token to exchange
      const client = await this.provider.Client.find('idp_client');
      const at = new this.provider.AccessToken({
        accountId: 'user-123',
        client,
        expiresWithSession: false,
        grantId: undefined,
        gty: 'authorization_code',
        sessionUid: undefined,
        sid: undefined,
      });
      at.scope = 'openid api:read';
      accessToken = await at.save();
    });

    it('issues an ID-JAG for a valid access token', async function () {
      const response = await this.agent.post(route)
        .auth('idp_client', 'secret')
        .type('form')
        .send({
          grant_type: 'urn:ietf:params:oauth:grant-type:token-exchange',
          subject_token: accessToken,
          subject_token_type: 'urn:ietf:params:oauth:token-type:access_token',
          audience: 'https://downstream.example.com',
        });

      expect(response.status).to.equal(200);
      expect(response.body).to.have.property('access_token');
      expect(response.body).to.have.property('issued_token_type', 'urn:ietf:params:oauth:token-type:id-jag');
      expect(response.body).to.have.property('token_type', 'N_A');
      expect(response.body).to.have.property('expires_in', 30);
    });

    it('emits grant.success', async function () {
      const spy = sinon.spy();
      this.provider.once('grant.success', spy);

      await this.agent.post(route)
        .auth('idp_client', 'secret')
        .type('form')
        .send({
          grant_type: 'urn:ietf:params:oauth:grant-type:token-exchange',
          subject_token: accessToken,
          subject_token_type: 'urn:ietf:params:oauth:token-type:access_token',
          audience: 'https://downstream.example.com',
        });

      expect(spy.calledOnce).to.be.true;
    });

    it('rejects unsupported subject_token_type', async function () {
      const response = await this.agent.post(route)
        .auth('idp_client', 'secret')
        .type('form')
        .send({
          grant_type: 'urn:ietf:params:oauth:grant-type:token-exchange',
          subject_token: accessToken,
          subject_token_type: 'urn:ietf:params:oauth:token-type:refresh_token',
          audience: 'https://downstream.example.com',
        });

      expect(response.status).to.equal(400);
      expect(response.body.error).to.equal('invalid_request');
    });

    it('rejects unknown requested_token_type', async function () {
      const response = await this.agent.post(route)
        .auth('idp_client', 'secret')
        .type('form')
        .send({
          grant_type: 'urn:ietf:params:oauth:grant-type:token-exchange',
          subject_token: accessToken,
          subject_token_type: 'urn:ietf:params:oauth:token-type:access_token',
          requested_token_type: 'urn:ietf:params:oauth:token-type:saml2',
          audience: 'https://downstream.example.com',
        });

      expect(response.status).to.equal(400);
      expect(response.body.error).to.equal('unsupported_token_type');
    });

    it('accepts the id-jag requested_token_type', async function () {
      const response = await this.agent.post(route)
        .auth('idp_client', 'secret')
        .type('form')
        .send({
          grant_type: 'urn:ietf:params:oauth:grant-type:token-exchange',
          subject_token: accessToken,
          subject_token_type: 'urn:ietf:params:oauth:token-type:access_token',
          requested_token_type: 'urn:ietf:params:oauth:token-type:id-jag',
          audience: 'https://downstream.example.com',
        });

      expect(response.status).to.equal(200);
      expect(response.body.issued_token_type).to.equal('urn:ietf:params:oauth:token-type:id-jag');
    });

    it('rejects when subject_token is not found', async function () {
      const response = await this.agent.post(route)
        .auth('idp_client', 'secret')
        .type('form')
        .send({
          grant_type: 'urn:ietf:params:oauth:grant-type:token-exchange',
          subject_token: 'nonexistent-token',
          subject_token_type: 'urn:ietf:params:oauth:token-type:access_token',
          audience: 'https://downstream.example.com',
        });

      expect(response.status).to.equal(400);
      expect(response.body.error).to.equal('invalid_grant');
    });

    it('rejects when audience is missing', async function () {
      const response = await this.agent.post(route)
        .auth('idp_client', 'secret')
        .type('form')
        .send({
          grant_type: 'urn:ietf:params:oauth:grant-type:token-exchange',
          subject_token: accessToken,
          subject_token_type: 'urn:ietf:params:oauth:token-type:access_token',
        });

      expect(response.status).to.equal(400);
      expect(response.body.error).to.equal('invalid_request');
    });

    it('allows issueIdentityAssertion to deny', async function () {
      const { AccessDenied } = await import('../../lib/helpers/errors.js');
      i(this.provider).features.identityChaining.issueIdentityAssertion = async () => {
        throw new AccessDenied('policy denied');
      };

      const response = await this.agent.post(route)
        .auth('idp_client', 'secret')
        .type('form')
        .send({
          grant_type: 'urn:ietf:params:oauth:grant-type:token-exchange',
          subject_token: accessToken,
          subject_token_type: 'urn:ietf:params:oauth:token-type:access_token',
          audience: 'https://downstream.example.com',
        });

      expect(response.status).to.equal(400);
      expect(response.body.error).to.equal('access_denied');
    });

    it('includes scope in the ID-JAG when requested', async function () {
      const response = await this.agent.post(route)
        .auth('idp_client', 'secret')
        .type('form')
        .send({
          grant_type: 'urn:ietf:params:oauth:grant-type:token-exchange',
          subject_token: accessToken,
          subject_token_type: 'urn:ietf:params:oauth:token-type:access_token',
          audience: 'https://downstream.example.com',
          scope: 'api:read',
        });

      expect(response.status).to.equal(200);
      const idJagPayload = JSON.parse(
        Buffer.from(response.body.access_token.split('.')[1], 'base64url').toString(),
      );
      expect(idJagPayload).to.have.property('scope', 'api:read');
    });
  });

  describe('RAS role (jwt-bearer)', () => {
    before(setupRemoteMocks);

    beforeEach(function () {
      i(this.provider).features.identityChaining.getTrustedIssuers = async () => [TRUSTED_ISSUER];
    });

    it('issues an access token for a valid ID-JAG', async function () {
      const idJag = await signIdJag({ aud: this.provider.issuer, scope: 'api:read' });

      const response = await this.agent.post(route)
        .auth('ras_client', 'secret')
        .type('form')
        .send({
          grant_type: 'urn:ietf:params:oauth:grant-type:jwt-bearer',
          assertion: idJag,
          scope: 'api:read',
        });

      expect(response.status).to.equal(200);
      expect(response.body).to.have.property('access_token');
      expect(response.body).to.have.property('token_type');
      expect(response.body).to.have.property('expires_in');
      expect(response.body).to.have.property('scope', 'api:read');
    });

    it('emits grant.success', async function () {
      const spy = sinon.spy();
      this.provider.once('grant.success', spy);

      const idJag = await signIdJag({ aud: this.provider.issuer });

      await this.agent.post(route)
        .auth('ras_client', 'secret')
        .type('form')
        .send({
          grant_type: 'urn:ietf:params:oauth:grant-type:jwt-bearer',
          assertion: idJag,
        });

      expect(spy.calledOnce).to.be.true;
    });

    it('rejects a non-JWT assertion', async function () {
      const response = await this.agent.post(route)
        .auth('ras_client', 'secret')
        .type('form')
        .send({
          grant_type: 'urn:ietf:params:oauth:grant-type:jwt-bearer',
          assertion: 'not-a-jwt',
        });

      expect(response.status).to.equal(400);
      expect(response.body.error).to.equal('invalid_grant');
    });

    it('rejects wrong typ header', async function () {
      const idJag = await new SignJWT({ sub: 'user-123', client_id: 'ras_client', aud: this.provider.issuer, jti: nanoid() })
        .setProtectedHeader({ alg: 'RS256', typ: 'JWT', kid: 'test-kid' })
        .setIssuedAt()
        .setExpirationTime('30s')
        .setIssuer(TRUSTED_ISSUER)
        .sign(remoteSigningKey);

      const response = await this.agent.post(route)
        .auth('ras_client', 'secret')
        .type('form')
        .send({
          grant_type: 'urn:ietf:params:oauth:grant-type:jwt-bearer',
          assertion: idJag,
        });

      expect(response.status).to.equal(400);
      expect(response.body.error).to.equal('invalid_grant');
    });

    it('rejects an untrusted issuer', async function () {
      i(this.provider).features.identityChaining.getTrustedIssuers = async () => [];

      const idJag = await signIdJag({ aud: this.provider.issuer });

      const response = await this.agent.post(route)
        .auth('ras_client', 'secret')
        .type('form')
        .send({
          grant_type: 'urn:ietf:params:oauth:grant-type:jwt-bearer',
          assertion: idJag,
        });

      expect(response.status).to.equal(400);
      expect(response.body.error).to.equal('invalid_grant');
    });

    it('rejects a replay (duplicate jti)', async function () {
      const jti = nanoid();
      const idJag = await signIdJag({ aud: this.provider.issuer, jti });

      // First request succeeds
      const first = await this.agent.post(route)
        .auth('ras_client', 'secret')
        .type('form')
        .send({
          grant_type: 'urn:ietf:params:oauth:grant-type:jwt-bearer',
          assertion: idJag,
        });
      expect(first.status).to.equal(200);

      // Second request with same jti is rejected
      const second = await this.agent.post(route)
        .auth('ras_client', 'secret')
        .type('form')
        .send({
          grant_type: 'urn:ietf:params:oauth:grant-type:jwt-bearer',
          assertion: idJag,
        });
      expect(second.status).to.equal(400);
      expect(second.body.error).to.equal('invalid_grant');
    });

    it('rejects when sub does not match an account', async function () {
      const idJag = await signIdJag({ sub: 'notfound', aud: this.provider.issuer });

      const response = await this.agent.post(route)
        .auth('ras_client', 'secret')
        .type('form')
        .send({
          grant_type: 'urn:ietf:params:oauth:grant-type:jwt-bearer',
          assertion: idJag,
        });

      expect(response.status).to.equal(400);
      expect(response.body.error).to.equal('invalid_grant');
    });

    it('rejects an expired assertion', async function () {
      const idJag = await signIdJag({
        aud: this.provider.issuer,
        exp: epochTime() - 60,
      });

      const response = await this.agent.post(route)
        .auth('ras_client', 'secret')
        .type('form')
        .send({
          grant_type: 'urn:ietf:params:oauth:grant-type:jwt-bearer',
          assertion: idJag,
        });

      expect(response.status).to.equal(400);
      expect(response.body.error).to.equal('invalid_grant');
    });
  });

  describe('discovery', () => {
    it('advertises authorization_grant_profiles_supported with id-jag', function () {
      return this.agent.get('/.well-known/oauth-authorization-server')
        .expect(200)
        .expect((res) => {
          expect(res.body).to.have.property('authorization_grant_profiles_supported')
            .that.includes('urn:ietf:params:oauth:grant-profile:id-jag');
        });
    });

    it('advertises identity_chaining_requested_token_types_supported', function () {
      return this.agent.get('/.well-known/oauth-authorization-server')
        .expect(200)
        .expect((res) => {
          expect(res.body).to.have.property('identity_chaining_requested_token_types_supported')
            .that.includes('urn:ietf:params:oauth:token-type:id-jag');
        });
    });

    it('includes both grant types in grant_types_supported', function () {
      return this.agent.get('/.well-known/oauth-authorization-server')
        .expect(200)
        .expect((res) => {
          expect(res.body.grant_types_supported)
            .to.include('urn:ietf:params:oauth:grant-type:token-exchange');
          expect(res.body.grant_types_supported)
            .to.include('urn:ietf:params:oauth:grant-type:jwt-bearer');
        });
    });
  });
});
