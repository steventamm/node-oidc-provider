import merge from 'lodash/merge.js';
import { AccessDenied } from '../../lib/helpers/errors.js';

import getConfig from '../default.config.js';

const config = getConfig();

merge(config.features, {
  identityChaining: {
    enabled: true,
    assertionTTL: 30,
    issueIdentityAssertion: async (ctx) => {
      // The test overrides this via the provider instance
    },
    getTrustedIssuers: async (ctx, client) => {
      // The test overrides this via the provider instance
      return [];
    },
  },
});

config.scopes = ['openid', 'api:read', 'api:write'];

export default {
  config,
  clients: [
    {
      client_id: 'idp_client',
      client_secret: 'secret',
      grant_types: [
        'authorization_code',
        'urn:ietf:params:oauth:grant-type:token-exchange',
      ],
      response_types: ['code'],
      redirect_uris: ['https://client.example.com/cb'],
    },
    {
      client_id: 'ras_client',
      client_secret: 'secret',
      grant_types: [
        'authorization_code',
        'urn:ietf:params:oauth:grant-type:jwt-bearer',
      ],
      response_types: ['code'],
      redirect_uris: ['https://client.example.com/cb'],
    },
  ],
};
