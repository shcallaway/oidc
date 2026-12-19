# Integrate an app

Use an OpenID Connect client library. Discover provider metadata at `<PUBLIC_URL>/.well-known/openid-configuration` and require an exact issuer match. Each app has its own client and session cookie.

## Register an app

Set `AUTH_CLIENTS_JSON` to the contents of a private registry JSON file. Give each client a unique `id` (lowercase letters, digits and hyphens), a `name`, a `type` (`public` or `confidential`), and at least one `redirectUris` entry. Use HTTPS. An HTTP callback is supported for the local demo only when it shares the configured loopback issuer origin. Redirect and post-logout redirect URIs are matched as registered; register each exact URL and port. Public clients have no secret; confidential clients use `client_secret_basic` and require `CLIENT_SECRET_<ID>` on the provider. Share the value with that app only.

Optional client fields:

| Field | Meaning |
| --- | --- |
| `postLogoutRedirectUris` | Registered return URLs for RP-initiated logout. |
| `allowedEmails` | Narrows the global allowlist. Omit to use all global addresses. |
| `extraAllowedEmails` | Admits these non-global addresses to this client only; send them through this client's sign-in URL. |
| `scopes` | Narrows `openid`, `profile`, `email`, `offline_access`. |
| `resources` | Identifiers of resource servers the client can request tokens for. |
| `enabled` | Set `false` to disable without deleting the client. |

An optional top-level `resources` array lists `{identifier, name, accessTokenTtl}` entries. The identifier is an HTTPS URL and the TTL is 60–3600 seconds. An optional `tailnetNodes` object maps client IDs to lists of DNS node labels. With `AUTH_TAILNET_SUFFIX` set, boot copies paths from each redirect list's first HTTPS host onto those HTTPS node hosts, preserving the original entries. Restart to apply changes. Clients removed from the registry are disabled, not deleted; do not reuse old IDs. Missing or short confidential secrets disable their clients. Never include credentials in the JSON.

## Sign in

1. Generate fresh, unpredictable `state`, `nonce`, and a PKCE verifier with your client library. Keep them in a short-lived, browser-bound session. Start authorization with `response_type=code`, `code_challenge_method=S256`, the challenge, and the exact registered `redirect_uri`. Request `openid profile email` if you need identity and profile fields.
2. On callback, validate `state` and handle provider errors. Exchange the code using the original redirect URI and verifier. Send client authentication if confidential. Don't forward browser cookies to the token endpoint.
3. Validate the ID token signature against the discovered JWKS, plus issuer, audience, nonce and expiry. Use the verified issuer and `sub` as the identity key. The `email` claim is the stored account address, not the Google login used that day. If using UserInfo, check that its `sub` matches the ID token.
4. Establish an app-local session. For provider logout, use the discovered end-session endpoint with `id_token_hint` and a registered `post_logout_redirect_uri`.

Better Auth apps can use `genericOAuth` with `discoveryUrl`, `clientId`, `clientSecret`, `authentication: "basic"`, `scopes: ["openid", "profile", "email"]` and `pkce: true`. Register the redirect the installed version actually sends: current 1.7 versions use `<baseURL><basePath>/callback/<providerId>`; older versions may use `/oauth2/callback/<providerId>`. Verify ID tokens with a library if your client adapter does not do so.

## Call an API on behalf of the user

For an RFC 8707 resource configured for the client, send its `resource` identifier on the authorization and token requests. That yields a signed access token; an access token issued without a resource is opaque. The API verifies the signature, exact issuer, expiry and its own audience before applying authorization. An OpenID request may also include the UserInfo audience. Use access tokens, not ID tokens, as API credentials. If requesting `offline_access`, store refresh tokens server-side and replace them on rotation.
