# Changelog

## v0.1.0 — 2026-12-23

- First tagged release. Tags the current main, including the issuer move below. Nothing breaks; pin this tag to stay on a known version.

## 2026-12-19 — Sign in with Sherwood issuer move

- The hosted issuer moved to `https://oidc.sherwoodcallaway.com`. Use the new origin for discovery, JWKS and OAuth endpoints, and require an exact issuer match.
- `https://auth.sherwoodcallaway.com` only forwards `/` and `/sign-in` bookmarks, without the query string. Protocol endpoints return `410` there; the old origin is not a second issuer.
- Self-hosted installations still use their own `PUBLIC_URL`; no default changed.
