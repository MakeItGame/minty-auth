# Design summary

This is the short version of the agreed design. It is the reference for
contributors; anything here that changes should change in a pull request.

## Decisions

| Area | Decision |
| --- | --- |
| Domain | `auth.minty.lu` is the OIDC issuer (`https://auth.minty.lu`) and the WebAuthn RP ID. It must never change once users exist, because passkeys are bound to it. |
| Protocol | OpenID Connect provider. Authorization code flow with PKCE (S256) required for every client. No implicit or hybrid flow. |
| Scopes and claims | `openid` only. ID token carries `iss`, `sub`, `aud`, `exp`, `iat`, `nonce`, `auth_time`, `acr`, `amr`. |
| Token signing | ES256 or EdDSA, published at the JWKS endpoint, rotated on a schedule. |
| Access tokens | 5 minutes, only for UserInfo (which returns only `sub`). No refresh tokens in v1. |
| Sessions | None at Minty Auth. Every login asks for a passkey. No logout endpoint. |
| Consent screen | None. Sites are vetted at registration and there is nothing to approve. |
| Site registration | Operator only, through an admin CLI. Exact-match HTTPS redirect URIs (`localhost` allowed for development). |
| Per-site user ID | `sub = HMAC-SHA256(server_key, sector_id || user_handle)`. Nothing per site is stored. `server_key` is generated once, backed up offline and never rotated. |
| Passkeys | Discoverable credentials, `userVerification: required`, `attestation: none`. ES256, EdDSA and RS256 accepted. Challenges are 32 random bytes, single use, 2-minute expiry. |
| Account page | Signing in with a passkey gives that tab a random 10-minute grant, held in server memory and in the page's JavaScript only (no cookie, no storage). It covers listing, adding, renaming and removing passkeys. It is not an SSO session and is never used for logins at sites. |
| Recovery | None. Losing every passkey loses the account. Removing the last passkey deletes the account. |
| Stack | Rust, PostgreSQL, Docker (arm64), Raspberry Pi behind Cloudflare Tunnel. |
| License | AGPL-3.0. |

## Data rules

What is stored and what is never stored is listed in [PRIVACY.md](../PRIVACY.md).
These rules are enforced in code review and, where possible, in tests:

- No IP address, user agent or other request metadata is written to the
  database or to logs.
- Log lines carry the event, client ID and outcome only.
- Long-lived records store dates at day precision.
- The HMAC key and token-signing keys live outside the database.

## Threats this design accepts

- Two colluding sites can still correlate a person by login timing.
- Cloudflare sees client IPs and referring sites.
- Cloned synced passkeys can't be detected (their counter is always 0).
- A compromised server can issue tokens for any account, as with any SSO.
- Losing the HMAC key without a backup changes every user's `sub` for good.
