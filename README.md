# Nullsign

Nullsign is a single sign-on service that lets websites log people in with
**passkeys only** (FIDO2 / WebAuthn) and that **does not collect metadata**
about the people using it.

You run it on your own server, at an address such as `https://auth.example.com`,
and it speaks standard
[OpenID Connect](https://openid.net/connect/), so a site can integrate it with
an ordinary OIDC library.

> Status: early development. Nothing here is ready for real users yet.

## What makes it different

- **Passkeys are the only way in.** No passwords, email links or SMS codes.
- **No profile data.** The only scope is `openid`. There is no email, name or
  phone claim to request, because Nullsign never asks for them.
- **A different user ID for every site.** Each site receives its own `sub`,
  so two sites cannot link a person by comparing IDs.
- **Nothing that identifies or locates you is stored.** No IP addresses, no
  browser details, no authenticator make or model, no login history.
- **No recovery backdoor.** If you lose every passkey, the account is gone.
  Register a second passkey on another device.

The full list of what is and isn't stored is in [PRIVACY.md](PRIVACY.md), and
the design is summarized in [docs/design.md](docs/design.md).

## For site owners

Sites are added by the operator only, to keep bad actors out. Once registered,
point your OIDC library at the discovery document:

```
https://auth.example.com/.well-known/openid-configuration
```

Use the authorization code flow with PKCE (S256). Expect only `sub` in the ID
token, and keep your own session after login. The full walkthrough, with
examples for Node.js, Next.js and Python, is in
[docs/connect-a-site.md](docs/connect-a-site.md).

## Building

Nullsign is written in Rust and uses PostgreSQL.

```sh
cargo build
cargo test   # database tests run when DATABASE_URL is set, and are skipped otherwise
```

To try it locally, point it at a PostgreSQL database and run it on
`localhost`, which browsers treat as a secure origin for passkeys:

```sh
docker run -d --name nullsign-db -e POSTGRES_USER=nullsign -e POSTGRES_PASSWORD=nullsign \
  -e POSTGRES_DB=nullsign -p 5432:5432 postgres:16
openssl rand -base64 32 > hmac_key   # the per-site ID key; back it up for real use
export DATABASE_URL=postgres://nullsign:nullsign@localhost/nullsign
NULLSIGN_HMAC_KEY_FILE=hmac_key NULLSIGN_RP_ID=localhost NULLSIGN_ORIGIN=http://localhost:8080 \
cargo run
```

Then open <http://localhost:8080>. Migrations run on start-up, and the first
token-signing key is created in `keys/`. To try signing in from a site,
register one with the admin commands (`cargo run -- help` lists them):

```sh
cargo run -- site add --name "Local test" --redirect-uri http://localhost:3000/callback
```

| Variable | Default | Meaning |
| --- | --- | --- |
| `DATABASE_URL` | (required) | PostgreSQL connection string |
| `NULLSIGN_RP_ID` | (required) | WebAuthn RP ID. Never change it once users exist. |
| `NULLSIGN_HMAC_KEY_FILE` | (required) | File with the 32-byte per-site ID key, raw or base64. Never change or lose it. |
| `NULLSIGN_KEYS_DIR` | `keys` | Writable directory for token-signing keys. Created with a first key if empty. |
| `NULLSIGN_ISSUER` | `NULLSIGN_ORIGIN` | OpenID Connect issuer |
| `NULLSIGN_ORIGIN` | `https://<NULLSIGN_RP_ID>` | The origin pages are served from |
| `NULLSIGN_LISTEN` | `127.0.0.1:8080` | Listen address |
| `NULLSIGN_DISPLAY_NAME` | `Nullsign` | Name shown on the pages and in passkey prompts, up to 40 characters. Safe to change. |
| `NULLSIGN_CONTACT` | (none) | Email address or `https://` URL where site owners can ask to have their site added. Shown as a link in the footer when set. Safe to change. |

## Deploying

Nullsign is one Docker Compose file: PostgreSQL and Nullsign, with
secrets created on first start. On any Linux server with Docker (amd64 or
arm64), with the domain pointing at it and ports 80 and 443 free:

```sh
printf 'NULLSIGN_DOMAIN=auth.example.com\nCOMPOSE_PROFILES=https\n' > .env
docker compose up -d
```

`COMPOSE_PROFILES=https` adds a bundled Caddy that gets a Let's Encrypt
certificate. If you already run a reverse proxy, leave it out and forward to
`NULLSIGN_PORT` instead. The full guide, including reverse proxy examples,
backups and upgrades, is [docs/deployment.md](docs/deployment.md).

## Roadmap

1. Repo basics: license, privacy page, CI (this milestone)
2. Passkey core: sign-up, sign-in and passkey management
3. OIDC provider endpoints, per-site `sub`, admin tool for adding sites
4. Deployment: multi-arch Docker image, single Compose file, backups
5. Demo site and integration guide
6. Hardening and an external security review

## Security

Please report vulnerabilities privately, as described in
[SECURITY.md](SECURITY.md).

## Author

Nullsign was created by Minty ([@MakeItGame](https://github.com/MakeItGame)).

## License

Copyright (C) 2026 Minty

Nullsign is free software under the
[GNU Affero General Public License v3.0](LICENSE). If you run a modified
version as a service, you must offer its source code to its users.
