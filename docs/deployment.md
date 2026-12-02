# Deploying Nullsign

Nullsign ships as one Docker Compose file. On any Linux server with Docker,
you set your domain and run `docker compose up -d`. HTTPS comes either from
the Caddy server bundled in the same file, or from a reverse proxy you
already run.

Passkeys only work over HTTPS, so pick one:

| Your server | Use |
| --- | --- |
| Plain server, nothing else listening on ports 80 and 443 | [Built-in HTTPS](#option-a-built-in-https): one extra line in `.env` |
| Already runs nginx, Nginx Proxy Manager, Traefik, Caddy or similar | [Your own reverse proxy](#option-b-your-own-reverse-proxy) |

## What you get

[`compose.yaml`](../compose.yaml) starts:

- **`db`**: PostgreSQL 16, on a private network with no internet access.
- **`nullsign`**: the service itself, listening on plain HTTP at
  `NULLSIGN_PORT` (default `127.0.0.1:8080`) for your reverse proxy. It runs as
  a non-root user with a read-only filesystem.
- **`caddy`** (only with built-in HTTPS): serves `https://<NULLSIGN_DOMAIN>`
  on ports 80 and 443 with a free, automatically renewed Let's Encrypt
  certificate. It keeps no access log.
- **`init`**: runs before the others on every start, creates the secrets the
  first time (the per-site ID key and the database password), fixes file
  permissions, and exits. It never replaces a secret that already exists.

All data lives in Docker volumes: `db`, `keys` (token-signing keys) and
`secrets`. Database migrations run automatically when Nullsign starts.

## Requirements

- A Linux server (amd64 or arm64, so a Raspberry Pi works too) with
  [Docker Engine and the Compose plugin](https://docs.docker.com/engine/install/).
- A domain or subdomain for Nullsign, for example `auth.example.com`.
  **Choose it carefully.** Every passkey is bound to it, so it can never
  change once people have accounts.
- For built-in HTTPS: the domain's DNS record pointing at the server, and
  ports 80 and 443 open to the internet. For your own proxy: a proxy that
  serves the domain over HTTPS.
- A correct clock (NTP). Login tokens are valid for minutes, so a wrong
  clock breaks sign-ins.

## Install

1. Make a folder and get the files. Either clone the repository:

   ```sh
   git clone https://github.com/MakeItGame/nullsign.git /opt/nullsign
   cd /opt/nullsign
   ```

   or download just the three files you need:

   ```sh
   mkdir -p /opt/nullsign && cd /opt/nullsign
   base=https://raw.githubusercontent.com/MakeItGame/nullsign/main
   curl -fsSLO $base/compose.yaml
   curl -fsSLO $base/backup.sh && chmod +x backup.sh
   curl -fsSL $base/.env.example -o .env
   ```

2. Edit `.env` (copy it from `.env.example` if you cloned). Set your domain:

   ```sh
   NULLSIGN_DOMAIN=auth.example.com
   ```

   Then either turn on built-in HTTPS:

   ```sh
   COMPOSE_PROFILES=https
   ```

   or, if you have your own reverse proxy, leave that line out and set the
   port it should forward to (see
   [Choosing NULLSIGN_PORT](#choosing-nullsign_port)):

   ```sh
   NULLSIGN_PORT=127.0.0.1:8080
   ```

   Optionally set
   `NULLSIGN_DISPLAY_NAME` to the name your visitors should see on the pages
   and in passkey prompts (default `Nullsign`). You can change it any time.

   Optionally set `NULLSIGN_CONTACT` to an email address or an `https://`
   page where website owners can ask you to add their site, for example
   `NULLSIGN_CONTACT=admin@example.com`. The footer then shows "Want this
   sign-in on your site?" with a link to it. Leave it out to show nothing.

3. Start it:

   ```sh
   docker compose up -d
   docker compose ps
   docker compose logs nullsign
   ```

   `db` should be `healthy`, `init` `exited (0)`, and the log should end with
   `nullsign listening on 0.0.0.0:8080 for https://auth.example.com`. With
   built-in HTTPS, `caddy` should be running too; it gets the certificate
   within a minute (`docker compose logs caddy` shows `certificate obtained
   successfully`).

4. **Back up the per-site ID key now.** Every site gets a different user ID
   for the same person, computed from this key. If it is lost, every user
   gets a new ID at every site, and sites can no longer recognize anyone.
   Print it once:

   ```sh
   docker compose run --rm --no-deps --entrypoint cat init /secrets/hmac_key
   ```

   Save the 44 characters in your password manager, or on paper, somewhere
   that isn't this server. The nightly backups include it too, but this is
   the copy that survives if everything else is lost.

## Option A: built-in HTTPS

With `COMPOSE_PROFILES=https` in `.env`, that's it. Check:

- The domain's DNS `A` (and `AAAA`, if you use IPv6) record points at this
  server.
- Ports 80 and 443 are open in your firewall or cloud provider's security
  group. Port 80 is needed for Let's Encrypt and redirects to HTTPS.
- Nothing else on the server uses ports 80 or 443.

The bundled Caddy writes no access log, switches off its request error log
(which would contain visitors' addresses), and removes `X-Forwarded-For` and
`X-Real-IP` before passing requests on, so Nullsign never even receives the
visitor's address. Certificates are kept in the `caddy_data` volume and renew
by themselves.

Nullsign is still also published on `NULLSIGN_PORT` (default
`127.0.0.1:8080`, only reachable from the server itself), which is handy for
checks. Nothing else needs to change.

## Option B: your own reverse proxy

Point your proxy at Nullsign's port over plain HTTP, serve
`https://<NULLSIGN_DOMAIN>` with a valid certificate, and:

- **turn off access logging for this host.** Access logs record visitors' IP
  addresses and browsers, which Nullsign promises not to keep.
- **don't cache** anything for this host.
- don't add analytics or script injection.

Nullsign doesn't read `X-Forwarded-For`, `X-Real-IP`, `CF-Connecting-IP` or
any other client header, so there are no trusted-proxy settings to get right,
and it doesn't need forwarded headers at all. Removing them at the proxy is
still a good idea where your proxy makes that easy.

### Choosing NULLSIGN_PORT

`NULLSIGN_PORT` is either `port` or `address:port` on the host.

| Your proxy runs | Set `NULLSIGN_PORT` to | Proxy forwards to |
| --- | --- | --- |
| Directly on the host | `127.0.0.1:8080` (the default) | `http://127.0.0.1:8080` |
| In Docker on the same host (for example Nginx Proxy Manager) | `172.17.0.1:8080` (the host's address on Docker's default bridge, reachable from any container but not from the internet) | `http://172.17.0.1:8080` |
| On another machine | `8080` | `http://<server-ip>:8080` |

The default `127.0.0.1` is the server's own loopback address. A proxy running
in a container has its own loopback, so it **can't** reach that: use
`172.17.0.1` instead. (Inside its container Nullsign always listens on
`0.0.0.0:8080`; `NULLSIGN_PORT` only controls where Docker publishes it.)

Pick any free port instead of 8080. Ports published by Docker bypass
firewalls such as `ufw`, so with a bare `8080`, make sure your router or
cloud firewall doesn't expose it to the internet.

### Nginx Proxy Manager

Add a proxy host:

- **Details:** domain `auth.example.com`, scheme `http`, forward hostname
  the address from the table above, forward port your `NULLSIGN_PORT` port.
  Leave **Cache Assets** off. Websockets support isn't needed.
- **SSL:** request a certificate, turn on **Force SSL** and **HTTP/2**.
- **Advanced:** add

  ```nginx
  access_log off;
  ```

### nginx

```nginx
server {
    listen 443 ssl;
    http2 on;
    server_name auth.example.com;
    # ssl_certificate and ssl_certificate_key as usual

    access_log off;

    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For "";
        proxy_set_header X-Real-IP "";
    }
}
```

### Caddy

```caddyfile
auth.example.com {
    reverse_proxy 127.0.0.1:8080 {
        header_up -X-Forwarded-For
        header_up -X-Real-IP
    }
}
```

Caddy writes no access log unless you add a `log` directive.

### Behind Cloudflare or another CDN

That works. Set Cloudflare's SSL mode to **Full (strict)**, bypass the cache
for the Nullsign host, and turn off features that rewrite pages or inject
scripts (Rocket Loader, Email Address Obfuscation, automatic Web Analytics,
Zaraz). They break the strict content security policy.

Also turn on **Always Use HTTPS** (SSL/TLS → Edge Certificates). Browsers
only offer passkeys on HTTPS pages, so a visit over plain `http://` fails
with a "passkeys need a secure connection" message. The page sends visitors
to `NULLSIGN_ORIGIN` when it can, but redirecting at Cloudflare is quicker
and also covers links to the API.

To check which version is running after `docker compose pull && docker
compose up -d`, compare the image's commit with the newest commit on `main`
(the `edge` image is published a few minutes after each merge):

```sh
docker compose images nullsign
docker image inspect ghcr.io/makeitgame/nullsign:edge \
  --format '{{index .Config.Labels "org.opencontainers.image.revision"}}'
```

Keep in mind that the CDN sees every visitor's IP address and browser and
keeps its own logs. Say so on your privacy page (see
[PRIVACY.md](../PRIVACY.md) for an example).

## Check that it works

```sh
curl https://auth.example.com/healthz                       # ok
curl https://auth.example.com/.well-known/openid-configuration
```

Open `https://auth.example.com`, create an account with a passkey, and sign
in with it.

Then check that nothing identifying is being logged:

```sh
docker compose logs | grep -E '([0-9]{1,3}\.){3}[0-9]{1,3}|Mozilla' | grep -v '0\.0\.0\.0'
```

This should print nothing. Check your reverse proxy's log folder the same
way.

## Adding sites

The admin commands are built into the same program. Run them in the running
container:

```sh
docker compose exec nullsign nullsign help
docker compose exec nullsign nullsign site add --name "Example" \
  --redirect-uri https://example.com/auth/callback
docker compose exec nullsign nullsign site list
```

What to ask site owners for, and how they connect, is in
[connect-a-site.md](connect-a-site.md).

## Privacy checklist

| Layer | Could log | In this setup |
| --- | --- | --- |
| Nullsign | Event names and outcomes only, by design | Nothing to configure |
| PostgreSQL | Connection details | `log_connections`, `log_disconnections` and `log_hostname` are off, and only Nullsign can reach it |
| Docker | Container output | `local` log driver, 3 × 5 MB per container |
| Built-in Caddy | Visitor IPs, browsers, URLs | No access log, error log off, forwarded IP headers removed |
| Your own reverse proxy | Visitor IPs, browsers, URLs | **Turn access logs off** for this host |
| CDN, if any | Everything about the connection | Out of your control: disclose it |

Don't add an error-reporting service, analytics or a logging sidecar.

## Backups

[`backup.sh`](../backup.sh), next to `compose.yaml`, writes two encrypted
files a day:

- `nullsign-db-YYYY-MM-DD.dump.age`: the whole database
- `nullsign-keys-YYYY-MM-DD.tar.age`: the signing keys and the secrets,
  including the per-site ID key

and deletes those older than `BACKUP_KEEP_DAYS` (14 by default).

Backups are encrypted with [age](https://age-encryption.org) to a public key.
Keep the private key **off the server**, so a stolen server or backup drive
doesn't expose the backups.

1. On your own computer: `age-keygen -o nullsign-backup-key.txt`. Store that file
   in your password manager. It prints a public key starting with `age1`.
2. On the server: install age (`apt install age`), then set
   `BACKUP_AGE_RECIPIENT` to that public key and `BACKUP_DIR` in `.env`.
3. Run it once by hand, then from root's crontab (`sudo crontab -e`):

   ```
   30 3 * * * /opt/nullsign/backup.sh
   ```

Copy the backups off the server regularly. They are encrypted, so any
storage will do.

### Restoring

On the new server, put `compose.yaml` and `.env` in place but don't start
anything yet. With the backup files and `nullsign-backup-key.txt` in the folder:

```sh
# 1. Keys and secrets
age -d -i nullsign-backup-key.txt nullsign-keys-YYYY-MM-DD.tar.age \
  | docker compose run --rm --no-deps -T --entrypoint tar init -C / -xpf -

# 2. Database
docker compose up -d --wait db
age -d -i nullsign-backup-key.txt nullsign-db-YYYY-MM-DD.dump.age \
  | docker compose exec -T db pg_restore -U nullsign -d nullsign --clean --if-exists

# 3. Everything else
docker compose up -d

shred -u nullsign-backup-key.txt
```

If only the per-site ID key is lost and no backup has it, restore it from
your offline copy before starting Nullsign:

```sh
echo 'PASTE-THE-44-CHARACTERS' \
  | docker compose run --rm --no-deps -T --entrypoint sh init -c 'cat > /secrets/hmac_key'
docker compose up -d
```

## Upgrades

```sh
cd /opt/nullsign
./backup.sh
docker compose pull
docker compose up -d
docker compose logs --tail 20 nullsign
```

If you cloned the repository, `git pull` first to get the latest
`compose.yaml`. If you downloaded it, download it again.

Image tags:

| Tag | Meaning |
| --- | --- |
| `edge` | Newest build of `main` |
| `sha-1a2b3c4` | One specific commit |
| `0.2.0`, `0.2` | Releases, once there are any |

Set `NULLSIGN_VERSION` in `.env` to pin one, so nothing changes until you
decide. Migrations only move forward: to go back to an older version,
restore the backup you took before upgrading.

**PostgreSQL major versions** (16 to 17) need a dump and restore: take a
backup, `docker compose down`, remove the database volume with
`docker volume rm nullsign_db`, change both `postgres:16-alpine` lines in
`compose.yaml`, then restore the database as above.

### Rotating the token-signing key

```sh
docker compose exec nullsign nullsign rotate-signing-key
docker compose restart nullsign
```

Old keys keep being published, so tokens already issued stay valid.
**Never** replace the per-site ID key or change `NULLSIGN_DOMAIN` once people
have accounts.

## Building the image yourself

The published image is `ghcr.io/makeitgame/nullsign` for amd64 and arm64.
To build from source instead, clone the repository and run:

```sh
docker compose build
docker compose up -d
```

## Troubleshooting

| Symptom | Check |
| --- | --- |
| `set NULLSIGN_DOMAIN in .env` | `.env` is missing or isn't next to `compose.yaml`. |
| `nullsign` restarts in a loop | `docker compose logs nullsign`. |
| Built-in HTTPS: no certificate, or the browser warns | `docker compose logs caddy`. Usually DNS doesn't point at the server yet, or port 80 or 443 is blocked or already in use. |
| `502 Bad Gateway` from your proxy | The proxy can't reach `NULLSIGN_PORT`. If the proxy runs in Docker, `127.0.0.1` is the proxy container itself: see [Choosing NULLSIGN_PORT](#choosing-nullsign_port). |
| The passkey prompt fails with a security error | The page must be opened at exactly `https://<NULLSIGN_DOMAIN>`. |
| Sites report "token not yet valid" or "expired" | The server's clock (`timedatectl`). |
| Pages look broken | Something in front is rewriting pages or caching them. |

## Files

| File | Purpose |
| --- | --- |
| [`compose.yaml`](../compose.yaml) | Everything Nullsign needs to run |
| [`.env.example`](../.env.example) | Settings template for `.env` |
| [`backup.sh`](../backup.sh) | Nightly encrypted backup |
| [`Dockerfile`](../Dockerfile) | Builds the image: cross-compiled Rust, distroless runtime, non-root user |
| [`.github/workflows/image.yml`](../.github/workflows/image.yml) | Builds the image on pull requests and publishes it from `main` and version tags |
