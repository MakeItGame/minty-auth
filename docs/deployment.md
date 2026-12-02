# Deploying Minty Auth

This guide takes a Raspberry Pi from a blank SD card to Minty Auth running at
`https://auth.minty.lu`, reachable through Cloudflare, with encrypted storage
and encrypted backups. It assumes no previous experience with Docker or
PostgreSQL. Every command is meant to be run on the Pi over SSH unless it says
otherwise.

> The OpenID Connect endpoints, the per-site-ID key and the admin tool arrive
> with the OIDC milestone ([issue #2](https://github.com/MakeItGame/minty-auth/issues/2)).
> Until that is merged, the steps that use them (the discovery URL check, the
> admin tool and key rotation) won't work yet, and the HMAC key file is
> simply unused.

## What you end up with

```
visitor ──HTTPS──▶ Cloudflare ──tunnel──▶ cloudflared ──▶ minty-auth ──▶ PostgreSQL
                                          └──────────── Docker on the Pi ───────────┘
```

- Three containers managed by Docker Compose: `cloudflared`, `minty-auth` and
  `db` (PostgreSQL 16). The files are in [`deploy/`](../deploy).
- No port is opened on your router or on the Pi. `cloudflared` makes an
  outgoing connection to Cloudflare, and visitors come in through it.
- Minty Auth and PostgreSQL sit on internal Docker networks with no internet
  access. Only `cloudflared` can reach the outside.
- The database, the token-signing keys and the per-site-ID key live on an
  encrypted SSD, not on the SD card.
- A nightly script writes encrypted backups that only a key kept off the Pi can
  open.

## What you need

- A Raspberry Pi 4 or 5 with at least 2 GB of RAM (4 GB is comfortable).
- A USB SSD for the data. SD cards wear out and are easy to lose data on.
- Optionally a second USB drive for backups.
- The `minty.lu` domain on a Cloudflare account (the free plan is enough).
- Your own computer, to hold the backup decryption key and the offline copy of
  the per-site-ID key.

## The no-metadata rules, and where they apply

Minty Auth promises not to keep IP addresses, browser details or login
history (see [PRIVACY.md](../PRIVACY.md)). The deployment has to keep that
promise too:

| Layer | What it could log | How this setup avoids it |
| --- | --- | --- |
| Minty Auth | Event names and outcomes only, by design | Nothing to configure |
| PostgreSQL | Connection details | `log_connections`, `log_disconnections` and `log_hostname` are off. Its only client is Minty Auth on a private network anyway. |
| cloudflared | Tunnel status | Runs at log level `warn`. It does not write access logs. |
| Docker | Container output | `local` log driver, rotated at 3 × 5 MB per container |
| Your router and the Pi | Incoming connections | There are none: the tunnel is outgoing only |
| Cloudflare | Visitor IP, browser, country, referring site | **Out of our control.** Disclosed in PRIVACY.md. Step 5 turns off every Cloudflare feature that adds tracking or passes extra details on. |

Do not add a reverse proxy, access logging, analytics or an error-reporting
service in front of or beside Minty Auth. If you ever need to debug traffic,
do it on a test instance.

---

## Step 1: Prepare the Pi

1. Flash **Raspberry Pi OS Lite (64-bit)** with Raspberry Pi Imager. It must be
   the 64-bit version: the Minty Auth image is built for `arm64`. In the
   Imager's settings, set a hostname, a user, and **enable SSH with public-key
   authentication only** (paste your computer's public key).
2. Boot the Pi, connect it to your network with a cable if you can, and log
   in with `ssh <user>@<hostname>.local`.
3. Update it and turn on automatic security updates:

   ```sh
   sudo apt update && sudo apt full-upgrade -y
   sudo apt install -y unattended-upgrades git age cryptsetup
   sudo dpkg-reconfigure -plow unattended-upgrades   # answer Yes
   ```

4. Make sure the clock is synchronized. Login tokens are only valid for a few
   minutes, so a wrong clock breaks sign-ins:

   ```sh
   timedatectl   # "System clock synchronized: yes"
   ```

5. Optionally, add a firewall that only allows SSH from your home network.
   Docker does not need any incoming port. Replace `192.168.1.0/24` with
   your network:

   ```sh
   sudo apt install -y ufw
   sudo ufw default deny incoming
   sudo ufw allow from 192.168.1.0/24 to any port 22 proto tcp
   sudo ufw enable
   ```

   Do **not** forward any port to the Pi on your router.

## Step 2: Install Docker

Use Docker's official convenience script, which installs Docker Engine and the
Compose plugin:

```sh
curl -fsSL https://get.docker.com -o get-docker.sh
sudo sh get-docker.sh
sudo docker run --rm hello-world   # should print "Hello from Docker!"
docker compose version             # should print v2 or later
```

The commands in this guide use `sudo docker`. You can add yourself to the
`docker` group instead, but that is equivalent to giving your user root.

## Step 3: Encrypt the SSD

Everything sensitive goes on the SSD, encrypted with LUKS. If the Pi or the
drive is stolen, the data can't be read without the passphrase.

> **This erases the SSD.** Check the device name carefully.

1. Plug in the SSD and find it:

   ```sh
   lsblk -o NAME,SIZE,MODEL,MOUNTPOINT
   ls -l /dev/disk/by-id/ | grep usb
   ```

   Use the `/dev/disk/by-id/usb-...` name rather than `/dev/sda`, because
   `sda` and `sdb` can swap between reboots. Below it is written as `$SSD`:

   ```sh
   SSD=/dev/disk/by-id/usb-YOUR_DRIVE_NAME_HERE
   ```

2. Encrypt and format it. Choose a long passphrase and store it in your
   password manager:

   ```sh
   sudo cryptsetup luksFormat "$SSD"
   sudo cryptsetup open "$SSD" minty
   sudo mkfs.ext4 -L minty /dev/mapper/minty
   sudo mkdir -p /srv/minty
   sudo mount /dev/mapper/minty /srv/minty
   ```

3. Create the folders Minty Auth uses. The `keys` folder and the HMAC key
   belong to user `65532`, which is the user Minty Auth runs as inside its
   container:

   ```sh
   sudo mkdir -p /srv/minty/data/postgres /srv/minty/data/keys \
                 /srv/minty/data/secrets /srv/minty/backups
   sudo chown 65532:65532 /srv/minty/data/keys
   sudo chmod 700 /srv/minty/data/keys /srv/minty/backups
   ```

The drive is **not** unlocked automatically at boot, on purpose: an
automatic unlock would need the key stored on the SD card, next to the drive.
After every reboot you unlock it by hand (see [Reboots](#reboots)). Until you
do, Docker Compose refuses to start the containers rather than quietly
creating an empty database on the SD card.

## Step 4: Create the secrets

There are four secrets. Only the first one is irreplaceable.

### The per-site-ID key (HMAC key)

Every site receives a different user ID for the same person, computed from
this key. **If it is lost, every user gets a new ID at every site, and sites
can no longer recognize anyone.** It is generated once and never changed.

```sh
sudo sh -c 'openssl rand -base64 32 > /srv/minty/data/secrets/hmac_key'
sudo chown 65532:65532 /srv/minty/data/secrets/hmac_key
sudo chmod 400 /srv/minty/data/secrets/hmac_key
```

Now make the one-time **offline copy**:

```sh
sudo cat /srv/minty/data/secrets/hmac_key
```

Write the 44 characters down on paper, or save them in your password manager,
and keep that copy somewhere safe that is not this Pi. Then clear your
terminal (`clear`). The nightly backups include it too, but this copy is the
one that survives if everything else is lost.

### The token-signing keys

Nothing to do. Minty Auth generates its first signing key in
`/srv/minty/data/keys` on first start, and the backups include it.

### The database password

```sh
openssl rand -base64 32 | tr -d '/+='
```

You'll paste this into `.env` in step 6. Only Minty Auth uses it, over the
private Docker network.

### The backup key

Backups are encrypted with [age](https://age-encryption.org). The private key
stays **on your own computer**, never on the Pi, so a stolen Pi or backup
drive does not expose the backups.

On **your computer** (install age with `brew install age`, `apt install age`
or from its website):

```sh
age-keygen -o minty-backup-key.txt
```

It prints a public key starting with `age1...`. Keep `minty-backup-key.txt`
in your password manager or on an encrypted drive. You'll paste the public
key into `.env` in step 6.

## Step 5: Set up Cloudflare

### Create the tunnel

1. In the Cloudflare dashboard, open **Zero Trust**, then **Networks** →
   **Tunnels**, and choose **Create a tunnel**.
2. Pick **Cloudflared**, name it `minty-auth`, and save.
3. On the install screen, choose **Docker**. The command shown ends with
   `--token eyJ...`. Copy only the token (the long `eyJ...` string). It goes
   into `.env` as `TUNNEL_TOKEN`. Treat it like a password.
4. Add a public hostname (the dashboard may call it a **published
   application route**):
   - Subdomain: `auth`, domain: `minty.lu`
   - Service type: `HTTP`, URL: `minty-auth:8080`

   `minty-auth` is the container's name on the Docker network. Plain HTTP is
   fine here: it only travels inside the Pi, and Cloudflare handles HTTPS for
   visitors.

Do **not** put Cloudflare Access (a Zero Trust login screen) in front of
`auth.minty.lu`. Visitors must reach Minty Auth directly.

### Turn off what adds tracking or changes pages

In the dashboard for the `minty.lu` zone:

| Where | Setting | Set to | Why |
| --- | --- | --- | --- |
| SSL/TLS → Edge Certificates | Always Use HTTPS | On | Passkeys only work over HTTPS |
| SSL/TLS → Edge Certificates | Minimum TLS Version | TLS 1.2 | |
| Rules → Settings → Managed Transforms | Remove visitor IP headers | On, if your plan offers it | Cloudflare then doesn't pass visitor IPs to the Pi at all |
| Rules → Settings → Managed Transforms | Add visitor location headers | Off | |
| Analytics & Logs → Web Analytics | Automatic setup for `auth.minty.lu` | Off | It injects a tracking script |
| Zaraz | | Off | Third-party tools injected into pages |
| Speed → Optimization | Rocket Loader | Off | Rewrites scripts and breaks the strict content security policy |
| Scrape Shield | Email Address Obfuscation | Off | Changes pages |
| Security → Bots | Bot Fight Mode | Off | Injects JavaScript challenges |
| Caching → Cache Rules | New rule: hostname equals `auth.minty.lu`, **Bypass cache** | Add | Login pages must never be cached |

Leave Logpush and Instant Logs off. Minty Auth already sends its own HSTS
header, so you don't need Cloudflare's HSTS setting.

Cloudflare still sees each visitor's IP address, browser and the site that
sent them, and keeps its own logs under its own policy. That is disclosed in
[PRIVACY.md](../PRIVACY.md). If you change any setting above, check the
privacy page still tells the truth.

## Step 6: Start Minty Auth

1. Get the deployment files:

   ```sh
   sudo git clone https://github.com/MakeItGame/minty-auth.git /opt/minty-auth
   cd /opt/minty-auth/deploy
   ```

2. Create `.env` from the example and fill it in:

   ```sh
   sudo cp env.example .env
   sudo chmod 600 .env
   sudo nano .env
   ```

   Set `POSTGRES_PASSWORD`, `TUNNEL_TOKEN` and `BACKUP_AGE_RECIPIENT` (your
   `age1...` public key). The other defaults match this guide. `.env` holds
   secrets: never commit it or copy it anywhere unencrypted.

3. Get the image. The image is published to GitHub Container Registry for
   `arm64` and `amd64`:

   ```sh
   sudo docker compose pull
   ```

   If this says `denied` or `unauthorized`, the package is still private:
   make it public on GitHub under **Packages → minty-auth → Package settings →
   Change visibility**, or log in once with
   `sudo docker login ghcr.io` using a personal access token that has
   `read:packages`.

   You can also build the image on the Pi instead (`sudo docker compose
   build`). It works, but compiling Rust on a Pi takes a long time.

4. Start everything:

   ```sh
   sudo docker compose up -d
   sudo docker compose ps
   ```

   All three containers should be `Up`, and `db` should be `healthy`.

## Step 7: Check that it works

```sh
sudo docker compose logs minty-auth
```

You should see `minty-auth listening on 0.0.0.0:8080 for https://auth.minty.lu`.
Database migrations run automatically on every start.

Then, from any computer:

```sh
curl https://auth.minty.lu/healthz                       # prints: ok
curl https://auth.minty.lu/.well-known/openid-configuration
```

Open `https://auth.minty.lu` in a browser, create an account with a passkey,
and sign in with it. On the Cloudflare tunnel page, the tunnel should show as
**Healthy**.

Finally, confirm that nothing identifying is being logged:

```sh
sudo docker compose logs | grep -E '([0-9]{1,3}\.){3}[0-9]{1,3}|Mozilla' \
  | grep -v '0\.0\.0\.0'
```

This should print nothing, apart from any Cloudflare server addresses in
`cloudflared` warnings.

## Adding sites

Sites are registered with Minty Auth's admin tool, which is built into the
same program. Run it inside the running container:

```sh
cd /opt/minty-auth/deploy
sudo docker compose exec minty-auth minty-auth --help
```

How to register a site and connect it is covered in the site integration
guide.

---

## Backups

### Nightly encrypted backups

[`deploy/backup.sh`](../deploy/backup.sh) writes two encrypted files a day
into `BACKUP_DIR`:

- `minty-auth-db-YYYY-MM-DD.dump.age`: the whole database
- `minty-auth-keys-YYYY-MM-DD.tar.age`: the signing keys and the HMAC key

and deletes those older than `BACKUP_KEEP_DAYS` (14 by default). Try it once
by hand, then schedule it:

```sh
sudo /opt/minty-auth/deploy/backup.sh
sudo crontab -e
```

and add:

```
30 3 * * * /opt/minty-auth/deploy/backup.sh
```

Backups on the same SSD protect against mistakes, not against losing the
SSD. Copy them somewhere else regularly, for example to a USB drive you keep
unplugged, or to your own computer:

```sh
# on your computer
scp '<user>@<hostname>.local:/srv/minty/backups/*' ./minty-backups/
```

They are encrypted, so they can sit on any drive or cloud storage. Without
the age private key, nobody (including you) can open them.

### Restoring

On a fresh or repaired Pi, do steps 1 to 3 and 5 to 6, but **don't start the
containers yet**. Then, with the backup files and your age private key on the
Pi (delete the key from the Pi afterwards):

```sh
cd /opt/minty-auth/deploy

# 1. Keys: signing keys and the HMAC key
sudo sh -c 'age -d -i minty-backup-key.txt minty-auth-keys-YYYY-MM-DD.tar.age \
  | tar -C /srv/minty/data -xpf -'

# 2. Database: start only PostgreSQL, then load the dump
sudo docker compose up -d db
age -d -i minty-backup-key.txt minty-auth-db-YYYY-MM-DD.dump.age \
  | sudo docker compose exec -T db pg_restore -U minty -d minty --clean --if-exists

# 3. Start the rest
sudo docker compose up -d

shred -u minty-backup-key.txt
```

If only the HMAC key was lost and no backup has it, restore it from your
offline copy:

```sh
sudo sh -c 'echo "PASTE-THE-44-CHARACTERS" > /srv/minty/data/secrets/hmac_key'
sudo chown 65532:65532 /srv/minty/data/secrets/hmac_key
sudo chmod 400 /srv/minty/data/secrets/hmac_key
```

Test a restore on a spare machine once in a while. A backup you have never
restored is a guess.

## Upgrades

### Minty Auth

1. Run a backup: `sudo /opt/minty-auth/deploy/backup.sh`
2. Update the deployment files: `cd /opt/minty-auth && sudo git pull`
3. If you pin a version, change `MINTY_VERSION` in `deploy/.env`.
4. Pull and restart:

   ```sh
   cd /opt/minty-auth/deploy
   sudo docker compose pull
   sudo docker compose up -d
   sudo docker compose logs --tail 20 minty-auth
   ```

Database migrations run on start. They only move forward, so to roll back to
an older version, restore the backup from step 1 and set the older
`MINTY_VERSION`.

Available image tags:

| Tag | Meaning |
| --- | --- |
| `edge` | Newest build of `main` |
| `sha-1a2b3c4` | One specific commit |
| `0.2.0`, `0.2` | Releases, once there are any |

Pinning a release or a `sha-` tag means nothing changes until you decide.

### cloudflared and PostgreSQL minor versions

`sudo docker compose pull && sudo docker compose up -d` also updates
`cloudflared` and PostgreSQL 16's minor releases (16.x). Do it monthly.

### PostgreSQL major versions

Moving from PostgreSQL 16 to 17 can't be done by changing the image tag: the
data files are not compatible. Do it with a dump and restore:

1. Run a backup.
2. `sudo docker compose down`
3. Move the old data aside: `sudo mv /srv/minty/data/postgres /srv/minty/data/postgres-16 && sudo mkdir /srv/minty/data/postgres`
4. Change `postgres:16-alpine` to `postgres:17-alpine` in `compose.yaml`.
5. Restore the database as in [Restoring](#restoring), step 2, then
   `sudo docker compose up -d`.
6. Once everything works, delete `/srv/minty/data/postgres-16`.

### The Pi itself

Unattended upgrades install security updates. Reboot when a kernel update
needs it, and remember to unlock the SSD afterwards.

## Reboots

After any reboot or power cut, unlock the SSD and start the containers:

```sh
sudo cryptsetup open /dev/disk/by-id/usb-YOUR_DRIVE_NAME_HERE minty
sudo mount /dev/mapper/minty /srv/minty
cd /opt/minty-auth/deploy && sudo docker compose up -d
```

Minty Auth is down until you do this. That is the price of not keeping the
disk key next to the disk.

## Rotating the token-signing key

Signing keys can be rotated with the admin tool; old keys keep being
published so tokens already issued stay valid. Restart afterwards:

```sh
sudo docker compose exec minty-auth minty-auth rotate-signing-key
sudo docker compose restart minty-auth
```

**Never** rotate or replace the HMAC key, and never change `MINTY_RP_ID` or
`MINTY_ORIGIN` once real people have accounts: every passkey is bound to
`auth.minty.lu`.

## Troubleshooting

| Symptom | Check |
| --- | --- |
| `bind source path does not exist` | The SSD isn't unlocked and mounted. See [Reboots](#reboots). |
| `minty-auth` restarts in a loop | `sudo docker compose logs minty-auth`. Usually a missing or unreadable `secrets/hmac_key` or `keys` folder: check the owner is `65532`. |
| Cloudflare error 1033 or 502 | `sudo docker compose logs cloudflared`. Check `TUNNEL_TOKEN` and that the hostname's service is `http://minty-auth:8080`. |
| Passkey prompt fails with a security error | The page must be opened at exactly `https://auth.minty.lu`. Check `MINTY_RP_ID` and `MINTY_ORIGIN` in `.env`. |
| Sign-in to a site fails with "token not yet valid" or "expired" | The Pi's clock: `timedatectl`. |
| Pages look broken | A Cloudflare feature is rewriting pages. Recheck the table in step 5. |

## Files

| File | Purpose |
| --- | --- |
| [`Dockerfile`](../Dockerfile) | Builds the image: cross-compiled Rust, distroless runtime, non-root user, no shell |
| [`deploy/compose.yaml`](../deploy/compose.yaml) | The three containers, networks and storage |
| [`deploy/env.example`](../deploy/env.example) | Template for `deploy/.env` |
| [`deploy/backup.sh`](../deploy/backup.sh) | Nightly encrypted backup |
| [`.github/workflows/image.yml`](../.github/workflows/image.yml) | Builds the image on every pull request and publishes it from `main` and version tags |
