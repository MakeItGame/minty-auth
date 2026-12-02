# Privacy commitments

Nullsign exists to prove that you are the same person as last time, and
nothing more. This page lists exactly what it keeps. Any change to it is made
in public, in this repository.

## What Nullsign stores

| Record | What it contains | How long |
| --- | --- | --- |
| Account | A random 32-byte ID and the day it was created | Until you delete it |
| Passkey | Credential ID, public key, signature counter, transport hints, backup flags, an optional nickname you choose, the day it was added | Until you remove it |
| Site | The site's client ID, name, redirect addresses, the hash of its client secret, the value its user IDs are derived from (normally its host name), and the day it was added | While the site is registered |

That is all. There is no session record and no record of sign-ins: every
login asks for your passkey.

A few things are held briefly in the server's memory only, never on disk or
in the database, and are forgotten on restart:

- a pending passkey prompt (2 minutes, used once);
- after you sign in to a site, a one-time login code for that site, kept as a
  hash (60 seconds, deleted on first use);
- the site's access token, kept as a hash, which only lets the site ask for
  your per-site ID again (5 minutes);
- after you sign in on the account page, a 10-minute permission for that open
  tab to manage your passkeys. The tab keeps it in memory too: no cookie, no
  browser storage, gone on reload.

The name you give a passkey when you create it (such as "Work laptop")
stays on your device and is never sent to Nullsign. A nickname you set on
the account page is stored, as listed above.

## What Nullsign never stores

- Your IP address, in the database or in logs.
- Your browser, operating system, language or screen details.
- The make or model of your security key or phone (passkeys are registered
  with attestation `none`).
- Which sites you sign in to, or when. There is no login history.
- Your email address, name, phone number or any other contact detail.
- Exact times on long-lived records. A day is enough.

## What sites receive

Each site receives one value: a user ID (`sub`) made only for that site. It is
computed from a secret key and your account ID, so different sites see
different IDs and cannot match you up by comparing them. Sites receive no
email, name or other claim, because none exist.

## Logs

Application logs record only the event and the site, for example
`authorize ok client=abc`. They never contain your account ID, your per-site ID or
your IP address. Error reports are stripped of request headers and bodies.

## What we can't control: CDNs and tunnels

Some operators put Nullsign behind a CDN or tunnel such as Cloudflare. That
service handles the connection before it reaches Nullsign, so **it can see
your IP address and which site sent you to log in**, and keeps its own logs
under its own privacy policy (for Cloudflare, its
[privacy policy](https://www.cloudflare.com/privacypolicy/)). Nullsign does
not receive or store your IP address from it.

## Losing your passkeys

Because nothing else about you is stored, there is no way to recover an
account if every passkey is lost. Add a second passkey on another device, or
use a passkey that syncs (such as iCloud Keychain, Google Password Manager or
a password manager).

## Deleting your account

Removing your last passkey deletes your account. Nothing about it remains.
