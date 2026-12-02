# Connecting a website to Nullsign

This guide is for site owners who want their visitors to sign in with Nullsign
Auth. Nullsign is a standard OpenID Connect provider, so you use an ordinary
OIDC library and a handful of settings. No Nullsign-specific SDK is needed.

If you run Nullsign yourself, the operator side (installing it and running
the admin commands) is in [deployment.md](deployment.md).

## What your site gets, and what it doesn't

Read this first, because it shapes your user model.

- **One stable user ID per person, made only for your site.** It arrives as
  the `sub` claim, a 43-character string such as
  `1SanbUYyaZr11u3GS5qH3kR2_5GQf_QsxnPAHBTtOLM`. Use it as the key for the
  person's account in your database. Another site gets a different `sub` for
  the same person, so sites can't match people up.
- **No email, name, picture or phone number. Ever.** The only scope is
  `openid`. If your library asks for `profile` or `email`, those scopes are
  ignored and the claims never appear. If your site needs an email address,
  ask the person for it on your own site after they sign in.
- **No Nullsign session.** Every sign-in asks for a passkey, so `prompt=none`
  (silent sign-in) always comes back with `error=login_required`. Keep your
  own session (a cookie on your site) after the sign-in, as you would after a
  password login.
- **No logout endpoint.** Signing out means ending your own session. There is
  nothing at Nullsign to sign out of.
- **No refresh tokens.** The access token lasts 5 minutes and is only useful
  at the UserInfo endpoint, which returns the same `sub`. You usually don't
  need it at all: the ID token already has everything.
- **No consent screen.** The person sees the name of your site and the host
  they'll return to, uses their passkey, and is sent straight back.

## Step 1: get your site registered

Sites are added by the Nullsign operator only. If the operator has set a
contact, it is linked in the footer of their Nullsign pages ("Want this
sign-in on your site?"). Send them:

1. **Your site's name**, as people should see it on the sign-in page, for
   example `Example Blog`.
2. **Every redirect URI** (callback address) your site will use, written out
   in full. They are compared exactly, character for character, so
   `https://example.com/auth/callback` and `https://example.com/auth/callback/`
   are different. Rules:
   - `https://` only, except `http://localhost`, `http://127.0.0.1` and
     `http://[::1]` for development.
   - No `#fragment`, no user name or password in the URL.
   - Up to 20 per site. Put your development and production addresses on the
     **same** registration, so a person keeps the same `sub` in both.
3. **Whether your site can keep a secret.** A site with a server (PHP, Node,
   Python, Rails, Next.js server code and so on) is *confidential* and gets a
   client secret. An app that runs entirely in the browser or on a phone is
   *public*: it has no secret and relies on PKCE alone.

The operator runs, for example:

```sh
nullsign site add --name "Example Blog" \
  --redirect-uri https://blog.example.com/auth/callback \
  --redirect-uri http://localhost:3000/auth/callback
```

and sends you back a **client ID** and, for a confidential site, a **client
secret**. The secret is shown once and Nullsign keeps only a hash of it.
Store it like a password (an environment variable or your secrets manager,
never in your repository). If it leaks, ask for a new one: the operator runs
`nullsign site new-secret <client_id>` and the old secret stops working at
once.

> **About your users' IDs.** The `sub` your site sees is derived from the host
> of your first `https` redirect URI (`blog.example.com` above). Adding or
> changing redirect URIs later doesn't change anyone's `sub`. A registration
> with only `localhost` addresses gets IDs of its own that won't carry over to
> production, so register your production address from the start if you can.

## Step 2: configure your OIDC library

The examples below use `https://auth.example.com`. Replace it with the
address of the Nullsign server you are connecting to.

| Setting | Value |
| --- | --- |
| Issuer | `https://auth.example.com` |
| Discovery URL | `https://auth.example.com/.well-known/openid-configuration` |
| Client ID | from the operator |
| Client secret | from the operator (confidential sites only) |
| Scope | `openid` |
| Response type | `code` (authorization code flow) |
| PKCE | **required**, method `S256` |
| Token endpoint authentication | `client_secret_basic` (default in most libraries) or `client_secret_post`; `none` for public sites |
| ID token signing algorithm | `ES256` |

Most libraries only need the discovery URL, client ID, secret and redirect
URI; they read everything else from discovery. Make sure PKCE is turned on:
requests without `code_challenge_method=S256` are sent back with
`error=invalid_request`.

For reference, the endpoints are:

| Endpoint | URL |
| --- | --- |
| Authorization | `https://auth.example.com/authorize` |
| Token | `https://auth.example.com/token` |
| UserInfo | `https://auth.example.com/userinfo` |
| Keys (JWKS) | `https://auth.example.com/jwks.json` |

### Node.js with `openid-client`

Tested with openid-client v6. It works with Express, Fastify or any other
Node server.

```js
import * as client from 'openid-client';

const config = await client.discovery(
  new URL('https://auth.example.com'),
  process.env.NULLSIGN_CLIENT_ID,
  process.env.NULLSIGN_CLIENT_SECRET,
);
const redirect_uri = 'https://blog.example.com/auth/callback';

// GET /login
app.get('/login', async (req, res) => {
  const code_verifier = client.randomPKCECodeVerifier();
  const nonce = client.randomNonce();
  const state = client.randomState();
  // Keep these in a short-lived, httpOnly cookie or your session store.
  req.session.nullsign = { code_verifier, nonce, state };
  const url = client.buildAuthorizationUrl(config, {
    redirect_uri,
    scope: 'openid',
    code_challenge: await client.calculatePKCECodeChallenge(code_verifier),
    code_challenge_method: 'S256',
    nonce,
    state,
  });
  res.redirect(url.href);
});

// GET /auth/callback
app.get('/auth/callback', async (req, res) => {
  const { code_verifier, nonce, state } = req.session.nullsign ?? {};
  delete req.session.nullsign;
  const currentUrl = new URL(req.originalUrl, 'https://blog.example.com');
  const tokens = await client.authorizationCodeGrant(config, currentUrl, {
    pkceCodeVerifier: code_verifier,
    expectedNonce: nonce,
    expectedState: state,
    idTokenExpected: true,
  });
  const { sub } = tokens.claims();
  const user = await findOrCreateUserByNullsignSub(sub); // your code
  req.session.userId = user.id;                         // your own session
  res.redirect('/');
});
```

### Next.js with Auth.js (NextAuth v5)

Add Nullsign as a custom OIDC provider. The `profile` callback matters:
without it Auth.js looks for `name`, `email` and `image`, which never come.

```ts
// auth.ts
import NextAuth from 'next-auth';

export const { handlers, auth, signIn, signOut } = NextAuth({
  providers: [
    {
      id: 'nullsign',
      name: 'Nullsign',
      type: 'oidc',
      issuer: 'https://auth.example.com',
      clientId: process.env.AUTH_NULLSIGN_ID,
      clientSecret: process.env.AUTH_NULLSIGN_SECRET,
      authorization: { params: { scope: 'openid' } },
      checks: ['pkce', 'state', 'nonce'],
      profile(profile) {
        return { id: profile.sub };
      },
    },
  ],
  session: { strategy: 'jwt' },
});
```

Register `https://your-site/api/auth/callback/nullsign` as the redirect URI. If
you use a database adapter, check that its user table allows a missing email.

### Python with Authlib (Flask)

Tested as written, with Authlib 1.x.

```python
from authlib.integrations.flask_client import OAuth
from flask import Flask, redirect, session, url_for

app = Flask(__name__)
app.secret_key = "..."  # your own session key
oauth = OAuth(app)
oauth.register(
    "nullsign",
    server_metadata_url="https://auth.example.com/.well-known/openid-configuration",
    client_id="...",       # from the operator
    client_secret="...",   # from the operator
    client_kwargs={"scope": "openid", "code_challenge_method": "S256"},
)

@app.route("/login")
def login():
    return oauth.nullsign.authorize_redirect(url_for("callback", _external=True))

@app.route("/auth/callback")
def callback():
    token = oauth.nullsign.authorize_access_token()  # checks state, nonce, signature
    sub = token["userinfo"]["sub"]
    session["user_id"] = find_or_create_user_by_nullsign_sub(sub)  # your code
    return redirect("/")
```

Django (with Authlib's Django client) and FastAPI/Starlette (with Authlib's
Starlette client) take the same `register(...)` settings.

### Any other language

Any certified OpenID Connect relying-party library works. Look for one that
supports discovery, the authorization code flow and PKCE. If you write it by
hand, the flow is:

1. Make a random `code_verifier` (43 to 128 characters of `A-Z a-z 0-9 - . _ ~`),
   a random `state` and a random `nonce`, and remember them for this browser.
2. Send the browser to
   `https://auth.example.com/authorize?response_type=code&client_id=…&redirect_uri=…&scope=openid&state=…&nonce=…&code_challenge=BASE64URL(SHA256(code_verifier))&code_challenge_method=S256`.
3. The browser comes back to your redirect URI with `code`, `state` and
   `iss=https://auth.example.com`. Check that `state` matches and `iss` is
   exactly that value.
4. Within 60 seconds, `POST` to `https://auth.example.com/token` with
   `Content-Type: application/x-www-form-urlencoded` and
   `grant_type=authorization_code`, `code`, `redirect_uri` (the same one) and
   `code_verifier`, authenticating with HTTP Basic (`client_id:client_secret`).
   A public site sends `client_id` in the body instead and no secret.
5. Validate the `id_token`: an ES256 JWT whose key is in the JWKS (pick it by
   `kid`). Check `iss`, that `aud` is your client ID, that `exp` is in the
   future and that `nonce` matches. Then use `sub`.

## Step 3: use `sub` well

- **Store `sub` as an opaque string**, unique per user, and look people up by
  it. Don't parse it.
- **Existing accounts:** if your site already has accounts (with passwords,
  say), let a signed-in person click "Link Nullsign" and store the `sub` on
  their existing row. Don't try to match people by email; there is none.
- **Account deleted at Nullsign:** if a person removes their last passkey,
  their Nullsign account is gone. If they sign up again they get a new `sub` and
  look like a new person to your site. Let them link it to their old account
  the same way as above if that matters to you.
- **Sign-in button:** "Sign in with Nullsign" is clear. On the Nullsign page
  people can also create an account on the spot, so you don't need a separate
  "Sign up" button. If you want one anyway, add `prompt=create` to the
  authorization request and the page opens on account creation.

## Things that can go wrong

| What you see | Why | Fix |
| --- | --- | --- |
| The Nullsign page says "This link doesn't work … not registered" | Wrong `client_id` | Check the client ID you were given |
| The Nullsign page says it stopped "to keep you safe" | The `redirect_uri` isn't registered exactly as sent | Compare character by character, including trailing `/`, port and `http`/`https`; ask the operator to add it |
| Back at your site with `error=invalid_request` | Usually PKCE missing or not `S256` | Turn on PKCE in your library; `error_description` says what's wrong |
| `error=invalid_scope` | `openid` isn't in the scope | Ask for `scope=openid` |
| `error=login_required` | You sent `prompt=none` | Nullsign has no session; drop `prompt=none` |
| `error=access_denied` | The person pressed "Cancel and go back" | Show your normal signed-out page |
| Token endpoint `invalid_client` (401) | Wrong secret, a secret sent by a public site, or two authentication methods at once | Use one method; ask for a new secret if needed |
| Token endpoint `invalid_grant` | Code older than 60 seconds, already used, issued to another site, `redirect_uri` different from the one in step 2, or wrong `code_verifier` | Exchange the code once, straight away, with the same `redirect_uri` and the verifier from the same browser |
| ID token rejected by your library | Clock far off, or an old cached JWKS | Sync your server clock; let the library re-fetch the JWKS when it sees an unknown `kid` |

Nullsign never logs who signed in, so the operator can see only that a
sign-in for your client ID succeeded or was refused and why. Debug on your
side first.

## Before you go live: checklist

- [ ] Discovery URL, client ID and secret come from configuration, not code.
- [ ] PKCE (`S256`), `state` and `nonce` are all used and checked.
- [ ] Your user table is keyed by `sub` and doesn't require an email.
- [ ] Your own session cookie is `Secure`, `HttpOnly` and `SameSite=Lax`.
- [ ] Your privacy policy says you use Nullsign and receive only a per-site
      user ID.
- [ ] You tried: a new person signing up, the same person signing in again
      (same `sub`), and pressing Cancel.
