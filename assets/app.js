// Nullsign pages. Plain JavaScript, no libraries, nothing loaded from
// anywhere else. The account-page grant lives only in this variable: it is
// never written to cookies or storage, so a reload forgets it.
'use strict';

(() => {
  // The name this server shows, set by the operator (NULLSIGN_DISPLAY_NAME).
  const NAME = document.querySelector('meta[name="service-name"]')?.content || 'Nullsign';
  // The address passkeys are bound to (NULLSIGN_ORIGIN). Browsers only offer
  // passkeys on that exact origin, and only over HTTPS (or localhost), so a
  // visit at any other address (plain HTTP, a LAN IP, the proxy's own port) is
  // sent there before anything else runs.
  const ORIGIN = document.querySelector('meta[name="service-origin"]')?.content || '';
  if (ORIGIN && ORIGIN !== location.origin && /^https?:\/\//.test(ORIGIN)) {
    location.replace(ORIGIN + location.pathname + location.search + location.hash);
    return;
  }
  const GRANT_MS = 10 * 60 * 1000;
  const CONDITIONAL_RESTART_MS = 110 * 1000;

  let grant = null;
  let grantTimer = null;
  let conditional = null;
  let busy = false;

  const $ = (id) => document.getElementById(id);
  const orb = $('orb');
  const statusEl = $('status');

  // ---------- base64url ----------

  const b64 = {
    encode(buffer) {
      const bytes = new Uint8Array(buffer);
      let binary = '';
      for (const b of bytes) binary += String.fromCharCode(b);
      return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
    },
    decode(text) {
      const base64 = text.replace(/-/g, '+').replace(/_/g, '/');
      const padded = base64 + '==='.slice((base64.length + 3) % 4);
      const binary = atob(padded);
      const bytes = new Uint8Array(binary.length);
      for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
      return bytes.buffer;
    },
  };

  // ---------- feedback ----------

  const MESSAGES = {
    NotAllowedError: 'The passkey prompt was closed or timed out.',
    InvalidStateError: 'This device already has a passkey for this account.',
    AbortError: 'Cancelled.',
    SecurityError: 'Passkeys only work on the real ' + NAME + ' address.',
    unsupported: 'This browser does not offer passkeys here. Check that passkeys are not turned off in its settings or by an extension.',
    insecure: 'Passkeys need a secure (HTTPS) connection. Open ' + (ORIGIN || 'this site over HTTPS') + ' and try again.',
    challenge_expired: 'That took too long. Please try again.',
    unknown_passkey: 'This passkey is not linked to an account. It may have been removed.',
    counter_regression: 'This passkey looks like a copy and was refused.',
    passkey_already_registered: 'That passkey is already registered.',
    account_deleted: 'This account no longer exists.',
    sign_in_required: 'Please sign in again.',
    user_not_verified: 'Your device did not confirm it was you (PIN or biometric).',
    wrong_origin: 'Passkeys only work on the real ' + NAME + ' address.',
    busy: 'The server is busy. Please try again in a moment.',
    database_unavailable: 'The server is having trouble. Please try again soon.',
    bad_nickname: 'Nicknames can be up to 64 characters.',
    unknown_site: 'The website that sent you here is not registered with ' + NAME + '.',
    bad_redirect_uri: 'The website asked to send you back to an address it has not registered, so ' + NAME + ' stopped to keep you safe.',
  };

  function say(text, tone) {
    statusEl.textContent = text || '';
    if (tone) statusEl.dataset.tone = tone; else delete statusEl.dataset.tone;
  }

  function setOrb(state) {
    // Restart the animation even if the state didn't change.
    orb.dataset.state = 'idle';
    void orb.offsetWidth;
    orb.dataset.state = state;
  }

  function explain(error) {
    const code = error && (error.code || error.name);
    return MESSAGES[code] || 'Something went wrong. Please try again.';
  }

  function fail(error) {
    if (error && error.name === 'AbortError' && error.quiet) return;
    setOrb('fail');
    say(explain(error), 'error');
  }

  // ---------- API ----------

  async function api(path, { method = 'POST', body, auth = false } = {}) {
    const headers = { Accept: 'application/json' };
    if (body !== undefined) headers['Content-Type'] = 'application/json';
    if (auth && grant) headers.Authorization = 'Bearer ' + grant;
    const response = await fetch('/api' + path, {
      method,
      headers,
      body: body === undefined ? undefined : JSON.stringify(body),
      credentials: 'omit',
      cache: 'no-store',
    });
    let data = {};
    try { data = await response.json(); } catch (_) { /* empty body */ }
    if (!response.ok) {
      const error = new Error(data.error || 'http_' + response.status);
      error.code = data.error;
      throw error;
    }
    return data;
  }

  // Returns null when passkeys can be used, or the reason they can't.
  // Browsers hide the passkey API entirely on insecure pages, so check that
  // first. Otherwise only navigator.credentials.create/get are required: a
  // password manager extension (such as Bitwarden) can provide passkeys even
  // where the browser's own PublicKeyCredential is missing or turned off, so
  // let the browser or extension answer instead of refusing up front.
  function passkeyProblem() {
    if (!window.isSecureContext) return 'insecure';
    const credentials = navigator.credentials;
    if (!credentials || typeof credentials.create !== 'function' || typeof credentials.get !== 'function') {
      return 'unsupported';
    }
    return null;
  }

  function passkeysSupported() {
    return passkeyProblem() === null;
  }

  function creationOptions(json, label) {
    const options = json.publicKey;
    options.challenge = b64.decode(options.challenge);
    options.user.id = b64.decode(options.user.id);
    // The label stays on this device: it is never sent to the server.
    const name = (label || '').trim() || NAME;
    options.user.name = name;
    options.user.displayName = name;
    options.excludeCredentials = (options.excludeCredentials || []).map((c) => ({ ...c, id: b64.decode(c.id) }));
    return options;
  }

  function requestOptions(json) {
    const options = json.publicKey;
    options.challenge = b64.decode(options.challenge);
    options.allowCredentials = [];
    return options;
  }

  function registrationJSON(credential) {
    const response = credential.response;
    return {
      id: credential.id,
      rawId: b64.encode(credential.rawId),
      type: credential.type,
      response: {
        clientDataJSON: b64.encode(response.clientDataJSON),
        attestationObject: b64.encode(response.attestationObject),
        transports: typeof response.getTransports === 'function' ? response.getTransports() : [],
      },
    };
  }

  function assertionJSON(credential) {
    const response = credential.response;
    return {
      id: credential.id,
      rawId: b64.encode(credential.rawId),
      type: credential.type,
      response: {
        clientDataJSON: b64.encode(response.clientDataJSON),
        authenticatorData: b64.encode(response.authenticatorData),
        signature: b64.encode(response.signature),
        userHandle: response.userHandle ? b64.encode(response.userHandle) : null,
      },
    };
  }

  // ---------- grant ----------

  function setGrant(value) {
    grant = value;
    clearTimeout(grantTimer);
    if (value) {
      grantTimer = setTimeout(() => {
        grant = null;
        if (currentView() === 'account') {
          route('/account', true);
          say('You were signed out after 10 minutes. Sign in again to continue.');
        }
      }, GRANT_MS);
    }
  }

  // ---------- views and navigation ----------

  const VIEWS = ['home', 'signup', 'signin', 'account', 'authorize'];

  function currentView() {
    return VIEWS.find((v) => !$('view-' + v).hidden);
  }

  function show(view) {
    for (const v of VIEWS) $('view-' + v).hidden = v !== view;
    if (view !== 'signin') stopConditional();
    const heading = $('view-' + view).querySelector('h1');
    if (heading) document.title = heading.textContent.replace(/\s+/g, ' ').trim() + ' · ' + NAME;
  }

  function route(path, replace) {
    if (location.pathname !== path) {
      if (replace) history.replaceState(null, '', path); else history.pushState(null, '', path);
    }
    say('');
    setOrb('idle');
    if (path === '/authorize') {
      show('authorize');
      startAuthorize();
    } else if (path === '/signup') {
      show('signup');
    } else if (path === '/account') {
      if (grant) {
        show('account');
        loadPasskeys();
      } else {
        show('signin');
        startConditional();
      }
    } else {
      show('home');
    }
  }

  document.addEventListener('click', (event) => {
    const link = event.target.closest('a[data-nav]');
    if (!link || event.metaKey || event.ctrlKey || event.shiftKey) return;
    event.preventDefault();
    route(new URL(link.href).pathname);
    $('main').focus({ preventScroll: true });
  });

  window.addEventListener('popstate', () => route(location.pathname, true));

  function lock(form, on) {
    busy = on;
    for (const el of form.querySelectorAll('button, input')) el.disabled = on;
  }

  // ---------- sign-up ----------

  $('signup-form').addEventListener('submit', async (event) => {
    event.preventDefault();
    if (busy) return;
    if (passkeyProblem()) return fail({ code: passkeyProblem() });
    const form = event.currentTarget;
    lock(form, true);
    try {
      const options = creationOptions(await api('/signup/start'), $('signup-label').value);
      setOrb('waiting');
      say('Follow the prompt on your device…');
      const credential = await navigator.credentials.create({ publicKey: options });
      const result = await api('/signup/finish', { body: registrationJSON(credential) });
      setGrant(result.grant);
      setOrb('ok');
      $('signup-label').value = '';
      route('/account');
      setOrb('ok');
      say('Account created. Welcome.', 'ok');
    } catch (error) {
      fail(error);
    } finally {
      lock(form, false);
    }
  });

  // ---------- sign-in ----------

  async function finishSignIn(credential) {
    const result = await api('/signin/finish', { body: assertionJSON(credential) });
    setGrant(result.grant);
    route('/account');
    setOrb('ok');
    say('Signed in.', 'ok');
  }

  function stopConditional() {
    if (conditional) {
      clearTimeout(conditional.timer);
      const abort = new Error('replaced');
      abort.name = 'AbortError';
      abort.quiet = true;
      conditional.controller.abort(abort);
      conditional = null;
    }
  }

  // Passkey autofill: the browser offers Nullsign passkeys in the field's
  // suggestions without a button press, where supported.
  async function startConditional() {
    stopConditional();
    const PKC = window.PublicKeyCredential;
    if (!passkeysSupported() || !PKC || typeof PKC.isConditionalMediationAvailable !== 'function') return;
    let available = false;
    try { available = await PKC.isConditionalMediationAvailable(); } catch (_) { /* no */ }
    if (!available || currentView() !== 'signin') return;

    const controller = new AbortController();
    const mine = { controller, timer: null };
    conditional = mine;
    // Challenges expire after 2 minutes, so fetch a fresh one before then.
    mine.timer = setTimeout(() => { if (conditional === mine) startConditional(); }, CONDITIONAL_RESTART_MS);
    try {
      const options = requestOptions(await api('/signin/start'));
      const credential = await navigator.credentials.get({
        publicKey: options,
        mediation: 'conditional',
        signal: controller.signal,
      });
      if (conditional !== mine) return;
      stopConditional();
      setOrb('waiting');
      await finishSignIn(credential);
    } catch (error) {
      if (conditional === mine) {
        stopConditional();
        if (error.name !== 'AbortError' && error.name !== 'NotAllowedError') fail(error);
      }
    }
  }

  $('signin-form').addEventListener('submit', async (event) => {
    event.preventDefault();
    if (busy) return;
    if (passkeyProblem()) return fail({ code: passkeyProblem() });
    const form = event.currentTarget;
    stopConditional();
    lock(form, true);
    try {
      const options = requestOptions(await api('/signin/start'));
      setOrb('waiting');
      say('Follow the prompt on your device…');
      const credential = await navigator.credentials.get({ publicKey: options });
      await finishSignIn(credential);
    } catch (error) {
      fail(error);
      if (currentView() === 'signin') startConditional();
    } finally {
      lock(form, false);
    }
  });

  // ---------- account page ----------

  let passkeys = [];

  function describe(passkey) {
    const parts = ['Added ' + passkey.created_on];
    parts.push(passkey.synced ? 'synced' : 'this device only');
    return parts.join(' · ');
  }

  function render() {
    const list = $('passkey-list');
    const template = $('passkey-item');
    list.replaceChildren();
    passkeys.forEach((passkey, index) => {
      const item = template.content.firstElementChild.cloneNode(true);
      const name = passkey.nickname || 'Passkey ' + (index + 1);
      item.querySelector('.passkey-name').textContent = name;
      item.querySelector('.passkey-meta').textContent = describe(passkey);
      const rename = item.querySelector('[data-action="rename"]');
      const remove = item.querySelector('[data-action="remove"]');
      rename.setAttribute('aria-label', 'Rename ' + name);
      remove.setAttribute('aria-label', 'Remove ' + name);
      rename.addEventListener('click', () => openRename(passkey));
      remove.addEventListener('click', () => openRemove(passkey, name));
      list.append(item);
    });
    $('single-warning').hidden = passkeys.length !== 1;
  }

  function signedOut(error) {
    if (error && (error.code === 'sign_in_required' || error.code === 'account_deleted')) {
      setGrant(null);
      route('/account', true);
      fail(error);
      return true;
    }
    return false;
  }

  async function loadPasskeys() {
    try {
      const result = await api('/account/passkeys', { method: 'GET', auth: true });
      passkeys = result.passkeys;
      render();
    } catch (error) {
      if (!signedOut(error)) fail(error);
    }
  }

  $('add-form').addEventListener('submit', async (event) => {
    event.preventDefault();
    if (busy) return;
    if (passkeyProblem()) return fail({ code: passkeyProblem() });
    const form = event.currentTarget;
    lock(form, true);
    try {
      const options = creationOptions(await api('/account/passkeys/start', { auth: true }), $('add-label').value);
      setOrb('waiting');
      say('Follow the prompt on the device that should hold the new passkey…');
      const credential = await navigator.credentials.create({ publicKey: options });
      await api('/account/passkeys/finish', { body: registrationJSON(credential), auth: true });
      $('add-label').value = '';
      setOrb('ok');
      say('Passkey added.', 'ok');
      await loadPasskeys();
    } catch (error) {
      if (!signedOut(error)) fail(error);
    } finally {
      lock(form, false);
    }
  });

  function openRename(passkey) {
    const dialog = $('rename-dialog');
    const input = $('rename-input');
    input.value = passkey.nickname || '';
    dialog.returnValue = '';
    dialog.onclose = async () => {
      if (dialog.returnValue !== 'save') return;
      try {
        await api('/account/passkeys/' + passkey.id, {
          method: 'PATCH',
          body: { nickname: input.value.trim() || null },
          auth: true,
        });
        say('Renamed.', 'ok');
        await loadPasskeys();
      } catch (error) {
        if (!signedOut(error)) fail(error);
      }
    };
    dialog.showModal();
    input.focus();
  }

  function openRemove(passkey, name) {
    const dialog = $('remove-dialog');
    const last = passkeys.length === 1;
    $('remove-title').textContent = last ? 'Delete your account?' : 'Remove passkey?';
    $('remove-text').textContent = last
      ? '"' + name + '" is your last passkey. Removing it deletes your account for good. Sites you signed in to will no longer recognise you.'
      : 'You will no longer be able to sign in with "' + name + '".';
    $('remove-confirm').textContent = last ? 'Delete account' : 'Remove';
    dialog.returnValue = '';
    dialog.onclose = async () => {
      if (dialog.returnValue !== 'remove') return;
      try {
        const result = await api('/account/passkeys/' + passkey.id, { method: 'DELETE', auth: true });
        if (result.account_deleted) {
          setGrant(null);
          route('/', true);
          setOrb('ok');
          say('Your account has been deleted. Nothing about it remains.', 'ok');
        } else {
          say('Passkey removed.', 'ok');
          await loadPasskeys();
        }
      } catch (error) {
        if (!signedOut(error)) fail(error);
      }
    };
    dialog.showModal();
  }

  $('done-btn').addEventListener('click', () => {
    setGrant(null);
    passkeys = [];
    $('passkey-list').replaceChildren();
    route('/', false);
  });

  // ---------- signing in to a site ----------

  // The site's request stays in the address bar; the server checks it again
  // at every step, so nothing here needs to be trusted.
  const authorizeQuery = () => location.search;

  function authorizePanel(name) {
    for (const panel of ['loading', 'ready', 'broken']) $('authorize-' + panel).hidden = panel !== name;
  }

  function authorizeMode(mode) {
    $('authorize-signin').hidden = mode !== 'signin';
    $('authorize-signup').hidden = mode !== 'signup';
    say('');
    setOrb('idle');
  }

  function leaveTo(url) {
    // Keep the success state visible while the browser moves on.
    location.assign(url);
  }

  async function startAuthorize() {
    authorizePanel('loading');
    try {
      const result = await api('/authorize/check', { body: { query: authorizeQuery() } });
      if (result.redirect) {
        // A request the site got wrong: hand the error back to the site.
        authorizePanel('loading');
        return leaveTo(result.redirect);
      }
      $('authorize-site').textContent = result.site;
      $('authorize-host').textContent = result.host;
      $('authorize-host-beam').textContent = result.host.toUpperCase();
      $('authorize-cancel').href = result.cancel;
      document.title = 'Sign in to ' + result.site + ' · ' + NAME;
      authorizeMode(result.create ? 'signup' : 'signin');
      authorizePanel('ready');
    } catch (error) {
      $('authorize-broken-text').textContent = explain(error);
      authorizePanel('broken');
      setOrb('fail');
    }
  }

  // Both ceremonies end the same way: the server answers with where to go.
  async function finishAuthorize(result) {
    if (!result.redirect) throw new Error('no_redirect');
    setOrb('ok');
    say('Verified. Taking you back…', 'ok');
    leaveTo(result.redirect);
  }

  async function authorizeStep(form, run) {
    if (busy) return;
    if (passkeyProblem()) return fail({ code: passkeyProblem() });
    lock(form, true);
    let leaving = false;
    try {
      leaving = await run();
    } catch (error) {
      fail(error);
    } finally {
      // Stay locked while the browser leaves, so nothing is sent twice.
      if (!leaving) lock(form, false);
    }
  }

  $('authorize-signin-form').addEventListener('submit', (event) => {
    event.preventDefault();
    const form = event.currentTarget;
    authorizeStep(form, async () => {
      const started = await api('/authorize/signin/start', { body: { query: authorizeQuery() } });
      if (started.redirect) { leaveTo(started.redirect); return true; }
      setOrb('waiting');
      say('Follow the prompt on your device…');
      const credential = await navigator.credentials.get({ publicKey: requestOptions(started) });
      await finishAuthorize(await api('/authorize/signin/finish', { body: assertionJSON(credential) }));
      return true;
    });
  });

  $('authorize-signup-form').addEventListener('submit', (event) => {
    event.preventDefault();
    const form = event.currentTarget;
    authorizeStep(form, async () => {
      const started = await api('/authorize/signup/start', { body: { query: authorizeQuery() } });
      if (started.redirect) { leaveTo(started.redirect); return true; }
      const options = creationOptions(started, $('authorize-label').value);
      setOrb('waiting');
      say('Follow the prompt on your device…');
      const credential = await navigator.credentials.create({ publicKey: options });
      await finishAuthorize(await api('/authorize/signup/finish', { body: registrationJSON(credential) }));
      return true;
    });
  });

  $('authorize-to-signup').addEventListener('click', () => { authorizeMode('signup'); $('authorize-label').focus(); });
  $('authorize-to-signin').addEventListener('click', () => authorizeMode('signin'));

  route(location.pathname, true);

  // Say up front if passkeys can't work on this page, instead of only after
  // a button press.
  const problem = passkeyProblem();
  if (problem) say(explain({ code: problem }), 'error');
})();
