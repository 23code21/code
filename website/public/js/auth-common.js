(function () {
  'use strict';

  var ERROR_TEXT = {
    invalid_request: 'The request was invalid. Please try again.',
    unauthorized: 'Sign-in failed. Please try again.',
    forbidden: 'This action is not allowed.',
    stepup_required: 'Please verify it is you first (step-up authentication).',
    migration_required: 'Finish linking a passkey or wallet to complete migration.',
    rate_limited: 'Too many attempts. Please wait a moment and try again.',
    not_configured: 'This sign-in method is not configured yet.',
    conflict: 'This is already linked to another account.',
    not_found: 'Not found.',
    payment_paused: 'Payments are currently paused.',
    depeg_paused: 'Crypto checkout is paused (stablecoin price deviated). Please use card.',
    turnstile_failed: 'Bot verification failed. Please complete the check and retry.',
    origin_failed: 'Request origin check failed.',
    csrf_failed: 'Security check failed. Reload the page and retry.',
    method_in_use: 'This sign-in method belongs to another account.',
    method_minimum: 'At least two sign-in methods must stay linked.',
    invoice_expired: 'The quote expired. Create a new invoice.'
  };

  function csrfTokenFromCookie() {
    var parts = document.cookie ? document.cookie.split(';') : [];
    for (var i = 0; i < parts.length; i++) {
      var p = parts[i].trim();
      if (p.indexOf('__Host-code_csrf=') === 0) {
        return decodeURIComponent(p.slice('__Host-code_csrf='.length));
      }
    }
    return '';
  }

  function parseBody(text) {
    if (!text) return {};
    try { return JSON.parse(text); } catch (e) { return {}; }
  }

  function errorFrom(status, body) {
    var code = (body && body.error && body.error.code) || 'invalid_request';
    var err = new Error(ERROR_TEXT[code] || 'Request failed.');
    err.code = code;
    err.status = status;
    err.body = body;
    return err;
  }

  var refreshing = null;

  function refreshSession() {
    if (refreshing) return refreshing;
    refreshing = fetch('/api/auth/session', {
      method: 'POST',
      credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ action: 'refresh' })
    }).then(function (res) {
      return res.ok;
    }).catch(function () {
      return false;
    }).then(function (ok) {
      refreshing = null;
      return ok;
    });
    return refreshing;
  }

  function api(path, opts) {
    opts = opts || {};
    var method = (opts.method || 'GET').toUpperCase();
    return doFetch(path, method, opts.body, opts.allowRefresh !== false);
  }

  function doFetch(path, method, body, allowRefresh) {
    var headers = { Accept: 'application/json' };
    var init = { method: method, credentials: 'same-origin', headers: headers };
    if (method !== 'GET') {
      headers['Content-Type'] = 'application/json';
      var csrf = csrfTokenFromCookie();
      if (csrf) headers['x-csrf-token'] = csrf;
      init.body = JSON.stringify(body || {});
    }
    return fetch(path, init).then(function (res) {
      return res.text().then(function (text) {
        var parsed = parseBody(text);
        if (res.status === 401 && allowRefresh && method === 'GET') {
          return refreshSession().then(function (ok) {
            if (ok) return doFetch(path, method, body, false);
            throw errorFrom(res.status, parsed);
          });
        }
        if (res.status === 401 && allowRefresh && method !== 'GET' && path.indexOf('/api/auth/session') !== 0) {
          return refreshSession().then(function (ok) {
            if (ok) return doFetch(path, method, body, false);
            throw errorFrom(res.status, parsed);
          });
        }
        if (!res.ok) throw errorFrom(res.status, parsed);
        return parsed;
      });
    });
  }

  function showMsg(el, kind, text) {
    if (!el) return;
    el.className = 'msg show msg-' + kind;
    el.textContent = text;
  }

  function clearMsg(el) {
    if (!el) return;
    el.className = 'msg';
    el.textContent = '';
  }

  function setBusy(btn, busy, busyText) {
    if (!btn) return;
    if (busy) {
      btn.dataset.label = btn.textContent;
      btn.disabled = true;
      btn.innerHTML = '';
      var s = document.createElement('span');
      s.className = 'spinner';
      s.setAttribute('aria-hidden', 'true');
      btn.appendChild(s);
      if (busyText) {
        var t = document.createElement('span');
        t.textContent = busyText;
        btn.appendChild(t);
      }
    } else {
      btn.disabled = false;
      btn.innerHTML = btn.dataset.label || '';
    }
  }

  var turnstileState = { widgetId: null, container: null };

  function loadTurnstile() {
    if (window.turnstile) return Promise.resolve(true);
    return new Promise(function (resolve) {
      var s = document.createElement('script');
      s.src = 'https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit';
      s.async = true;
      s.onload = function () { resolve(!!window.turnstile); };
      s.onerror = function () { resolve(false); };
      document.head.appendChild(s);
    });
  }

  function turnstileToken(container) {
    var siteKey = (window.CODE_AUTH_CONFIG && window.CODE_AUTH_CONFIG.turnstileSiteKey) || '';
    if (!siteKey || !container) return Promise.resolve('');
    return loadTurnstile().then(function (ok) {
      if (!ok || !window.turnstile) return '';
      if (turnstileState.widgetId === null || turnstileState.container !== container) {
        container.innerHTML = '';
        turnstileState.widgetId = window.turnstile.render(container, { sitekey: siteKey });
        turnstileState.container = container;
      }
      return window.turnstile.getResponse(turnstileState.widgetId) || '';
    });
  }

  function resetTurnstile() {
    if (window.turnstile && turnstileState.widgetId !== null) {
      try { window.turnstile.reset(turnstileState.widgetId); } catch (e) { }
    }
  }

  function b64urlDecodeToBytes(s) {
    var b64 = s.replace(/-/g, '+').replace(/_/g, '/');
    while (b64.length % 4) b64 += '=';
    var bin = atob(b64);
    var bytes = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    return bytes.buffer;
  }

  function b64urlEncodeBuffer(buf) {
    var bytes = new Uint8Array(buf);
    var bin = '';
    for (var i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  }

  function publicKeyOptionsFromServer(options, isCreate) {
    var pub = { challenge: new Uint8Array(b64urlDecodeToBytes(options.challenge)) };
    if (isCreate) {
      pub.rp = options.rp;
      pub.user = {
        id: new Uint8Array(b64urlDecodeToBytes(options.user.id)),
        name: options.user.name,
        displayName: options.user.displayName || options.user.name
      };
      pub.pubKeyCredParams = options.pubKeyCredParams;
      pub.attestation = options.attestation || 'none';
      pub.authenticatorSelection = options.authenticatorSelection || {};
      pub.excludeCredentials = (options.excludeCredentials || []).map(function (c) {
        return { id: new Uint8Array(b64urlDecodeToBytes(c.id)), type: c.type || 'public-key', transports: c.transports || [] };
      });
    } else {
      pub.rpId = options.rpId;
      pub.userVerification = options.userVerification || 'required';
      pub.allowCredentials = (options.allowCredentials || []).map(function (c) {
        return { id: new Uint8Array(b64urlDecodeToBytes(c.id)), type: c.type || 'public-key', transports: c.transports || [] };
      });
    }
    if (options.timeout) pub.timeout = options.timeout;
    return pub;
  }

  function serializeCredential(cred) {
    var resp = cred.response || {};
    var out = {
      id: cred.id,
      rawId: b64urlEncodeBuffer(cred.rawId),
      type: cred.type,
      response: {
        clientDataJSON: b64urlEncodeBuffer(resp.clientDataJSON)
      }
    };
    if (resp.authenticatorData) out.response.authenticatorData = b64urlEncodeBuffer(resp.authenticatorData);
    if (resp.signature) out.response.signature = b64urlEncodeBuffer(resp.signature);
    if (resp.userHandle) out.response.userHandle = b64urlEncodeBuffer(resp.userHandle);
    if (resp.attestationObject) out.response.attestationObject = b64urlEncodeBuffer(resp.attestationObject);
    if (resp.publicKey) out.response.publicKey = b64urlEncodeBuffer(resp.publicKey);
    if (resp.transports && cred.getTransports) {
      try { out.transports = cred.getTransports(); } catch (e) { }
    }
    return out;
  }

  function passkeyGet(optionsJson) {
    return navigator.credentials.get({
      publicKey: publicKeyOptionsFromServer(optionsJson, false)
    }).then(serializeCredential);
  }

  function passkeyCreate(optionsJson) {
    return navigator.credentials.create({
      publicKey: publicKeyOptionsFromServer(optionsJson, true)
    }).then(serializeCredential);
  }

  function injectedProvider() {
    if (window.ethereum && typeof window.ethereum.request === 'function') return window.ethereum;
    return null;
  }

  function walletConnect() {
    var provider = injectedProvider();
    if (!provider) return Promise.reject(new Error('No wallet found. Install a browser wallet (e.g. MetaMask) or use a passkey.'));
    return provider.request({ method: 'eth_requestAccounts' }).then(function (accounts) {
      if (!accounts || !accounts[0]) throw new Error('No wallet account was approved.');
      return provider.request({ method: 'eth_chainId' }).then(function (hex) {
        return { provider: provider, address: accounts[0], chainId: parseInt(hex, 16) };
      });
    });
  }

  function walletSign(provider, address, message) {
    return provider.request({ method: 'personal_sign', params: [message, address] });
  }

  function fmtEur(cents) {
    return '€' + (cents / 100).toFixed(2);
  }

  function fmtTokenAmount(baseUnits, decimals) {
    var d = (decimals === undefined) ? 6 : decimals;
    var s = String(baseUnits);
    while (s.length <= d) s = '0' + s;
    var intPart = s.slice(0, s.length - d);
    var frac = s.slice(s.length - d).replace(/0+$/, '');
    return frac ? intPart + '.' + frac : intPart;
  }

  function copyText(text) {
    if (navigator.clipboard && navigator.clipboard.writeText) return navigator.clipboard.writeText(text);
    var ta = document.createElement('textarea');
    ta.value = text;
    document.body.appendChild(ta);
    ta.select();
    try { document.execCommand('copy'); } catch (e) { }
    ta.remove();
    return Promise.resolve();
  }

  window.CodeAuth = {
    api: api,
    csrfTokenFromCookie: csrfTokenFromCookie,
    showMsg: showMsg,
    clearMsg: clearMsg,
    setBusy: setBusy,
    turnstileToken: turnstileToken,
    resetTurnstile: resetTurnstile,
    passkeyGet: passkeyGet,
    passkeyCreate: passkeyCreate,
    walletConnect: walletConnect,
    walletSign: walletSign,
    fmtEur: fmtEur,
    fmtTokenAmount: fmtTokenAmount,
    copyText: copyText,
    errorText: function (e) { return (e && e.message) || 'Request failed.'; }
  };
})();
