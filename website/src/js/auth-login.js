(function () {
  'use strict';
  var A = window.CodeAuth;

  var msg = document.getElementById('auth-msg');
  var tsBox = document.getElementById('turnstile-box');
  var btnPasskey = document.getElementById('btn-passkey');
  var btnPasskeyNew = document.getElementById('btn-passkey-new');
  var btnGithub = document.getElementById('btn-github');
  var btnWallet = document.getElementById('btn-wallet');
  var btnRecovery = document.getElementById('btn-recovery');
  var recoveryEmail = document.getElementById('recovery-email');
  var signedInBar = document.getElementById('signed-in-bar');

  function refCode() {
    var q = new URLSearchParams(window.location.search).get('ref');
    if (q) return q.slice(0, 32);
    try { return sessionStorage.getItem('code_ref') || null; } catch (e) { return null; }
  }
  try {
    var qref = new URLSearchParams(window.location.search).get('ref');
    if (qref) sessionStorage.setItem('code_ref', qref.slice(0, 32));
  } catch (e) { }

  function fail(e) {
    A.clearMsg(msg);
    A.showMsg(msg, 'error', A.errorText(e));
    A.resetTurnstile();
  }

  function successThen(text, redirect) {
    A.showMsg(msg, 'success', text);
    window.setTimeout(function () { window.location.href = redirect || '/account'; }, 700);
  }

  function withTurnstile(fn) {
    return A.turnstileToken(tsBox).then(fn);
  }

  function passkeyLogin() {
    A.clearMsg(msg);
    A.setBusy(btnPasskey, true, 'Waiting for passkey…');
    withTurnstile(function (token) {
      return A.api('/api/auth/passkey/options', { method: 'POST', body: { action: 'login', turnstileToken: token } })
        .then(function (res) { return A.passkeyGet(res.options).then(function (cred) { return { challengeId: res.challengeId, credential: cred }; }); })
        .then(function (payload) {
          return A.api('/api/auth/passkey/verify', { method: 'POST', allowRefresh: false, body: { action: 'login', challengeId: payload.challengeId, credential: payload.credential } });
        });
    }).then(function () {
      successThen('Signed in with passkey.');
    }).catch(function (e) {
      if (e && e.name === 'NotAllowedError') {
        fail(new Error('No passkey was used. Choose “Create a passkey” if this is your first sign-in.'));
      } else if (e && e.name === 'AbortError') {
        A.clearMsg(msg);
      } else {
        fail(e);
      }
    }).then(function () { A.setBusy(btnPasskey, false); });
  }

  function passkeyRegister() {
    A.clearMsg(msg);
    A.setBusy(btnPasskeyNew, true, 'Waiting for passkey…');
    var deviceName = window.prompt('Name this passkey (optional):', 'My passkey');
    withTurnstile(function (token) {
      return A.api('/api/auth/passkey/options', { method: 'POST', body: { action: 'register', turnstileToken: token, ref: refCode() } })
        .then(function (res) { return A.passkeyCreate(res.options).then(function (cred) { return { challengeId: res.challengeId, credential: cred }; }); })
        .then(function (payload) {
          return A.api('/api/auth/passkey/verify', { method: 'POST', allowRefresh: false, body: { action: 'register', challengeId: payload.challengeId, credential: payload.credential, deviceName: deviceName || undefined } });
        });
    }).then(function () {
      successThen('Passkey created. You are signed in.');
    }).catch(function (e) {
      if (e && e.name === 'NotAllowedError') fail(new Error('Passkey creation was cancelled or is not supported on this device.'));
      else if (e && e.name === 'AbortError') A.clearMsg(msg);
      else fail(e);
    }).then(function () { A.setBusy(btnPasskeyNew, false); });
  }

  function githubLogin() {
    A.clearMsg(msg);
    A.setBusy(btnGithub, true, 'Redirecting to GitHub…');
    withTurnstile(function (token) {
      return A.api('/api/auth/github/start', { method: 'POST', allowRefresh: false, body: { turnstileToken: token, ref: refCode() } }).then(function (res) {
        window.location.href = res.url;
      });
    }).catch(function (e) {
      fail(e);
      A.setBusy(btnGithub, false);
    });
  }

  function walletLogin() {
    A.clearMsg(msg);
    A.setBusy(btnWallet, true, 'Connecting wallet…');
    var wallet = null;
    A.walletConnect().then(function (w) {
      wallet = w;
      A.setBusy(btnWallet, true, 'Requesting sign-in message…');
      return withTurnstile(function (token) {
        return A.api('/api/auth/wallet/nonce', { method: 'POST', allowRefresh: false, body: { address: w.address, chainId: w.chainId, turnstileToken: token } });
      });
    }).then(function (res) {
      A.setBusy(btnWallet, true, 'Confirm in your wallet…');
      return A.walletSign(wallet.provider, wallet.address, res.message).then(function (signature) {
        return A.api('/api/auth/wallet/verify', { method: 'POST', allowRefresh: false, body: { message: res.message, signature: signature, ref: refCode() } });
      });
    }).then(function () {
      successThen('Signed in with wallet.');
    }).catch(function (e) {
      fail(e);
    }).then(function () { A.setBusy(btnWallet, false); });
  }

  var btnGoogleBox = document.getElementById('btn-google-box');
  var googleReady = false;

  function initGoogle() {
    var cfg = window.CODE_AUTH_CONFIG || {};
    var clientId = cfg.googleClientId || '';
    if (!clientId || !btnGoogleBox) return;
    function render() {
      if (!window.google || !window.google.accounts || !window.google.accounts.id) return false;
      try {
        window.google.accounts.id.initialize({
          client_id: clientId,
          callback: function (res) {
            A.clearMsg(msg);
            A.api('/api/auth/token', { method: 'POST', allowRefresh: false, body: { id_token: res.credential } })
              .then(function (body) {
                if (body && body.migration_required) {
                  successThen('Signed in with Google. Link a new method to finish securing your account.');
                } else {
                  successThen('Signed in with Google.');
                }
              }).catch(fail);
          },
        });
      } catch (e) {
        fail(new Error('Google sign-in is not configured for this domain. Add ' + location.hostname + ' to Google Cloud authorized JavaScript origins.'));
        return false;
      }
      try {
        var gw = btnGoogleBox.clientWidth || 320;
        if (gw < 180) gw = 320;
        window.google.accounts.id.renderButton(btnGoogleBox, { theme: 'outline', size: 'large', width: Math.min(gw, 400), text: 'continue_with', shape: 'pill' });
      } catch (e) {
        fail(new Error('Google sign-in button could not be rendered.'));
        return false;
      }
      googleReady = true;
      return true;
    }
    if (!render()) {
      var tries = 0;
      var iv = window.setInterval(function () {
        tries++;
        if (render() || tries > 24) {
          window.clearInterval(iv);
          if (!googleReady) fail(new Error('Google sign-in failed to load. Please try again later.'));
        }
      }, 250);
    }
  }

  function googlePrompt() {
    if (btnGoogleBox) btnGoogleBox.scrollIntoView({ behavior: 'smooth', block: 'center' });
    var tries = 0;
    var iv = window.setInterval(function () {
      tries++;
      if (googleReady && window.google && window.google.accounts && window.google.accounts.id) {
        window.clearInterval(iv);
        window.google.accounts.id.prompt();
      } else if (tries > 24) {
        window.clearInterval(iv);
        if (!googleReady) fail(new Error('Google sign-in failed to load. Please try again later.'));
      }
    }, 250);
  }

  function recoveryRequest() {
    var email = (recoveryEmail.value || '').trim();
    if (!email.includes('@')) { A.showMsg(msg, 'error', 'Enter your account email.'); return; }
    A.clearMsg(msg);
    A.setBusy(btnRecovery, true, 'Sending…');
    withTurnstile(function (token) {
      return A.api('/api/auth/recovery', { method: 'POST', allowRefresh: false, body: { action: 'request', email: email, turnstileToken: token } });
    }).then(function () {
      A.showMsg(msg, 'info', 'If an account exists for this email, recovery instructions were sent. Recovery takes effect after 48 hours and can be cancelled.');
      recoveryEmail.value = '';
    }).catch(fail).then(function () { A.setBusy(btnRecovery, false); });
  }

  function handleRecoveryHash() {
    var hash = window.location.hash || '';
    var cancel = hash.indexOf('#recovery-cancel=') === 0;
    var apply = hash.indexOf('#recovery-apply=') === 0;
    if (!cancel && !apply) return;
    var token = hash.slice(hash.indexOf('=') + 1);
    if (!token) return;
    window.location.hash = '';
    A.showMsg(msg, 'info', cancel ? 'Cancelling recovery…' : 'Applying recovery…');
    A.api('/api/auth/recovery', { method: 'POST', allowRefresh: false, body: { action: cancel ? 'cancel' : 'apply', token: token } }).then(function (res) {
      if (cancel) A.showMsg(msg, 'success', 'Recovery cancelled. Your account is unchanged.');
      else if (res && res.pending) A.showMsg(msg, 'info', 'Recovery is still pending until ' + new Date(res.executeAt).toLocaleString() + '.');
      else successThen('Recovery applied. Link a new passkey or wallet to finish.');
    }).catch(fail);
  }

  // Desktop app deep-links here with a method intent in the URL hash
  // (…/login#passkey, #github, #wallet): start exactly that method.
  function handleMethodHash() {
    var hash = window.location.hash || '';
    var method = hash === '#passkey' ? 'passkey' : hash === '#google' ? 'google' : hash === '#github' ? 'github' : hash === '#wallet' ? 'wallet' : null;
    if (!method) return;
    window.location.hash = '';
    A.api('/api/auth/session', { allowRefresh: false }).then(function () {
      if (signedInBar) signedInBar.style.display = 'block';
    }).catch(function () {
      if (method === 'passkey') passkeyLogin();
      else if (method === 'google') googlePrompt();
      else if (method === 'github') githubLogin();
      else walletLogin();
    });
  }

  function checkSignedIn() {
    A.api('/api/auth/session').then(function () {
      if (signedInBar) signedInBar.style.display = 'block';
    }).catch(function () { });
  }

  if (btnPasskey) btnPasskey.addEventListener('click', passkeyLogin);
  if (btnPasskeyNew) btnPasskeyNew.addEventListener('click', passkeyRegister);
  if (btnGithub) btnGithub.addEventListener('click', githubLogin);
  if (btnWallet) btnWallet.addEventListener('click', walletLogin);
  if (btnRecovery) btnRecovery.addEventListener('click', recoveryRequest);

  var errParam = new URLSearchParams(window.location.search).get('error');
  if (errParam) A.showMsg(msg, 'error', 'Sign-in failed. Please try again.');
  handleRecoveryHash();
  handleMethodHash();
  initGoogle();
  checkSignedIn();
})();
