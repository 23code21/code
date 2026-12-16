(function () {
  'use strict';
  var A = window.CodeAuth;

  var msg = document.getElementById('account-msg');
  var migrateBanner = document.getElementById('migrate-banner');
  var userInfo = document.getElementById('user-info');
  var planInfo = document.getElementById('plan-info');
  var methodsList = document.getElementById('methods-list');
  var methodsWarning = document.getElementById('methods-warning');
  var sessionsList = document.getElementById('sessions-list');
  var logList = document.getElementById('security-log');
  var billingList = document.getElementById('billing-list');
  var billingSub = document.getElementById('billing-sub');
  var affiliateInfo = document.getElementById('affiliate-info');
  var tsBox = document.getElementById('turnstile-box');
  var recoveryEmail = document.getElementById('recovery-email');

  var sessionData = null;

  function fail(e) {
    if (e && (e.code === 'unauthorized' || e.status === 401)) {
      window.location.href = '/login';
      return;
    }
    A.showMsg(msg, 'error', A.errorText(e));
    A.resetTurnstile();
  }

  function ok(text) {
    A.showMsg(msg, 'success', text);
  }

  function methods() {
    return (sessionData && sessionData.methods) || [];
  }

  function hasType(type) {
    return methods().some(function (m) { return m.type === type; });
  }

  function walletAddress() {
    for (var i = 0; i < methods().length; i++) {
      if (methods()[i].type === 'wallet' && methods()[i].display) return methods()[i].display;
    }
    return null;
  }

  function stepupWithPasskey() {
    return A.api('/api/auth/stepup', { method: 'POST', body: { action: 'passkey_options' } }).then(function (res) {
      return A.passkeyGet(res.options).then(function (cred) {
        return A.api('/api/auth/stepup', { method: 'POST', body: { action: 'passkey_verify', challengeId: res.challengeId, credential: cred } });
      });
    });
  }

  function stepupWithWallet() {
    var addr = walletAddress();
    if (!addr) return Promise.reject(new Error('No linked wallet for verification.'));
    return A.walletConnect().then(function (w) {
      if (w.address.toLowerCase() !== addr.toLowerCase()) {
        throw new Error('Connect the linked wallet (' + addr + ') to verify.');
      }
      return A.api('/api/auth/stepup', { method: 'POST', body: { action: 'wallet_nonce', address: w.address, chainId: w.chainId } }).then(function (res) {
        return A.walletSign(w.provider, w.address, res.message).then(function (sig) {
          return A.api('/api/auth/stepup', { method: 'POST', body: { action: 'wallet_verify', message: res.message, signature: sig } });
        });
      });
    });
  }

  function stepupWithGithub(pendingAction) {
    try { sessionStorage.setItem('code_pending_action', pendingAction || ''); } catch (e) { }
    return A.turnstileToken(tsBox).then(function (token) {
      return A.api('/api/auth/github/start', { method: 'POST', body: { stepup: true, turnstileToken: token } });
    }).then(function (res) {
      window.location.href = res.url;
      return new Promise(function () { });
    });
  }

  function ensureStepup(pendingAction) {
    if (sessionData && sessionData.session && sessionData.session.scope === 'migrate') {
      return Promise.resolve();
    }
    if (hasType('passkey')) return stepupWithPasskey();
    if (hasType('wallet')) return stepupWithWallet();
    if (hasType('github')) return stepupWithGithub(pendingAction);
    return Promise.reject(new Error('No existing sign-in method available for verification.'));
  }

  function linkPasskeyFlow() {
    var deviceName = window.prompt('Name this passkey (optional):', 'My passkey');
    return A.turnstileToken(tsBox).then(function (token) {
      return A.api('/api/auth/passkey/options', { method: 'POST', body: { action: 'register', turnstileToken: token } }).then(function (res) {
        return A.passkeyCreate(res.options).then(function (cred) {
          return A.api('/api/auth/passkey/verify', { method: 'POST', body: { action: 'register', challengeId: res.challengeId, credential: cred, deviceName: deviceName || undefined } });
        });
      });
    });
  }

  function linkWalletFlow() {
    var wallet = null;
    return A.walletConnect().then(function (w) {
      wallet = w;
      return A.turnstileToken(tsBox).then(function (token) {
        return A.api('/api/auth/wallet/nonce', { method: 'POST', body: { address: w.address, chainId: w.chainId, turnstileToken: token } });
      });
    }).then(function (res) {
      return A.walletSign(wallet.provider, wallet.address, res.message).then(function (sig) {
        return A.api('/api/auth/wallet/verify', { method: 'POST', body: { message: res.message, signature: sig, link: true } });
      });
    });
  }

  function linkGithubFlow() {
    return A.turnstileToken(tsBox).then(function (token) {
      return A.api('/api/auth/github/start', { method: 'POST', body: { link: true, turnstileToken: token } }).then(function (res) {
        window.location.href = res.url;
      });
    });
  }

  var flows = {
    linkPasskey: linkPasskeyFlow,
    linkWallet: linkWalletFlow,
    linkGithub: linkGithubFlow
  };

  function runGuardedAction(name, btn, skipStepup) {
    A.clearMsg(msg);
    A.setBusy(btn, true, skipStepup ? 'Working…' : 'Verify it is you…');
    var granted = skipStepup ? Promise.resolve() : ensureStepup(name);
    granted.then(function () {
      A.setBusy(btn, true, 'Working…');
      return flows[name]();
    }).then(function () {
      ok('Done. Methods updated.');
      loadAll();
    }).catch(function (e) {
      if (e && e.name === 'NotAllowedError') A.showMsg(msg, 'error', 'Verification was cancelled.');
      else if (e && e.name === 'AbortError') A.clearMsg(msg);
      else fail(e);
    }).then(function () { A.setBusy(btn, false); A.resetTurnstile(); });
  }

  function unlinkMethod(methodId, label) {
    if (!window.confirm('Unlink ' + label + '? You will no longer be able to sign in with it.')) return;
    A.clearMsg(msg);
    ensureStepup('unlink:' + methodId).then(function () {
      return A.api('/api/account/methods', { method: 'POST', body: { action: 'unlink', methodId: methodId } });
    }).then(function () {
      ok('Method unlinked.');
      loadAll();
    }).catch(fail).then(function () { A.resetTurnstile(); });
  }

  function loadSession() {
    return A.api('/api/auth/session').then(function (data) {
      sessionData = data;
      if (data.user && data.user.googleMigrationPending) migrateBanner.style.display = '';
      var lines = [];
      if (data.user && data.user.email) lines.push('Email: ' + data.user.email);
      if (data.user && data.user.displayName) lines.push('Name: ' + data.user.displayName);
      lines.push('User ID: ' + (data.user ? data.user.id : ''));
      userInfo.textContent = lines.join('  ·  ');
      var plan = data.plan || {};
      planInfo.textContent = 'Plan: ' + (plan.plan || 'free') + ' (' + (plan.status || 'active') + ')' + (plan.periodEnd ? ' until ' + new Date(plan.periodEnd).toLocaleDateString() : '');
      renderMethods();
      return data;
    });
  }

  function renderMethods() {
    A.api('/api/account/methods').then(function (res) {
      methodsList.innerHTML = '';
      (res.methods || []).forEach(function (m) {
        var li = document.createElement('li');
        var left = document.createElement('div');
        var label = document.createElement('span');
        label.className = 'kv-label';
        label.textContent = m.label || m.type;
        var sub = document.createElement('span');
        sub.className = 'kv-sub';
        sub.textContent = m.type + (m.lastUsedAt ? ' · last used ' + new Date(m.lastUsedAt).toLocaleString() : '');
        left.appendChild(label); left.appendChild(sub);
        var btn = document.createElement('button');
        btn.type = 'button';
        btn.className = 'btn btn-danger';
        btn.style.width = 'auto';
        btn.textContent = 'Unlink';
        btn.addEventListener('click', function () { unlinkMethod(m.id, m.label || m.type); });
        li.appendChild(left); li.appendChild(btn);
        methodsList.appendChild(li);
      });
      if (res.warning) {
        methodsWarning.textContent = res.warning;
        methodsWarning.style.display = 'block';
        methodsWarning.className = 'msg msg-info show';
      } else {
        methodsWarning.style.display = 'none';
      }
      sessionData.methods = (res.methods || []).map(function (m) {
        return { id: m.id, type: m.type, display: m.label };
      });
    }).catch(fail);
  }

  function loadSessions() {
    A.api('/api/auth/session?list=sessions').then(function (res) {
      sessionsList.innerHTML = '';
      (res.sessions || []).forEach(function (s) {
        var li = document.createElement('li');
        var left = document.createElement('div');
        var label = document.createElement('span');
        label.className = 'kv-label';
        label.textContent = s.current ? 'This device (current)' : 'Device ' + (s.deviceFingerprint || '');
        var sub = document.createElement('span');
        sub.className = 'kv-sub';
        sub.textContent = 'Session active until ' + new Date(s.expiresAt).toLocaleString() + ' · last used ' + new Date(s.lastUsedAt).toLocaleString();
        left.appendChild(label); left.appendChild(sub);
        li.appendChild(left);
        if (!s.current) {
          var btn = document.createElement('button');
          btn.type = 'button';
          btn.className = 'btn btn-secondary';
          btn.style.width = 'auto';
          btn.textContent = 'Sign out';
          btn.addEventListener('click', function () {
            A.api('/api/auth/session?sessionId=' + encodeURIComponent(s.id), { method: 'DELETE' }).then(function () {
              ok('Device signed out.');
              loadSessions();
            }).catch(fail);
          });
          li.appendChild(btn);
        }
        sessionsList.appendChild(li);
      });
    }).catch(function () { });
  }

  function loadSecurityLog() {
    A.api('/api/account/security-log').then(function (res) {
      logList.innerHTML = '';
      var events = res.events || [];
      if (!events.length) {
        var li0 = document.createElement('li');
        li0.textContent = 'No events yet.';
        logList.appendChild(li0);
        return;
      }
      events.forEach(function (ev) {
        var li = document.createElement('li');
        var left = document.createElement('div');
        var label = document.createElement('span');
        label.className = 'kv-label';
        label.textContent = ev.event;
        var sub = document.createElement('span');
        sub.className = 'kv-sub';
        sub.textContent = new Date(ev.createdAt).toLocaleString();
        left.appendChild(label); left.appendChild(sub);
        li.appendChild(left);
        logList.appendChild(li);
      });
    }).catch(function () { });
  }

  function loadBilling() {
    A.api('/api/payments/history').then(function (res) {
      var sub = res.subscription || {};
      billingSub.textContent = 'Subscription: ' + (sub.plan || 'free') + ' (' + (sub.status || 'active') + ')' +
        (sub.periodEnd ? ' until ' + new Date(sub.periodEnd).toLocaleDateString() : '') +
        (sub.provider ? ' · via ' + sub.provider : '');
      billingList.innerHTML = '';
      var entries = res.entries || [];
      if (!entries.length) {
        var li0 = document.createElement('li');
        li0.textContent = 'No payments yet.';
        billingList.appendChild(li0);
      }
      entries.forEach(function (e2) {
        var li = document.createElement('li');
        var left = document.createElement('div');
        var label = document.createElement('span');
        label.className = 'kv-label';
        label.textContent = (e2.plan || '') + ' · ' + (e2.months || '') + ' month(s)';
        var sub2 = document.createElement('span');
        sub2.className = 'kv-sub';
        sub2.textContent = A.fmtEur(e2.eurCents || 0) + ' · ' + (e2.kind || '') + ' · ' + (e2.status || '') + ' · ' + new Date(e2.createdAt).toLocaleString();
        left.appendChild(label); left.appendChild(sub2);
        li.appendChild(left);
        billingList.appendChild(li);
      });
      var aff = res.affiliate || [];
      if (aff.length) {
        affiliateInfo.textContent = 'Referral earnings: ' + aff.map(function (a) { return A.fmtEur(a.earnedEurCents || 0) + ' (' + a.status + ')'; }).join(', ');
        affiliateInfo.style.display = '';
      } else {
        affiliateInfo.style.display = 'none';
      }
    }).catch(function () { });
  }

  function loadAll() {
    loadSession().then(function () {
      loadSessions();
      loadSecurityLog();
      loadBilling();
    }).catch(fail);
  }

  document.getElementById('btn-link-passkey').addEventListener('click', function (ev) { runGuardedAction('linkPasskey', ev.currentTarget); });
  document.getElementById('btn-link-wallet').addEventListener('click', function (ev) { runGuardedAction('linkWallet', ev.currentTarget); });
  document.getElementById('btn-link-github').addEventListener('click', function (ev) { runGuardedAction('linkGithub', ev.currentTarget); });

  document.getElementById('btn-logout').addEventListener('click', function () {
    A.api('/api/auth/session', { method: 'POST', allowRefresh: false, body: { action: 'logout' } }).catch(function () { }).then(function () {
      window.location.href = '/login';
    });
  });
  document.getElementById('btn-logout-everywhere').addEventListener('click', function () {
    if (!window.confirm('Sign out on all devices?')) return;
    A.api('/api/auth/session', { method: 'POST', allowRefresh: false, body: { action: 'sign_out_everywhere' } }).catch(function () { }).then(function () {
      window.location.href = '/login';
    });
  });
  document.getElementById('btn-recovery-request').addEventListener('click', function (ev) {
    var btn = ev.currentTarget;
    var email = (recoveryEmail.value || '').trim();
    if (!email.includes('@')) { A.showMsg(msg, 'error', 'Enter your account email.'); return; }
    A.setBusy(btn, true, 'Sending…');
    A.turnstileToken(tsBox).then(function (token) {
      return A.api('/api/auth/recovery', { method: 'POST', body: { action: 'request', email: email, turnstileToken: token } });
    }).then(function () {
      A.showMsg(msg, 'info', 'If an account exists for this email, recovery instructions were sent. Recovery takes effect after 48 hours and can be cancelled.');
      recoveryEmail.value = '';
    }).catch(fail).then(function () { A.setBusy(btn, false); A.resetTurnstile(); });
  });

  loadAll();

  var params = new URLSearchParams(window.location.search);
  if (params.get('stepup') === 'ok') {
    var pending = null;
    try { pending = sessionStorage.getItem('code_pending_action'); sessionStorage.removeItem('code_pending_action'); } catch (e) { }
    A.showMsg(msg, 'success', 'Verified. Continuing…');
    if (pending && flows[pending]) {
      window.setTimeout(function () { runGuardedAction(pending, null, true); }, 400);
    } else if (pending && pending.indexOf('unlink:') === 0) {
      window.setTimeout(function () {
        var methodId = pending.slice('unlink:'.length);
        A.api('/api/account/methods', { method: 'POST', body: { action: 'unlink', methodId: methodId } }).then(function () {
          ok('Method unlinked.');
          loadAll();
        }).catch(fail);
      }, 400);
    }
  }
})();
