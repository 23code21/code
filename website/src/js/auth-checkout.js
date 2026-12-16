(function () {
  'use strict';
  var A = window.CodeAuth;

  var PLAN_NAMES = {
    pro: 'Pro', team: 'Team', business: 'Business',
    enterprise: 'Enterprise', enterprise_plus: 'Enterprise+'
  };
  var CHAINS = ['ethereum', 'base', 'arbitrum', 'polygon'];

  var msg = document.getElementById('checkout-msg');
  var planGrid = document.getElementById('plan-grid');
  var monthsSelect = document.getElementById('months-select');
  var methodRow = document.getElementById('method-row');
  var cardBox = document.getElementById('card-box');
  var cryptoBox = document.getElementById('crypto-box');
  var btnCard = document.getElementById('btn-card');
  var chainSelect = document.getElementById('chain-select');
  var tokenSelect = document.getElementById('token-select');
  var btnCrypto = document.getElementById('btn-crypto');
  var invoiceBox = document.getElementById('invoice-box');
  var invAmount = document.getElementById('inv-amount');
  var invRecipient = document.getElementById('inv-recipient');
  var invQr = document.getElementById('inv-qr');
  var invStatus = document.getElementById('inv-status');
  var invCountdown = document.getElementById('inv-countdown');
  var btnCopyRecipient = document.getElementById('btn-copy-recipient');
  var btnCopyAmount = document.getElementById('btn-copy-amount');
  var btnVerify = document.getElementById('btn-verify');
  var priceSummary = document.getElementById('price-summary');

  var plans = [];
  var selectedPlan = 'pro';
  var invoice = null;
  var pollTimer = null;
  var countdownTimer = null;

  function fail(e) {
    if (e && e.code === 'unauthorized') {
      window.location.href = '/login?next=' + encodeURIComponent('/checkout');
      return;
    }
    A.showMsg(msg, 'error', A.errorText(e));
  }

  function priceFor(planId, months) {
    for (var i = 0; i < plans.length; i++) {
      if (plans[i].id === planId) return plans[i].prices[String(months)];
    }
    return null;
  }

  function renderPlans() {
    var months = Number(monthsSelect.value);
    planGrid.innerHTML = '';
    plans.forEach(function (p) {
      if (p.id === 'free') return;
      var btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'plan-option' + (p.id === selectedPlan ? ' active' : '');
      btn.setAttribute('aria-pressed', p.id === selectedPlan ? 'true' : 'false');
      var name = document.createElement('span');
      name.className = 'plan-name';
      name.textContent = PLAN_NAMES[p.id] || p.id;
      var price = document.createElement('span');
      price.className = 'plan-price';
      price.textContent = A.fmtEur(priceFor(p.id, months));
      var note = document.createElement('span');
      note.className = 'plan-note';
      note.textContent = months === 1 ? 'per month' : ('for ' + months + ' months' + (months === 12 ? ' (yearly −20%)' : ''));
      btn.appendChild(name); btn.appendChild(price); btn.appendChild(note);
      btn.addEventListener('click', function () {
        selectedPlan = p.id;
        renderPlans();
      });
      planGrid.appendChild(btn);
    });
    var total = priceFor(selectedPlan, months);
    if (priceSummary && total !== null && total !== undefined) {
      priceSummary.textContent = (PLAN_NAMES[selectedPlan] || selectedPlan) + ' — ' + A.fmtEur(total) + (months === 1 ? ' for 1 month' : ' for ' + months + ' months');
    }
  }

  function setMethod(m) {
    var btns = methodRow.querySelectorAll('button');
    btns.forEach(function (b) { b.classList.toggle('active', b.dataset.method === m); });
    cardBox.style.display = m === 'card' ? '' : 'none';
    cryptoBox.style.display = m === 'crypto' ? '' : 'none';
  }

  function payByCard() {
    A.clearMsg(msg);
    A.setBusy(btnCard, true, 'Redirecting to Stripe…');
    A.api('/api/payments/stripe/checkout', {
      method: 'POST',
      body: { plan: selectedPlan, months: Number(monthsSelect.value) }
    }).then(function (res) {
      window.location.href = res.url;
    }).catch(function (e) {
      fail(e);
      A.setBusy(btnCard, false);
    });
  }

  function statusLabel(status) {
    var map = {
      waiting: 'Waiting for payment',
      confirming: 'Payment received — confirming on-chain…',
      underpaid: 'Underpaid — send the missing amount to the same address.',
      paid: 'Paid. Your plan is active.',
      expired: 'Quote expired. Create a new invoice.',
      reorged_hold: 'On hold — chain reorganisation detected. Support will review.',
      blocked: 'Payment held for screening review.'
    };
    return map[status] || status;
  }

  function renderInvoice(inv, qrSvg) {
    invoice = inv;
    invoiceBox.style.display = '';
    invAmount.textContent = A.fmtTokenAmount(inv.amountBaseUnits, 6) + ' ' + inv.token;
    invRecipient.textContent = inv.recipient;
    if (qrSvg && qrSvg.indexOf('<svg') === 0) invQr.innerHTML = qrSvg;
    else invQr.innerHTML = '';
    invStatus.textContent = statusLabel(inv.status);
    invStatus.className = 'status-pill' + (inv.status === 'paid' ? ' paid' : (inv.status === 'underpaid' || inv.status === 'expired' ? ' warn' : ''));
    if (inv.paidBaseUnits && inv.paidBaseUnits !== '0') {
      invAmount.textContent += ' ';
      var paidNote = document.createElement('span');
      paidNote.className = 'hint';
      paidNote.textContent = '(paid so far: ' + A.fmtTokenAmount(inv.paidBaseUnits, 6) + ' ' + inv.token + ')';
      invAmount.appendChild(paidNote);
    }
    startCountdown(inv.expiresAt);
    startPolling();
  }

  function startCountdown(expiresAt) {
    if (countdownTimer) window.clearInterval(countdownTimer);
    function tick() {
      var left = new Date(expiresAt).getTime() - Date.now();
      if (left <= 0) {
        invCountdown.textContent = 'Quote expired.';
        window.clearInterval(countdownTimer);
        return;
      }
      var mins = Math.floor(left / 60000);
      var secs = Math.floor((left % 60000) / 1000);
      invCountdown.textContent = 'Quote locked for ' + mins + ':' + (secs < 10 ? '0' : '') + secs + ' (EUR price).';
    }
    tick();
    countdownTimer = window.setInterval(tick, 1000);
  }

  function startPolling() {
    if (pollTimer) window.clearInterval(pollTimer);
    pollTimer = window.setInterval(function () {
      if (!invoice || invoice.status === 'paid' || invoice.status === 'expired') {
        window.clearInterval(pollTimer);
        return;
      }
      A.api('/api/payments/crypto/invoice?id=' + encodeURIComponent(invoice.id)).then(function (res) {
        invoice = res.invoice;
        invStatus.textContent = statusLabel(invoice.status);
        invStatus.className = 'status-pill' + (invoice.status === 'paid' ? ' paid' : (invoice.status === 'underpaid' || invoice.status === 'expired' ? ' warn' : ''));
        if (invoice.status === 'paid') {
          window.clearInterval(pollTimer);
          A.showMsg(msg, 'success', 'Payment confirmed. Your plan is active — see your account.');
        }
      }).catch(function () { });
    }, 11000);
  }

  function createInvoice() {
    A.clearMsg(msg);
    A.setBusy(btnCrypto, true, 'Creating invoice…');
    A.api('/api/payments/crypto/invoice', {
      method: 'POST',
      body: { plan: selectedPlan, months: Number(monthsSelect.value), chain: chainSelect.value, token: tokenSelect.value }
    }).then(function (res) {
      renderInvoice(res.invoice, res.invoice.qrSvg);
    }).catch(function (e) {
      fail(e);
    }).then(function () { A.setBusy(btnCrypto, false); });
  }

  function verifyNow() {
    if (!invoice) return;
    A.setBusy(btnVerify, true, 'Checking chain…');
    A.api('/api/payments/crypto/verify', { method: 'POST', body: { invoiceId: invoice.id } }).then(function (res) {
      invoice = res.invoice;
      invStatus.textContent = statusLabel(invoice.status);
      if (invoice.status === 'paid') A.showMsg(msg, 'success', 'Payment confirmed. Your plan is active.');
    }).catch(fail).then(function () { A.setBusy(btnVerify, false); });
  }

  methodRow.addEventListener('click', function (ev) {
    var btn = ev.target.closest('button[data-method]');
    if (btn) setMethod(btn.dataset.method);
  });
  monthsSelect.addEventListener('change', renderPlans);
  btnCard.addEventListener('click', payByCard);
  btnCrypto.addEventListener('click', createInvoice);
  btnVerify.addEventListener('click', verifyNow);
  btnCopyRecipient.addEventListener('click', function () {
    if (invoice) A.copyText(invoice.recipient).then(function () { btnCopyRecipient.textContent = 'Copied'; window.setTimeout(function () { btnCopyRecipient.textContent = 'Copy address'; }, 1500); });
  });
  btnCopyAmount.addEventListener('click', function () {
    if (invoice) A.copyText(A.fmtTokenAmount(invoice.amountBaseUnits, 6)).then(function () { btnCopyAmount.textContent = 'Copied'; window.setTimeout(function () { btnCopyAmount.textContent = 'Copy amount'; }, 1500); });
  });

  CHAINS.forEach(function (c) {
    var o = document.createElement('option');
    o.value = c;
    o.textContent = c.charAt(0).toUpperCase() + c.slice(1);
    chainSelect.appendChild(o);
  });

  var statusParam = new URLSearchParams(window.location.search).get('status');
  if (statusParam === 'success') A.showMsg(msg, 'success', 'Payment successful. Your plan activates as soon as Stripe confirms — refresh this page or check your account.');
  else if (statusParam === 'cancelled') A.showMsg(msg, 'info', 'Checkout cancelled. No charge was made.');

  A.api('/api/payments/prices').then(function (res) {
    plans = res.plans || [];
    var monthsOpts = res.prepaidMonths || [1, 3, 12];
    monthsSelect.innerHTML = '';
    monthsOpts.forEach(function (m) {
      var o = document.createElement('option');
      o.value = String(m);
      o.textContent = m === 1 ? '1 month' : (m === 12 ? '12 months (yearly −20%)' : m + ' months');
      monthsSelect.appendChild(o);
    });
    monthsSelect.value = '1';
    renderPlans();
  }).catch(function (e) {
    A.showMsg(msg, 'error', 'Could not load prices: ' + A.errorText(e));
  });
})();
