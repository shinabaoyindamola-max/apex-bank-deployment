const state = {
  token: localStorage.getItem('smcToken') || '',
  adminToken: localStorage.getItem('smcAdminToken') || '',
  sessionGeneration: 0,
  groqAssistantConfigured: false,
  scannerPurchasedAt: null,
  scannerExpiresAt: null,
  scannerSubscriptionActive: false,
};
let scannerStatusTimer = null;
let apiBaseConfigurationError = '';
let apiBaseOrigin = '';
const configuredApiBase = document.querySelector('meta[name="apex-api-base"]')?.content.trim() || '';
if (configuredApiBase) {
  try {
    const parsedApiBase = new URL(configuredApiBase);
    if (!['http:', 'https:'].includes(parsedApiBase.protocol)
      || parsedApiBase.username || parsedApiBase.password
      || parsedApiBase.pathname !== '/' || parsedApiBase.search || parsedApiBase.hash
      || (window.location.protocol === 'https:' && parsedApiBase.protocol !== 'https:')) {
      throw new Error('Use an HTTPS backend origin (HTTP is allowed for local development) without a path.');
    }
    apiBaseOrigin = parsedApiBase.origin;
  } catch (error) {
    apiBaseConfigurationError = error.message || 'Invalid Apex backend URL.';
  }
}

const apiUrl = (path) => {
  if (apiBaseConfigurationError) throw new Error(`Apex backend configuration error: ${apiBaseConfigurationError}`);
  return `${apiBaseOrigin}${path}`;
};

const escapeHtml = (value) => String(value ?? '').replace(/[&<>"']/g, (character) => ({
  '&': '&amp;',
  '<': '&lt;',
  '>': '&gt;',
  '"': '&quot;',
  "'": '&#39;',
})[character]);

const api = async (url, options = {}) => {
  const headers = { 'Content-Type': 'application/json', ...(options.headers || {}) };
  const token = options.token || (url.startsWith('/api/admin') ? state.adminToken : state.token);
  if (token) headers.Authorization = `Bearer ${token}`;
  const response = await fetch(apiUrl(url), { ...options, headers });
  const data = await response.json().catch(() => ({}));
  if (!response.ok) {
    const error = new Error(data.error || 'Request failed.');
    error.data = data;
    throw error;
  }
  return data;
};

const show = (id, visible) => {
  const el = document.getElementById(id);
  if (!el) return;
  el.classList.toggle('hidden', !visible);
};

if ('serviceWorker' in navigator) {
  window.addEventListener('load', () => {
    navigator.serviceWorker.register('/apex-sw.js')
      .catch((error) => console.warn('Apex offline shell registration failed:', error));
  });
}

function isCustomerSessionCurrent(token, generation) {
  return state.token === token && state.sessionGeneration === generation;
}

function startResendCooldown(button, seconds = 60) {
  let remaining = seconds;
  button.disabled = true;
  button.textContent = `Resend code in ${remaining}s`;
  const timer = window.setInterval(() => {
    remaining -= 1;
    if (remaining <= 0) {
      window.clearInterval(timer);
      button.disabled = false;
      button.textContent = 'Resend code';
      return;
    }
    button.textContent = `Resend code in ${remaining}s`;
  }, 1000);
}

function bindTabs() {
  document.querySelectorAll('.tab').forEach((button) => {
    button.addEventListener('click', () => {
      document.querySelectorAll('.tab').forEach((btn) => btn.classList.toggle('active', btn === button));
      const target = button.dataset.target;
      document.querySelectorAll('.auth-form').forEach((form) => form.classList.toggle('active', form.id === target));
    });
  });
}

function bindCustomerActionButtons() {
  document.querySelectorAll('[data-action]').forEach((button) => {
    button.addEventListener('click', () => {
      const actions = {
        showDeposit: 'depositCard',
        showTransfer: 'transferCard',
        showExternalTransfer: 'externalTransferCard',
        showKyc: 'kycCard',
        showAirtime: 'airtimeCard',
        showWithdrawalPin: 'withdrawalPinCard',
        showSupport: 'supportCard',
        showMt5: 'mt5Card',
        showLoans: 'loansCard',
        showMt5: 'mt5Card',
        showLoans: 'loansCard',
        showCommunity: 'communityCard',
        showAid: 'aidCard',
      };
      const target = actions[button.dataset.action];
      if (!target) return;
      document.querySelectorAll('.form-card').forEach((card) => {
        card.classList.toggle('hidden', card.id !== target);
      });
      document.getElementById(target).scrollIntoView({ behavior: 'smooth', block: 'center' });
    });
  });
}

function bindPageNavigation() {
  document.querySelectorAll('[data-scroll]').forEach((button) => {
    button.addEventListener('click', () => {
      const target = document.getElementById(button.dataset.scroll);
      if (!target) return;
      target.scrollIntoView({ behavior: 'smooth', block: 'start' });
      if (button.closest('.mobile-nav')) {
        document.querySelectorAll('.mobile-nav [data-scroll]').forEach((item) => {
          item.classList.toggle('active', item === button);
        });
      }
    });
  });
}

function refreshScannerSubscriptionUI() {
  const status = document.getElementById('scannerSubscriptionStatus');
  const purchaseButton = document.getElementById('purchaseScannerButton');
  if (!status || !purchaseButton) return;

  const expiresAt = state.scannerExpiresAt ? new Date(state.scannerExpiresAt) : null;
  const hasValidExpiry = expiresAt && Number.isFinite(expiresAt.getTime());
  state.scannerSubscriptionActive = Boolean(hasValidExpiry && expiresAt.getTime() > Date.now());
  if (state.scannerSubscriptionActive) {
    const remaining = expiresAt.getTime() - Date.now();
    const days = Math.floor(remaining / (24 * 60 * 60 * 1000));
    const hours = Math.floor((remaining % (24 * 60 * 60 * 1000)) / (60 * 60 * 1000));
    const minutes = Math.floor((remaining % (60 * 60 * 1000)) / (60 * 1000));
    const purchasedAt = state.scannerPurchasedAt ? new Date(state.scannerPurchasedAt).toLocaleString() : 'recently';
    status.textContent = `Access active. Purchased ${purchasedAt}; expires ${expiresAt.toLocaleString()} (${days}d ${hours}h ${minutes}m remaining).`;
  } else if (hasValidExpiry) {
    status.textContent = `Access expired ${expiresAt.toLocaleString()}. Purchase another 7 days to use the scanner.`;
  } else {
    status.textContent = 'No active weekly purchase. Purchase access to use chart analysis.';
  }

  purchaseButton.disabled = state.scannerSubscriptionActive;
  purchaseButton.textContent = state.scannerSubscriptionActive
    ? 'Scanner access active'
    : 'Purchase 7-day access — ₦2,000';

  const chartInputs = [
    document.getElementById('chartH4Screenshot'),
    document.getElementById('chartH1Screenshot'),
    document.getElementById('chartM15Screenshot'),
  ].filter(Boolean);
  const chartResult = document.getElementById('chartAnalysisResult');
  const analysisInProgress = chartResult && chartResult.getAttribute('aria-busy') === 'true';
  chartInputs.forEach((input) => { input.disabled = !state.scannerSubscriptionActive || analysisInProgress; });
  const allSelected = chartInputs.length === 3 && chartInputs.every((input) => input.files && input.files.length);
  const analyzeButton = document.getElementById('analyzeChartsButton');
  if (analyzeButton) {
    analyzeButton.disabled = !state.scannerSubscriptionActive || !state.groqAssistantConfigured || !allSelected || analysisInProgress;
  }
  const clearButton = document.getElementById('clearChartsButton');
  if (clearButton && chartResult) {
    const hasSelectedCharts = chartInputs.some((input) => input.files && input.files.length);
    clearButton.disabled = (!hasSelectedCharts && !chartResult.textContent.trim()) || chartResult.getAttribute('aria-busy') === 'true';
  }
  if (!state.scannerSubscriptionActive) {
    const chartStatus = document.getElementById('chartScannerStatus');
    if (chartStatus) chartStatus.textContent = 'Purchase weekly scanner access to upload charts and analyze them.';
  }
}

function clearCustomerWorkspace() {
  const dashboardView = document.getElementById('dashboardView');
  if (!dashboardView) return;

  dashboardView.querySelectorAll('form').forEach((form) => form.reset());
  dashboardView.querySelectorAll('img').forEach((image) => {
    if (image.dataset.objectUrl) URL.revokeObjectURL(image.dataset.objectUrl);
    delete image.dataset.objectUrl;
    image.removeAttribute('src');
    image.classList.add('hidden');
  });
  dashboardView.querySelectorAll('.investment-result').forEach((result) => {
    result.textContent = '';
    result.classList.add('hidden');
    result.classList.remove('error-text');
    result.setAttribute('aria-busy', 'false');
  });
  ['communityMemberStatus', 'communityProgramTerms', 'communityWorkFeedback', 'communityWorkProgress',
    'communityTaskList', 'communityPayoutList', 'aidProgramStatus', 'aidApplicationList', 'aidAwardList']
    .forEach((id) => {
      const element = document.getElementById(id);
      if (element) element.textContent = '';
    });
  ['mt5AccountList', 'aiTradingPlans', 'loanHistory', 'communityTaskList', 'communityPayoutList',
    'aidApplicationList', 'aidAwardList'].forEach((id) => {
    const element = document.getElementById(id);
    if (element) element.replaceChildren();
  });
  ['communityWorkPanel', 'loanTermsAcceptance', 'communityReapplyButton'].forEach((id) => show(id, false));
  state.refreshCustomerFeatures = null;

  document.getElementById('balanceLabel').textContent = '₦0';
  document.getElementById('accountNameLabel').textContent = '';
  document.getElementById('accountNumberLabel').textContent = '—';
  document.getElementById('customerNameLabel').textContent = '';
  document.getElementById('tierLabel').textContent = 'tier_0';
  document.getElementById('kycLabel').textContent = 'not_started';
  document.getElementById('notificationList').innerHTML = '<li><strong>No notifications yet.</strong></li>';
  document.getElementById('transactionList').innerHTML = '<div>No transactions yet.</div>';
  document.getElementById('freeTransfersLabel').textContent = 'You have 3 free transfers left this month.';
  document.getElementById('scannerPurchaseFeedback').classList.add('hidden');
  document.getElementById('scannerPurchaseFeedback').textContent = '';
  state.scannerPurchasedAt = null;
  state.scannerExpiresAt = null;
  refreshScannerSubscriptionUI();
}

function renderCustomerDashboard(data) {
  const { customer, account, notifications, transactions } = data;
  if (!customer || !account) return;

  state.scannerPurchasedAt = data.scannerSubscription?.purchasedAt || null;
  state.scannerExpiresAt = data.scannerSubscription?.expiresAt || null;
  refreshScannerSubscriptionUI();

  document.getElementById('balanceLabel').textContent = `₦${Number(account.balance).toLocaleString()}`;
  document.getElementById('accountNameLabel').textContent = customer.verifiedName || customer.fullName;
  document.getElementById('accountNumberLabel').textContent = account.account_number;
  document.getElementById('customerNameLabel').textContent = customer.verifiedName || customer.fullName;
  document.getElementById('tierLabel').textContent = account.tier || 'tier_0';
  document.getElementById('kycLabel').textContent = customer.kycStatus || 'not_started';

  const identityStatus = document.getElementById('identityReviewStatus');
  if (identityStatus) {
    identityStatus.textContent = customer.identityVerified
      ? `Manually verified as ${customer.verifiedName}.`
      : customer.kycStatus === 'pending_review'
        ? 'Your manual identity review is pending. Approval timing is not guaranteed.'
        : 'Request an administrator review to enable eligible transfers and investment estimates. Enter only the document type and last four digits here; an administrator must review your identity separately through a secure channel.';
  }
  const withdrawalPinStatus = document.getElementById('withdrawalPinStatus');
  if (withdrawalPinStatus) {
    withdrawalPinStatus.textContent = customer.withdrawalPinSet
      ? 'A four-digit withdrawal PIN is set. You can update it after confirming your account password.'
      : 'Create a four-digit PIN to authorize external-bank withdrawal requests.';
  }
  const freeTransfersLabel = document.getElementById('freeTransfersLabel');
  if (freeTransfersLabel) {
    freeTransfersLabel.textContent = `You have ${data.freeTransfersLeft ?? 3} free transfers left this month.`;
  }

  const mt5Status = document.getElementById('mt5Status');
  const mt5List = document.getElementById('mt5AccountList');
  if (mt5Status) mt5Status.textContent = data.mt5Accounts?.length
    ? `${data.mt5Accounts.length} MT5 account(s) linked to this Apex account.`
    : 'No MT5 account linked yet.';
  if (mt5List) {
    mt5List.innerHTML = (data.mt5Accounts || []).map((mt5) => `
      <div class="transaction-row">
        <div>
          <strong>${escapeHtml(mt5.broker_name)} • ${escapeHtml(mt5.login)}</strong>
          <small>${escapeHtml(mt5.server)} • ${escapeHtml(mt5.expected_mode)} • ${escapeHtml(mt5.connection_status)}</small>
          <small>Region: ${escapeHtml(mt5.region || 'pending')} • State: ${escapeHtml(mt5.account_state || 'unknown')}</small>
        </div>
        <div class="quick-actions">
          <button type="button" data-mt5-snapshot="${escapeHtml(mt5.id)}" class="secondary">Refresh</button>
          <button type="button" data-mt5-disconnect="${escapeHtml(mt5.id)}" class="secondary">Disconnect</button>
        </div>
      </div>
    `).join('');
  }

  const tradingStatus = document.getElementById('tradingSubscriptionStatus');
  if (tradingStatus) {
    tradingStatus.textContent = data.tradingSubscription
      ? `${data.tradingSubscription.plan.name} active until ${new Date(data.tradingSubscription.expiresAt).toLocaleString()}.`
      : 'No active AI trading subscription.';
  }
  const hasMt5 = Boolean(data.mt5Accounts?.length);
  document.getElementById('mt5TradingControlsForm')?.classList.toggle('hidden', !hasMt5);
  document.getElementById('mt5ManualTradeForm')?.classList.toggle('hidden', !hasMt5);
  ['mt5TradingAccountSelect', 'mt5ManualTradeAccountSelect'].forEach((id) => {
    const select = document.getElementById(id);
    if (select) select.innerHTML = (data.mt5Accounts || []).map((mt5) =>
      `<option value="${escapeHtml(mt5.id)}">${escapeHtml(mt5.broker_name)} • ${escapeHtml(mt5.login)}</option>`).join('');
  });

  const loan = data.loan;
  if (loan) {
    const loanEligibility = document.getElementById('loanEligibilityStatus');
    if (loanEligibility) {
      loanEligibility.textContent = loan.eligibility?.eligible
        ? 'You meet the disclosed eligibility checks.'
        : `Not currently eligible. Banking age: ${loan.eligibility?.bankingDays ?? 0}/${60} days.`;
    }
    const loanTerms = document.getElementById('loanTermsStatus');
    if (loanTerms) {
      loanTerms.textContent = `Current terms: borrow ₦${loan.terms.principal.toLocaleString()}, repay ₦${loan.terms.repaymentAmount.toLocaleString()} in ${loan.terms.repaymentDays} days. No late-payment penalty is currently configured.`;
    }
    const loanList = document.getElementById('loanList');
    if (loanList) {
      loanList.innerHTML = (loan.loans || []).map((item) => `
        <div class="transaction-row">
          <div>
            <strong>Loan ₦${Number(item.principal).toLocaleString()} • ${escapeHtml(item.status)}</strong>
            <small>Repay ₦${Number(item.repayment_amount).toLocaleString()} • ₦${Number(item.amount_repaid).toLocaleString()} paid</small>
            <small>Due ${item.due_at ? new Date(item.due_at).toLocaleString() : '—'}</small>
          </div>
        </div>
      `).join('') || '<small>No loans yet.</small>';
    }
  }

  const bankSelect = document.getElementById('externalBankSelect');
  if (bankSelect && !bankSelect.dataset.loaded) {
    fetch(apiUrl('/api/config')).then(res => res.json()).then((config) => {
      bankSelect.innerHTML = config.supportedBanks.map(bank => `<option value="${escapeHtml(bank.code)}">${escapeHtml(bank.name)}</option>`).join('');
      const bankName = document.getElementById('externalBankName');
      if (bankName) bankName.value = config.supportedBanks[0]?.name || '';
      bankSelect.addEventListener('change', () => {
        const selected = config.supportedBanks.find((bank) => bank.code === bankSelect.value);
        if (bankName) bankName.value = selected?.name || '';
      });
      bankSelect.dataset.loaded = 'true';
    });
  }

  const notifList = document.getElementById('notificationList');
  notifList.innerHTML = (notifications || []).map((n) => `
    <li>
      <strong>${escapeHtml(n.title)}</strong>
      <small>${escapeHtml(n.message)}</small>
      <small>${new Date(n.created_at).toLocaleString()}</small>
    </li>
  `).join('') || '<li><strong>No notifications yet.</strong></li>';

  const txnList = document.getElementById('transactionList');
  txnList.innerHTML = (transactions || []).map((t) => `
    <div class="transaction-row">
      <div>
        <strong>${escapeHtml(t.entry_type)}</strong>
        <small>${new Date(t.created_at).toLocaleString()}</small>
        ${t.entry_type === 'external_transfer' && t.reference ? `<small>Bank reference: ${escapeHtml(t.reference)}</small>` : ''}
      </div>
      <span class="${t.direction === 'in' ? 'amount-positive' : 'amount-negative'}">
        ${t.direction === 'in' ? '+' : '-'}₦${Number(t.amount).toLocaleString()}
      </span>
    </div>
  `).join('') || '<div>No transactions yet.</div>';
  if (state.refreshCustomerFeatures) state.refreshCustomerFeatures();
}

async function loadCustomerSession() {
  if (!state.token) {
    show('authView', true);
    show('dashboardView', false);
    show('customerBottomNav', false);
    return;
  }

  const sessionToken = state.token;
  const sessionGeneration = state.sessionGeneration;
  try {
    const data = await api('/api/customer/me', { token: sessionToken });
    if (state.token !== sessionToken || state.sessionGeneration !== sessionGeneration) return;
    renderCustomerDashboard(data);
    show('authView', false);
    show('dashboardView', true);
    show('customerBottomNav', true);
    document.getElementById('logoutBtn').classList.remove('hidden');
  } catch (error) {
    if (state.token !== sessionToken || state.sessionGeneration !== sessionGeneration) return;
    localStorage.removeItem('smcToken');
    state.token = '';
    state.sessionGeneration += 1;
    clearCustomerWorkspace();
    show('authView', true);
    show('dashboardView', false);
    show('customerBottomNav', false);
    console.error(error);
  }
}

function bindCustomerForms() {
  if (!document.getElementById('registerForm')) return;

  const registerForm = document.getElementById('registerForm');
  registerForm.addEventListener('submit', async (event) => {
    event.preventDefault();
    const form = event.currentTarget;
    const payload = Object.fromEntries(new FormData(form).entries());
    try {
      const response = await api('/api/auth/register', { method: 'POST', body: JSON.stringify(payload) });
      state.token = response.token;
      state.sessionGeneration += 1;
      localStorage.setItem('smcToken', response.token);
      clearCustomerWorkspace();
      form.reset();
      await loadCustomerSession();
    } catch (error) {
      alert(error.message);
    }
  });

  document.getElementById('loginForm').addEventListener('submit', async (event) => {
    event.preventDefault();
    const form = event.currentTarget;
    const payload = Object.fromEntries(new FormData(form).entries());
    try {
      const response = await api('/api/auth/login', { method: 'POST', body: JSON.stringify(payload) });
      state.token = response.token;
      state.sessionGeneration += 1;
      localStorage.setItem('smcToken', response.token);
      clearCustomerWorkspace();
      form.reset();
      await loadCustomerSession();
    } catch (error) {
      alert(error.message);
    }
  });

  const depositReceiptInput = document.getElementById('depositReceiptScreenshot');
  const depositReceiptPreview = document.getElementById('depositReceiptPreview');
  const removeDepositReceipt = document.getElementById('removeDepositReceipt');
  const clearDepositReceipt = () => {
    if (depositReceiptPreview.dataset.objectUrl) URL.revokeObjectURL(depositReceiptPreview.dataset.objectUrl);
    delete depositReceiptPreview.dataset.objectUrl;
    depositReceiptInput.value = '';
    depositReceiptPreview.removeAttribute('src');
    depositReceiptPreview.classList.add('hidden');
    removeDepositReceipt.disabled = true;
  };
  depositReceiptInput.addEventListener('change', () => {
    if (depositReceiptPreview.dataset.objectUrl) URL.revokeObjectURL(depositReceiptPreview.dataset.objectUrl);
    delete depositReceiptPreview.dataset.objectUrl;
    depositReceiptPreview.removeAttribute('src');
    depositReceiptPreview.classList.add('hidden');
    const file = depositReceiptInput.files && depositReceiptInput.files[0];
    if (!file) {
      removeDepositReceipt.disabled = true;
      return;
    }
    if (!['image/png', 'image/jpeg'].includes(file.type) || file.size > 1500000) {
      depositReceiptInput.value = '';
      removeDepositReceipt.disabled = true;
      alert('Choose a PNG or JPEG payment screenshot no larger than 1.5 MB.');
      return;
    }
    const objectUrl = URL.createObjectURL(file);
    depositReceiptPreview.src = objectUrl;
    depositReceiptPreview.dataset.objectUrl = objectUrl;
    depositReceiptPreview.classList.remove('hidden');
    removeDepositReceipt.disabled = false;
  });
  removeDepositReceipt.addEventListener('click', clearDepositReceipt);

  document.getElementById('depositForm').addEventListener('submit', async (event) => {
    event.preventDefault();
    const form = event.currentTarget;
    const formData = new FormData(form);
    const receiptFile = formData.get('receiptScreenshot');
    const payload = Object.fromEntries([...formData.entries()].filter(([name]) => name !== 'receiptScreenshot'));
    const submitButton = form.querySelector('button[type="submit"]');
    submitButton.disabled = true;
    try {
      if (receiptFile && receiptFile.size > 0) {
        const screenshot = await new Promise((resolve, reject) => {
          const reader = new FileReader();
          reader.onerror = () => reject(new Error('Could not read the payment screenshot.'));
          reader.onload = () => {
            const dataUrl = String(reader.result || '');
            const commaIndex = dataUrl.indexOf(',');
            if (commaIndex < 0) {
              reject(new Error('Could not prepare the payment screenshot.'));
              return;
            }
            resolve({ mimeType: receiptFile.type, data: dataUrl.slice(commaIndex + 1) });
          };
          reader.readAsDataURL(receiptFile);
        });
        payload.receiptScreenshot = screenshot;
      }
      const response = await api('/api/customer/deposit', {
        method: 'POST',
        body: JSON.stringify({ ...payload, amount: Number(payload.amount) }),
      });
      alert(`${response.message}${response.screenshotAttached ? ' Screenshot attached for administrator review.' : ''}`);
      form.reset();
      clearDepositReceipt();
      await loadCustomerSession();
    } catch (error) {
      alert(error.message);
    } finally {
      submitButton.disabled = false;
    }
  });

  const transferForm = document.getElementById('transferForm');
  const recipientPreview = document.getElementById('transferRecipientPreview');
  let recipientLookupTimer;
  let recipientLookupRequest = 0;
  transferForm.elements.recipientIdentifier.addEventListener('input', () => {
    const identifier = transferForm.elements.recipientIdentifier.value.trim();
    const requestId = ++recipientLookupRequest;
    window.clearTimeout(recipientLookupTimer);
    recipientPreview.textContent = '';
    if (!identifier) {
      recipientPreview.classList.add('hidden');
      return;
    }
    recipientPreview.textContent = 'Looking up Apex account…';
    recipientPreview.classList.remove('hidden');
    recipientLookupTimer = window.setTimeout(async () => {
      try {
        const result = await api(`/api/customer/recipient/lookup?identifier=${encodeURIComponent(identifier)}`);
        if (requestId !== recipientLookupRequest || transferForm.elements.recipientIdentifier.value.trim() !== identifier) return;
        const nameStatus = result.recipientNameVerified ? 'identity verified' : 'registered name, not independently verified';
        recipientPreview.textContent = `${result.recipientName} · ${nameStatus} · ${result.recipientAccountNumber}`;
      } catch (error) {
        if (requestId !== recipientLookupRequest || transferForm.elements.recipientIdentifier.value.trim() !== identifier) return;
        recipientPreview.textContent = error.message;
      }
    }, 350);
  });
  transferForm.addEventListener('submit', async (event) => {
    event.preventDefault();
    const form = event.currentTarget;
    const payload = Object.fromEntries(new FormData(form).entries());
    try {
      payload.amount = Number(payload.amount);
      const preview = await api('/api/customer/transfer/internal/preview', { method: 'POST', body: JSON.stringify(payload) });
      const nameStatus = preview.recipientNameVerified ? 'identity verified' : 'registered name';
      recipientPreview.textContent = `Recipient name: ${preview.recipientName} (${nameStatus}) · Apex account: ${preview.recipientAccountNumber}`;
      recipientPreview.classList.remove('hidden');
      const confirmed = window.confirm(
        `Confirm transfer?\n\nReceiver: ${preview.recipientName} (${nameStatus})\nBank: ${preview.bankName}\nAmount: ₦${preview.amount.toLocaleString()}\nFee: ₦${preview.fee.toLocaleString()}\nTotal: ₦${preview.total.toLocaleString()}`
      );
      if (!confirmed) return;
      const response = await api('/api/customer/transfer/internal', {
        method: 'POST',
        body: JSON.stringify({ ...payload, idempotencyKey: crypto.randomUUID() }),
      });
      const receipt = document.getElementById('transferReceipt');
      receipt.textContent = `APEX BANK TRANSFER RECEIPT\nStatus: Completed\nReference: ${response.reference}\nReceiver: ${response.recipientName}\nAmount: ₦${Number(response.amount).toLocaleString()}\nFee: ₦${Number(response.fee).toLocaleString()}\nTotal: ₦${Number(response.total).toLocaleString()}`;
      receipt.classList.remove('hidden');
      alert(`${response.message}\nReceipt reference: ${response.reference}`);
      form.reset();
      recipientLookupRequest += 1;
      window.clearTimeout(recipientLookupTimer);
      recipientPreview.textContent = '';
      recipientPreview.classList.add('hidden');
      await loadCustomerSession();
    } catch (error) {
      recipientPreview.textContent = error.message;
      recipientPreview.classList.remove('hidden');
      alert(error.message);
    }
  });

  const externalTransferForm = document.getElementById('externalTransferForm');
  externalTransferForm.addEventListener('submit', async (event) => {
    event.preventDefault();
    const form = event.currentTarget;
    const payload = Object.fromEntries(new FormData(form).entries());
    try {
      payload.amount = Number(payload.amount);
      const preview = await api('/api/customer/transfer/external/preview', { method: 'POST', body: JSON.stringify(payload) });
      const confirmed = window.confirm(
        'Confirm external transfer request?\n\nReceiver: ' + preview.recipientName + '\nBank: ' + preview.bankName + '\nAmount: NGN ' + preview.amount.toLocaleString() + '\nFee: NGN ' + preview.fee.toLocaleString() + '\nTotal: NGN ' + preview.total.toLocaleString() + '\n\n' + preview.message
      );
      if (!confirmed) return;
      const response = await api('/api/customer/transfer/external', {
        method: 'POST',
        body: JSON.stringify({ ...payload, idempotencyKey: crypto.randomUUID() }),
      });
      alert(response.message + '\nReference: ' + response.reference);
      form.reset();
      await loadCustomerSession();
    } catch (error) {
      alert(error.message);
    }
  });

  document.getElementById('withdrawalPinForm').addEventListener('submit', async (event) => {
    event.preventDefault();
    const form = event.currentTarget;
    const payload = Object.fromEntries(new FormData(form).entries());
    try {
      const response = await api('/api/customer/withdrawal-pin', { method: 'PUT', body: JSON.stringify(payload) });
      alert(response.message);
      form.reset();
      await loadCustomerSession();
    } catch (error) {
      alert(error.message);
    }
  });

  document.getElementById('supportForm').addEventListener('submit', async (event) => {
    event.preventDefault();
    const form = event.currentTarget;
    const payload = Object.fromEntries(new FormData(form).entries());
    try {
      const response = await api('/api/customer/support', { method: 'POST', body: JSON.stringify(payload) });
      alert(`Support ticket created: ${response.ticketId}`);
      form.reset();
    } catch (error) {
      alert(error.message);
    }
  });

  document.getElementById('identityReviewForm').addEventListener('submit', async (event) => {
    event.preventDefault();
    const form = event.currentTarget;
    const payload = Object.fromEntries(new FormData(form).entries());
    try {
      const response = await api('/api/customer/kyc', { method: 'POST', body: JSON.stringify(payload) });
      form.reset();
      await loadCustomerSession();
      alert(response.message);
    } catch (error) {
      alert(error.message);
    }
  });

  document.getElementById('airtimeForm').addEventListener('submit', async (event) => {
    event.preventDefault();
    const form = event.currentTarget;
    const payload = Object.fromEntries(new FormData(form).entries());
    payload.amount = Number(payload.amount);
    payload.idempotencyKey = crypto.randomUUID();
    try {
      const response = await api('/api/customer/airtime', { method: 'POST', body: JSON.stringify(payload) });
      alert(`${response.message}\nReference: ${response.reference}`);
      form.reset();
      await loadCustomerSession();
    } catch (error) {
      alert(error.message);
    }
  });

  const supportAssistantForm = document.getElementById('supportAssistantForm');
  const supportAssistantSubmit = document.getElementById('supportAssistantSubmit');
  const supportAssistantAnswer = document.getElementById('supportAssistantAnswer');
  supportAssistantForm.addEventListener('submit', async (event) => {
    event.preventDefault();
    const form = event.currentTarget;
    const question = form.elements.question.value.trim();
    supportAssistantSubmit.disabled = true;
    supportAssistantAnswer.textContent = 'Apex AI is preparing a response…';
    supportAssistantAnswer.classList.remove('hidden', 'error-text');
    supportAssistantAnswer.setAttribute('aria-busy', 'true');
    try {
      const response = await api('/api/customer/assistant', {
        method: 'POST',
        body: JSON.stringify({ question, consent: true }),
      });
      supportAssistantAnswer.textContent = response.answer;
      supportAssistantAnswer.classList.remove('error-text');
    } catch (error) {
      supportAssistantAnswer.textContent = error.message;
      supportAssistantAnswer.classList.add('error-text');
    } finally {
      supportAssistantAnswer.setAttribute('aria-busy', 'false');
      supportAssistantSubmit.disabled = !state.groqAssistantConfigured;
    }
  });

  document.getElementById('investmentEstimateForm').addEventListener('submit', async (event) => {
    event.preventDefault();
    const form = event.currentTarget;
    const result = document.getElementById('investmentEstimateResult');
    const formData = new FormData(form);
    const amount = Number(formData.get('amount'));
    const plan = String(formData.get('plan') || '');
    try {
      const estimate = await api('/api/customer/investments/estimate', {
        method: 'POST',
        body: JSON.stringify({ amount, plan }),
      });
      result.textContent = `${estimate.plan} preview (${estimate.ratePercent}% for ${estimate.termDays} days)\nEstimated gain: ₦${Number(estimate.estimatedProfit).toLocaleString()}\nEstimated value at maturity: ₦${Number(estimate.estimatedMaturityAmount).toLocaleString()}\nMaturity date: ${new Date(estimate.maturityDate).toLocaleDateString()}\n${estimate.disclosure}`;
      result.classList.remove('hidden', 'error-text');
    } catch (error) {
      result.textContent = error.message;
      result.classList.remove('hidden');
      result.classList.add('error-text');
    }
  });

  document.getElementById('copyApexAccount').addEventListener('click', async () => {
    const accountNumber = document.getElementById('accountNumberLabel').textContent;
    try {
      await navigator.clipboard.writeText(accountNumber);
      alert('Your Apex account number was copied.');
    } catch (error) {
      alert(`Could not access the clipboard. Copy this number manually: ${accountNumber}`);
    }
  });

  document.getElementById('copyCollectionAccount').addEventListener('click', async () => {
    try {
      await navigator.clipboard.writeText('8880207053');
      alert('Collection account number copied.');
    } catch (error) {
      alert('Could not access the clipboard. Please copy the collection account number manually.');
    }
  });

  const chartInputs = [
    { input: document.getElementById('chartH4Screenshot'), preview: document.getElementById('chartH4Preview') },
    { input: document.getElementById('chartH1Screenshot'), preview: document.getElementById('chartH1Preview') },
    { input: document.getElementById('chartM15Screenshot'), preview: document.getElementById('chartM15Preview') },
  ];
  const chartScannerStatus = document.getElementById('chartScannerStatus');
  const analyzeChartsButton = document.getElementById('analyzeChartsButton');
  const clearChartsButton = document.getElementById('clearChartsButton');
  const chartAnalysisResult = document.getElementById('chartAnalysisResult');
  const updateClearChartsButton = () => {
    const hasSelectedCharts = chartInputs.some(({ input }) => input.files && input.files.length);
    clearChartsButton.disabled = (!hasSelectedCharts && !chartAnalysisResult.textContent.trim())
      || chartAnalysisResult.getAttribute('aria-busy') === 'true';
  };
  const updateChartPreviews = () => {
    const allSelected = chartInputs.every(({ input }) => input.files && input.files.length);
    const accessActive = Boolean(state.scannerExpiresAt && Date.parse(state.scannerExpiresAt) > Date.now());
    state.scannerSubscriptionActive = accessActive;
    analyzeChartsButton.disabled = !state.groqAssistantConfigured || !accessActive || !allSelected;
    if (!accessActive) {
      chartScannerStatus.textContent = 'Purchase weekly scanner access to upload charts and analyze them.';
    } else if (!state.groqAssistantConfigured) {
      chartScannerStatus.textContent = 'Apex AI is temporarily unavailable.';
    } else if (allSelected) {
      chartScannerStatus.textContent = 'All three charts are ready. Select Analyze to compare H4, H1, and M15.';
    } else {
      chartScannerStatus.textContent = 'Upload H4, H1, and M15 charts to enable analysis.';
    }
    updateClearChartsButton();
  };
  fetch(apiUrl('/api/config'))
    .then((response) => {
      if (!response.ok) throw new Error('Could not check AI service availability.');
      return response.json();
    })
    .then((config) => {
      state.groqAssistantConfigured = Boolean(config.groqAssistantConfigured);
      document.getElementById('aiProviderStatus').textContent = state.groqAssistantConfigured
        ? 'Apex AI assistant is configured; select Ask AI to check the connection.'
        : 'Apex AI assistant is temporarily unavailable.';
      supportAssistantSubmit.disabled = !state.groqAssistantConfigured;
      refreshScannerSubscriptionUI();
      updateChartPreviews();
    })
    .catch((error) => {
      document.getElementById('aiProviderStatus').textContent = error.message;
      supportAssistantSubmit.disabled = true;
      refreshScannerSubscriptionUI();
      updateChartPreviews();
    });
  const purchaseScannerButton = document.getElementById('purchaseScannerButton');
  const scannerPurchaseFeedback = document.getElementById('scannerPurchaseFeedback');
  purchaseScannerButton.addEventListener('click', async () => {
    scannerPurchaseFeedback.textContent = '';
    scannerPurchaseFeedback.classList.add('hidden');
    scannerPurchaseFeedback.classList.remove('error-text');
    purchaseScannerButton.disabled = true;
    try {
      const purchase = await api('/api/customer/scanner-subscription/purchase', {
        method: 'POST',
        body: JSON.stringify({}),
      });
      await loadCustomerSession();
      scannerPurchaseFeedback.textContent = purchase.message;
      scannerPurchaseFeedback.classList.remove('hidden');
    } catch (error) {
      scannerPurchaseFeedback.textContent = error.message;
      scannerPurchaseFeedback.classList.remove('hidden');
      scannerPurchaseFeedback.classList.add('error-text');
    } finally {
      refreshScannerSubscriptionUI();
    }
  });
  if (scannerStatusTimer) window.clearInterval(scannerStatusTimer);
  scannerStatusTimer = window.setInterval(refreshScannerSubscriptionUI, 60000);
  clearChartsButton.addEventListener('click', () => {
    chartInputs.forEach(({ input, preview }) => {
      if (preview.dataset.objectUrl) URL.revokeObjectURL(preview.dataset.objectUrl);
      delete preview.dataset.objectUrl;
      input.value = '';
      preview.removeAttribute('src');
      preview.classList.add('hidden');
    });
    chartAnalysisResult.textContent = '';
    chartAnalysisResult.classList.add('hidden');
    chartAnalysisResult.classList.remove('error-text');
    chartAnalysisResult.setAttribute('aria-busy', 'false');
    updateChartPreviews();
    chartScannerStatus.textContent = state.scannerSubscriptionActive
      ? 'Charts and analysis cleared from this page.'
      : 'Purchase weekly scanner access to upload charts and analyze them.';
  });
  chartInputs.forEach(({ input, preview }) => {
    input.addEventListener('change', () => {
      chartAnalysisResult.textContent = '';
      chartAnalysisResult.classList.add('hidden');
      chartAnalysisResult.classList.remove('error-text');
      chartAnalysisResult.setAttribute('aria-busy', 'false');
      const file = input.files && input.files[0];
      if (preview.dataset.objectUrl) URL.revokeObjectURL(preview.dataset.objectUrl);
      delete preview.dataset.objectUrl;
      if (!file) {
        preview.removeAttribute('src');
        preview.classList.add('hidden');
        updateChartPreviews();
        return;
      }
      if (!['image/png', 'image/jpeg'].includes(file.type) || file.size > 1500000) {
        input.value = '';
        preview.removeAttribute('src');
        preview.classList.add('hidden');
        chartScannerStatus.textContent = 'Choose a PNG or JPEG chart image no larger than 1.5 MB.';
        updateChartPreviews();
        return;
      }
      const objectUrl = URL.createObjectURL(file);
      preview.src = objectUrl;
      preview.dataset.objectUrl = objectUrl;
      preview.classList.remove('hidden');
      updateChartPreviews();
    });
  });
  document.getElementById('chartScannerForm').addEventListener('submit', async (event) => {
    event.preventDefault();
    const files = chartInputs.map(({ input }) => input.files && input.files[0]);
    if (!state.groqAssistantConfigured || !state.scannerSubscriptionActive || files.length !== 3 || files.some((file) => !file)) return;
    const readImage = (file) => new Promise((resolve, reject) => {
      const reader = new FileReader();
      reader.onerror = () => reject(new Error('Could not read one of the selected chart images.'));
      reader.onload = () => {
        const dataUrl = String(reader.result || '');
        const commaIndex = dataUrl.indexOf(',');
        if (commaIndex < 0) {
          reject(new Error('Could not prepare one of the selected chart images.'));
          return;
        }
        resolve({ mimeType: file.type, data: dataUrl.slice(commaIndex + 1) });
      };
      reader.readAsDataURL(file);
    });
    const result = document.getElementById('chartAnalysisResult');
    analyzeChartsButton.disabled = true;
    chartScannerStatus.textContent = 'Apex AI is analyzing all three charts…';
    result.textContent = '';
    result.classList.remove('hidden', 'error-text');
    result.setAttribute('aria-busy', 'true');
    chartInputs.forEach(({ input }) => { input.disabled = true; });
    analyzeChartsButton.disabled = true;
    updateClearChartsButton();
    try {
      const [h4, h1, m15] = await Promise.all(files.map(readImage));
      const response = await api('/api/customer/chart-analysis', {
        method: 'POST',
        body: JSON.stringify({ h4, h1, m15, consent: true }),
      });
      result.textContent = response.analysis;
      result.classList.remove('hidden', 'error-text');
      chartScannerStatus.textContent = 'Analysis complete. Review the chart interpretation before making any trading decision.';
    } catch (error) {
      result.textContent = error.message;
      result.classList.add('error-text');
      chartScannerStatus.textContent = 'AI analysis could not be completed.';
    } finally {
      result.setAttribute('aria-busy', 'false');
      refreshScannerSubscriptionUI();
      updateChartPreviews();
    }
  });

  const mt5ConnectForm = document.getElementById('mt5ConnectForm');
  if (mt5ConnectForm) mt5ConnectForm.addEventListener('submit', async (event) => {
    event.preventDefault();
    const form = event.currentTarget;
    const payload = Object.fromEntries(new FormData(form).entries());
    try {
      const response = await api('/api/customer/mt5/accounts', {
        method: 'POST',
        body: JSON.stringify(payload),
      });
      form.reset();
      alert(response.message);
      await loadMt5Data();
    } catch (error) {
      alert(error.message);
    }
  });

  async function loadMt5Data() {
    const sessionToken = state.token;
    const sessionGeneration = state.sessionGeneration;
    try {
      const [accounts, subscriptions] = await Promise.all([
        api('/api/customer/mt5/accounts', { token: sessionToken }),
        api('/api/customer/ai-trading/subscriptions', { token: sessionToken }),
      ]);
      if (!isCustomerSessionCurrent(sessionToken, sessionGeneration)) return;
      const list = document.getElementById('mt5AccountList');
      list.innerHTML = accounts.accounts.map((account) => `
        <div class="transaction-row">
          <div>
            <strong>${escapeHtml(account.broker_name)} • ${escapeHtml(account.login)}</strong>
            <small>${escapeHtml(account.server)} • ${escapeHtml(account.expected_mode)}</small>
            <small>State: ${escapeHtml(account.account_state || account.connection_status)}</small>
          </div>
          <button type="button" class="secondary tiny" data-mt5-status="${escapeHtml(account.id)}">Refresh</button>
          <button type="button" class="secondary tiny" data-mt5-disconnect="${escapeHtml(account.id)}">Disconnect</button>
        </div>
      `).join('') || '<div>No MT5 accounts connected.</div>';
      list.querySelectorAll('[data-mt5-status]').forEach((button) => {
        button.addEventListener('click', async () => {
          try {
            const status = await api(`/api/customer/mt5/accounts/${encodeURIComponent(button.dataset.mt5Status)}/status`);
            const panel = document.getElementById('mt5StatusPanel');
            panel.textContent = status.provisioning
              ? status.message
              : `Broker: ${status.account.brokerName} • Balance: ${status.information?.balance ?? '—'} ${status.information?.currency || ''} • Equity: ${status.information?.equity ?? '—'} • Free margin: ${status.information?.freeMargin ?? '—'} • Positions: ${status.positions?.length ?? 0} • History deals: ${status.history?.length ?? 0}`;
            panel.classList.remove('hidden');
            await loadMt5Data();
          } catch (error) {
            alert(error.message);
          }
        });
      });
      list.querySelectorAll('[data-mt5-disconnect]').forEach((button) => {
        button.addEventListener('click', async () => {
          if (!confirm('Disconnect and remove this MT5 account?')) return;
          try {
            await api(`/api/customer/mt5/accounts/${encodeURIComponent(button.dataset.mt5Disconnect)}`, { method: 'DELETE' });
            await loadMt5Data();
          } catch (error) {
            alert(error.message);
          }
        });
      });

      const accountOptions = accounts.accounts.map((account) =>
        `<option value="${escapeHtml(account.id)}">${escapeHtml(account.broker_name)} • ${escapeHtml(account.login)} • ${escapeHtml(account.expected_mode)}</option>`
      ).join('');
      ['mt5RiskAccount', 'mt5ManualTradeAccount'].forEach((id) => {
        const select = document.getElementById(id);
        if (select) select.innerHTML = accountOptions;
      });

      const status = document.getElementById('aiTradingSubscriptionStatus');
      status.textContent = subscriptions.subscription
        ? `${subscriptions.subscription.name} active until ${new Date(subscriptions.subscription.expiresAt).toLocaleString()}`
        : 'No active AI trading subscription.';
      document.getElementById('aiTradingPlans').innerHTML = subscriptions.plans.map((plan) => `
        <div class="transaction-row">
          <div>
            <strong>${escapeHtml(plan.name)} — ₦${plan.price.toLocaleString()}</strong>
            <small>${plan.durationDays ? `${plan.durationDays} days` : '1 month'} • ${plan.dailyLimit} executed trades/day • ${plan.symbols.join(', ')}</small>
          </div>
          <button type="button" class="secondary tiny" data-ai-plan="${escapeHtml(plan.id)}">Purchase</button>
        </div>
      `).join('');
      document.querySelectorAll('[data-ai-plan]').forEach((button) => {
        button.addEventListener('click', async () => {
          if (!confirm(`Purchase this package using your Apex wallet balance? No automatic renewal will occur.`)) return;
          try {
            const purchase = await api('/api/customer/ai-trading/subscriptions/purchase', {
              method: 'POST',
              body: JSON.stringify({ planId: button.dataset.aiPlan }),
            });
            await loadCustomerSession();
            await loadMt5Data();
            alert(purchase.subscription.name + ' is active.');
          } catch (error) {
            alert(error.message);
          }
        });
      });
    } catch (error) {
      if (!isCustomerSessionCurrent(sessionToken, sessionGeneration)) return;
      document.getElementById('mt5Status').textContent = error.message;
    }
  }

  const mt5RiskControlsForm = document.getElementById('mt5RiskControlsForm');
  if (mt5RiskControlsForm) mt5RiskControlsForm.addEventListener('submit', async (event) => {
    event.preventDefault();
    const form = event.currentTarget;
    const formData = new FormData(form);
    const accountId = formData.get('accountId');
    const payload = {
      maxVolume: Number(formData.get('maxVolume')),
      dailyLossLimit: Number(formData.get('dailyLossLimit')),
      maxOpenPositions: Number(formData.get('maxOpenPositions')),
    };
    if (!accountId) return;
    try {
      const response = await api(`/api/customer/mt5/accounts/${encodeURIComponent(accountId)}/risk-controls`, {
        method: 'PUT',
        body: JSON.stringify(payload),
      });
      alert(response.message);
    } catch (error) {
      alert(error.message);
    }
  });

  const mt5ManualTradeForm = document.getElementById('mt5ManualTradeForm');
  if (mt5ManualTradeForm) mt5ManualTradeForm.addEventListener('submit', async (event) => {
    event.preventDefault();
    const form = event.currentTarget;
    const formData = new FormData(form);
    const accountId = formData.get('accountId');
    const payload = {
      approved: formData.has('approved'),
      action: formData.get('action'),
      symbol: formData.get('symbol'),
      volume: Number(formData.get('volume')),
      stopLoss: Number(formData.get('stopLoss')),
      takeProfit: Number(formData.get('takeProfit')),
    };
    const result = document.getElementById('mt5ManualTradeResult');
    if (!accountId) return;
    try {
      const response = await api(`/api/customer/ai-trading/accounts/${encodeURIComponent(accountId)}/manual-trade`, {
        method: 'POST',
        body: JSON.stringify(payload),
      });
      result.textContent = `Broker-confirmed trade: ${escapeHtml(response.broker?.stringCode || response.broker?.message || 'Trade confirmed')}`;
      result.classList.remove('hidden');
      result.classList.remove('error-text');
      await loadMt5Data();
    } catch (error) {
      result.textContent = error.message;
      result.classList.remove('hidden');
      result.classList.add('error-text');
    }
  });

  async function loadLoans() {
    const sessionToken = state.token;
    const sessionGeneration = state.sessionGeneration;
    try {
      const data = await api('/api/customer/loans', { token: sessionToken });
      if (!isCustomerSessionCurrent(sessionToken, sessionGeneration)) return;
      const eligibilityReasons = [];
      if (!data.eligibility.minimumPeriodMet) eligibilityReasons.push('minimum 60 banking days not met');
      if (!data.eligibility.accountActive) eligibilityReasons.push('Apex account is not active');
      if (data.eligibility.activeLoan) eligibilityReasons.push('current Apex loan must be repaid');
      if (data.eligibility.missingDocuments?.length) eligibilityReasons.push(`missing documents: ${data.eligibility.missingDocuments.join(', ')}`);
      if (data.eligibility.unverifiedDocuments?.length) eligibilityReasons.push(`documents awaiting verification: ${data.eligibility.unverifiedDocuments.join(', ')}`);
      document.getElementById('loanEligibility').textContent = data.eligibility.eligible
        ? `Eligible. Banking age: ${data.eligibility.bankingDays} days.`
        : `Not currently eligible. Banking age: ${data.eligibility.bankingDays ?? 'unknown'} days; ${eligibilityReasons.join('; ') || 'contact Apex for review'}.`;
      const terms = document.getElementById('loanTerms');
      terms.textContent = `Current offer: borrow ₦${data.terms.principal.toLocaleString()}, repay ₦${data.terms.repaymentAmount.toLocaleString()} within ${data.terms.repaymentDays} days. No late-payment fee is configured.`;
      terms.classList.remove('hidden');
      const requestedAmount = document.querySelector('#loanApplicationForm [name="requestedAmount"]');
      requestedAmount.min = String(data.terms.principal);
      requestedAmount.max = String(data.terms.principal);
      requestedAmount.value = String(data.terms.principal);
      document.getElementById('loanApplicationStatus').textContent = data.application
        ? `Application status: ${data.application.status.replaceAll('_', ' ')}${data.application.adminDecision ? ` • Decision: ${data.application.adminDecision}` : ''}`
        : '';
      if (data.application) document.getElementById('loanApplicationStatus').classList.remove('hidden');
      const acceptance = document.getElementById('loanTermsAcceptance');
      const canAccept = data.application?.status === 'approved' && data.application.adminDecision === 'approved';
      show('loanTermsAcceptance', canAccept);
      if (canAccept) {
        document.getElementById('loanApprovedTerms').textContent =
          `Approved terms: borrow ₦${Number(data.application.terms.principal).toLocaleString()}, repay ₦${Number(data.application.terms.repaymentAmount).toLocaleString()} within ${Number(data.application.terms.repaymentDays)} days. No late-payment fees.`;
        document.getElementById('loanAcceptTermsCheckbox').checked = false;
        document.getElementById('loanAcceptTermsButton').dataset.applicationId = data.application.id;
      }
      document.getElementById('loanHistory').innerHTML = data.loans.map((loan) => `
        <div class="transaction-row">
          <div><strong>₦${Number(loan.principal).toLocaleString()} loan</strong><small>Repayment: ₦${Number(loan.repayment_amount).toLocaleString()} • Due ${new Date(loan.due_at).toLocaleString()}</small><small>Status: ${escapeHtml(loan.status)} • Repaid: ₦${Number(loan.amount_repaid).toLocaleString()}</small></div>
          ${loan.status === 'active' ? `<button type="button" class="secondary tiny" data-loan-repay="${escapeHtml(loan.id)}" data-outstanding="${Number(loan.repayment_amount) - Number(loan.amount_repaid)}">Repay outstanding</button>` : ''}
        </div>
      `).join('') || '<div>No loans yet.</div>';
      document.querySelectorAll('[data-loan-repay]').forEach((button) => {
        button.addEventListener('click', async () => {
          if (!confirm(`Voluntarily repay ₦${Number(button.dataset.outstanding).toLocaleString()} from your Apex wallet?`)) return;
          try {
            await api(`/api/customer/loans/${encodeURIComponent(button.dataset.loanRepay)}/repay`, {
              method: 'POST',
              body: JSON.stringify({ amount: Number(button.dataset.outstanding), idempotencyKey: crypto.randomUUID() }),
            });
            await loadCustomerSession();
          } catch (error) {
            alert(error.message);
          }
        });
      });
    } catch (error) {
      if (!isCustomerSessionCurrent(sessionToken, sessionGeneration)) return;
      document.getElementById('loanEligibility').textContent = error.message;
    }
  }

  document.getElementById('loanAcceptTermsButton').addEventListener('click', async (event) => {
    if (!document.getElementById('loanAcceptTermsCheckbox').checked) {
      alert('Confirm that you accept the disclosed loan terms.');
      return;
    }
    try {
      await api(`/api/customer/loans/applications/${encodeURIComponent(event.currentTarget.dataset.applicationId)}/accept-terms`, {
        method: 'PUT',
        body: JSON.stringify({ confirmTerms: true }),
      });
      await loadLoans();
    } catch (error) {
      alert(error.message);
    }
  });

  const loanApplicationForm = document.getElementById('loanApplicationForm');
  if (loanApplicationForm) loanApplicationForm.addEventListener('submit', async (event) => {
    event.preventDefault();
    const form = event.currentTarget;
    const formData = new FormData(form);
    const payload = Object.fromEntries(formData.entries());
    payload.personalDataConsent = formData.has('personalDataConsent');
    payload.nextOfKinConsent = formData.has('nextOfKinConsent');
    payload.declaration = formData.has('declaration');
    const documents = [];
    for (let index = 1; index <= 3; index += 1) {
      const file = formData.get(`loanDocument${index}`);
      if (file && typeof file !== 'string' && file.size) {
        if (file.size > 1500000) {
          alert('Each loan document must be no larger than 1.5 MB.');
          return;
        }
        const dataUrl = await new Promise((resolve, reject) => {
          const reader = new FileReader();
          reader.onload = () => resolve(String(reader.result).split(',')[1]);
          reader.onerror = () => reject(new Error('Could not read a loan document.'));
          reader.readAsDataURL(file);
        });
        documents.push({
          type: index === 1 ? 'identity' : index === 2 ? 'proof_of_address' : 'income_evidence',
          mimeType: file.type,
          data: dataUrl,
        });
      }
    }
    if (documents.length < 3) {
      alert('Attach identity, proof-of-address, and income-evidence documents.');
      return;
    }
    payload.documents = documents;
    try {
      const response = await api('/api/customer/loans/applications', { method: 'POST', body: JSON.stringify(payload) });
      form.reset();
      document.getElementById('loanApplicationStatus').textContent = `Application submitted: ${response.application.status.replaceAll('_', ' ')}.`;
      document.getElementById('loanApplicationStatus').classList.remove('hidden');
      await loadLoans();
    } catch (error) {
      alert(error.message);
    }
  });

  async function readUpload(file) {
    if (!file || file.size > 1500000) throw new Error('Each supporting file must be no larger than 1.5 MB.');
    if (!['image/png', 'image/jpeg', 'application/pdf'].includes(file.type)) {
      throw new Error('Choose a PNG, JPEG, or PDF file.');
    }
    const data = await new Promise((resolve, reject) => {
      const reader = new FileReader();
      reader.onload = () => resolve(String(reader.result || '').split(',')[1] || '');
      reader.onerror = () => reject(new Error('Could not read the selected file.'));
      reader.readAsDataURL(file);
    });
    return { mimeType: file.type, data };
  }

  async function loadCommunityProgram() {
    const sessionToken = state.token;
    const sessionGeneration = state.sessionGeneration;
    try {
      const data = await api('/api/customer/community-program', { token: sessionToken });
      if (!isCustomerSessionCurrent(sessionToken, sessionGeneration)) return;
      const status = document.getElementById('communityMemberStatus');
      const active = data.membershipStatus === 'active';
      const canApply = ['not_applied', 'expired', 'rejected'].includes(data.membershipStatus);
      status.textContent = active
        ? `Approved community admin • ${data.application?.currentRank !== null ? `Rank ${data.application.currentRank}` : 'Rank 0'} • Term ends ${new Date(data.application.termExpiresAt).toLocaleDateString()}.`
        : data.application
          ? `Application status: ${data.membershipStatus.replaceAll('_', ' ')}${data.application.reason ? ` • ${data.application.reason}` : ''}`
          : 'No community admin application yet.';
      show('communityApplicationForm', canApply);
      show('communityWorkPanel', active);
      show('communityReapplyButton', data.membershipStatus === 'expired');
      document.getElementById('communityReapplyButton').onclick = () => show('communityApplicationForm', true);

      const rankText = data.rankPayments.map((amount, rank) => `Rank ${rank}: ₦${Number(amount).toLocaleString()}/month`).join(' • ');
      const bonusText = data.additionalEarningsConfigured
        ? `Additional earnings may be available up to ₦${Number(data.maximumTotalMonthly).toLocaleString()}/month under this rule: ${data.additionalEarningsRule}. They depend on eligible admin-approved work and are not guaranteed.`
        : 'No additional task-earnings rule is currently configured. The ₦60,000 potential-earnings claim is therefore not active.';
      document.getElementById('communityProgramTerms').textContent =
        `${rankText}. Rank payments apply only to eligible members and require reviewed work and admin-approved funded payroll. ${bonusText}`;
      if (active) {
        const rank = Number(data.currentRank);
        document.getElementById('communityWorkProgress').textContent =
          `Rank ${rank} monthly payment: ₦${Number(data.rankPayment).toLocaleString()}. Promotion progress: ${data.progress.approvedTasksAtCurrentRank}/${data.progress.promotionTaskThreshold} approved tasks at this rank. Promotion requires admin approval and cannot skip a rank. This month: ${data.monthStats.approved} approved tasks, ${data.monthStats.pending} awaiting review.`;
        document.getElementById('communityTaskList').innerHTML = data.submissions.map((submission) => `
          <div class="transaction-row">
            <div><strong>${escapeHtml(submission.task_date)} • ${escapeHtml(submission.task_slot)}</strong><small>Status: ${escapeHtml(submission.status)}${submission.admin_reason ? ` • ${escapeHtml(submission.admin_reason)}` : ''}</small></div>
          </div>
        `).join('') || '<div>No work evidence submitted yet.</div>';
        document.getElementById('communityPayoutList').innerHTML = data.payouts.map((payment) => `
          <div class="transaction-row"><div><strong>${escapeHtml(payment.payroll_month)} payroll</strong><small>Rank ${payment.rank} pay ₦${Number(payment.rank_payment).toLocaleString()} + approved-task earnings ₦${Number(payment.additional_payment).toLocaleString()}</small></div><strong>₦${Number(payment.total_payment).toLocaleString()}</strong></div>
        `).join('') || '<div>No community payroll credits yet.</div>';
      }
    } catch (error) {
      if (!isCustomerSessionCurrent(sessionToken, sessionGeneration)) return;
      document.getElementById('communityMemberStatus').textContent = error.message;
    }
  }

  document.getElementById('communityApplicationForm').addEventListener('submit', async (event) => {
    event.preventDefault();
    const payload = Object.fromEntries(new FormData(event.currentTarget).entries());
    payload.communityDataConsent = event.currentTarget.elements.communityDataConsent.checked;
    try {
      await api('/api/customer/community-program/applications', { method: 'POST', body: JSON.stringify(payload) });
      event.currentTarget.reset();
      await loadCommunityProgram();
    } catch (error) {
      document.getElementById('communityApplicationFeedback').textContent = error.message;
      document.getElementById('communityApplicationFeedback').classList.remove('hidden');
    }
  });

  document.getElementById('communityWorkForm').addEventListener('submit', async (event) => {
    event.preventDefault();
    const form = event.currentTarget;
    const file = form.elements.chartEvidence.files[0];
    try {
      const chartEvidence = await readUpload(file);
      chartEvidence.mimeType = file.type;
      await api('/api/customer/community-program/work', {
        method: 'POST',
        body: JSON.stringify({
          taskSlot: form.elements.taskSlot.value,
          note: form.elements.note.value,
          chartEvidence,
        }),
      });
      form.reset();
      document.getElementById('communityWorkFeedback').textContent = 'Evidence received and awaiting admin review.';
      await loadCommunityProgram();
    } catch (error) {
      document.getElementById('communityWorkFeedback').textContent = error.message;
    }
  });

  async function loadAidProgram() {
    const sessionToken = state.token;
    const sessionGeneration = state.sessionGeneration;
    try {
      const data = await api('/api/customer/aid', { token: sessionToken });
      if (!isCustomerSessionCurrent(sessionToken, sessionGeneration)) return;
      const apps = data.applications || [];
      document.getElementById('aidApplicationList').innerHTML = apps.map((application) => `
        <div class="transaction-row">
          <div><strong>${application.aid_type === 'school_fee' ? 'School-fee assistance' : 'Allowance advance'} • ${escapeHtml(application.status)}</strong><small>${application.status === 'shortlisted' ? 'Shortlisted is not funding approval.' : ''}${application.admin_reason ? ` ${escapeHtml(application.admin_reason)}` : ''}</small></div>
          ${application.status === 'approved' && !application.customer_terms_accepted_at ? `<button type="button" class="secondary tiny" data-aid-accept="${escapeHtml(application.id)}">Review and accept terms</button>` : ''}
        </div>
      `).join('') || '<div>No assistance applications yet.</div>';
      document.querySelectorAll('[data-aid-accept]').forEach((button) => {
        button.addEventListener('click', async () => {
          const application = apps.find((item) => item.id === button.dataset.aidAccept);
          const schedule = application?.repayment_schedule || [];
          const terms = `Award: ₦${Number(application.award_amount).toLocaleString()}; total repayable: ₦${Number(application.repayment_total).toLocaleString()}; no fees or interest. Installments: ${schedule.map((item) => `₦${Number(item.amount).toLocaleString()} due ${new Date(item.dueAt).toLocaleDateString()}`).join('; ')}.`;
          if (!confirm(`${terms}\n\nAccept these terms?`)) return;
          try {
            await api(`/api/customer/aid/applications/${encodeURIComponent(application.id)}/accept-terms`, {
              method: 'POST',
              body: JSON.stringify({ confirmTerms: true }),
            });
            await loadAidProgram();
          } catch (error) {
            alert(error.message);
          }
        });
      });
      document.getElementById('aidAwardList').innerHTML = data.awards.map((award) => `
        <div class="transaction-row">
          <div><strong>${award.aid_type === 'school_fee' ? 'School-fee advance' : 'Allowance advance'} • ₦${Number(award.principal).toLocaleString()}</strong><small>Repaid ₦${Number(award.amount_repaid).toLocaleString()} of ₦${Number(award.repayment_total).toLocaleString()} • Due ${new Date(award.due_at).toLocaleDateString()} • ${escapeHtml(award.status)}</small></div>
          ${award.status === 'active' ? `<button type="button" class="secondary tiny" data-aid-repay="${escapeHtml(award.id)}" data-outstanding="${Number(award.repayment_total) - Number(award.amount_repaid)}">Voluntary repayment</button>` : ''}
        </div>
      `).join('') || '<div>No aid awards yet.</div>';
      document.querySelectorAll('[data-aid-repay]').forEach((button) => {
        button.addEventListener('click', async () => {
          const outstanding = Number(button.dataset.outstanding);
          if (!confirm(`Voluntarily pay ₦${outstanding.toLocaleString()} from your wallet? No late fees or transfer restrictions apply.`)) return;
          try {
            await api(`/api/customer/aid/awards/${encodeURIComponent(button.dataset.aidRepay)}/repay`, {
              method: 'POST',
              body: JSON.stringify({ amount: outstanding, idempotencyKey: crypto.randomUUID() }),
            });
            await loadCustomerSession();
          } catch (error) {
            alert(error.message);
          }
        });
      });
    } catch (error) {
      if (!isCustomerSessionCurrent(sessionToken, sessionGeneration)) return;
      document.getElementById('aidProgramStatus').textContent = error.message;
    }
  }

  async function submitAidApplication(form, aidType, fieldTypes) {
    const formData = new FormData(form);
    const payload = Object.fromEntries(Array.from(formData.entries()).filter(([, value]) => typeof value === 'string'));
    payload.aidType = aidType;
    payload.aidDataConsent = formData.has('aidDataConsent');
    payload.parentConsent = formData.has('parentConsent');
    payload.documents = [];
    for (const [field, type] of fieldTypes) {
      const file = formData.get(field);
      payload.documents.push({ type, ...await readUpload(file) });
    }
    return api('/api/customer/aid/applications', { method: 'POST', body: JSON.stringify(payload) });
  }

  document.getElementById('schoolAidForm').addEventListener('submit', async (event) => {
    event.preventDefault();
    try {
      await submitAidApplication(event.currentTarget, 'school_fee', [
        ['aidAdmissionDocument', 'admission_letter'],
        ['aidInvoiceDocument', 'school_invoice'],
        ['aidParentDocument', 'parent_consent'],
        ['aidGroupDocument', 'group_admin_reference'],
      ]);
      event.currentTarget.reset();
      document.getElementById('aidApplicationFeedback').textContent = 'Application submitted. Any shortlisting is not final approval or a promise of funding.';
      document.getElementById('aidApplicationFeedback').classList.remove('hidden');
      await loadAidProgram();
    } catch (error) {
      document.getElementById('aidApplicationFeedback').textContent = error.message;
      document.getElementById('aidApplicationFeedback').classList.remove('hidden');
    }
  });

  document.getElementById('allowanceAidForm').addEventListener('submit', async (event) => {
    event.preventDefault();
    try {
      await submitAidApplication(event.currentTarget, 'allowance', [
        ['allowanceParentDocument', 'parent_letter'],
        ['allowanceSchoolDocument', 'school_letter'],
        ['allowanceGroupDocument', 'group_admin_reference'],
      ]);
      event.currentTarget.reset();
      document.getElementById('aidApplicationFeedback').textContent = 'Application submitted for admin review. The ₦1,200 allowance is repayable, not a grant.';
      document.getElementById('aidApplicationFeedback').classList.remove('hidden');
      await loadAidProgram();
    } catch (error) {
      document.getElementById('aidApplicationFeedback').textContent = error.message;
      document.getElementById('aidApplicationFeedback').classList.remove('hidden');
    }
  });

  state.refreshCustomerFeatures = () => Promise.all([
    loadMt5Data(),
    loadLoans(),
    loadCommunityProgram(),
    loadAidProgram(),
  ]);

  document.getElementById('logoutBtn').addEventListener('click', () => {
    localStorage.removeItem('smcToken');
    state.token = '';
    state.sessionGeneration += 1;
    clearCustomerWorkspace();
    const externalTransferForm = document.getElementById('externalTransferForm');
    externalTransferForm.reset();
    show('authView', true);
    show('dashboardView', false);
    show('customerBottomNav', false);
    document.getElementById('logoutBtn').classList.add('hidden');
  });
}

async function renderAdminDashboard() {
  if (!state.adminToken) {
    show('adminDashboardView', false);
    await showAdminAccessView();
    return;
  }

  try {
    const data = await api('/api/admin/dashboard');
    const [customers, deposits, transfers, loans, community, aid] = await Promise.all([
      api('/api/admin/customers'),
      api('/api/admin/deposits'),
      api('/api/admin/transfers'),
      api('/api/admin/loans'),
      api('/api/admin/community-program'),
      api('/api/admin/aid'),
    ]);
    document.getElementById('customerStat').textContent = data.customerCount || 0;
    document.getElementById('depositStat').textContent = data.depositsPending || 0;
    document.getElementById('balanceStat').textContent = `₦${Number(data.totalBalance || 0).toLocaleString()}`;
    document.getElementById('transferStat').textContent = data.transfersPending || 0;
    const identityVerifiedCount = customers.filter((customer) =>
      customer.kyc_status === 'verified' && customer.verified_name,
    ).length;
    document.getElementById('identityReviewedStat').textContent = identityVerifiedCount;
    document.getElementById('airtimeStat').textContent = data.airtimePending || 0;

    const customerList = document.getElementById('adminCustomersList');
    customerList.innerHTML = customers.map((customer) => {
      const identityVerified = Boolean(customer.kyc_status === 'verified' && customer.verified_name);
      const statusClass = customer.status === 'active' ? 'status-active' : 'status-blocked';
      const nextStatus = customer.status === 'active' ? 'blocked' : 'active';
      const actionLabel = nextStatus === 'blocked' ? 'Block account' : 'Restore access';
      return `
        <li>
          <div class="admin-customer-head">
            <strong>${escapeHtml(customer.full_name)}</strong>
            <span class="status-pill ${statusClass}">${escapeHtml(customer.status)}</span>
          </div>
          <small>${escapeHtml(customer.email)} • ${escapeHtml(customer.phone)}</small>
          <small>Wallet ${escapeHtml(customer.account_number || '—')} • ₦${Number(customer.balance || 0).toLocaleString()}</small>
          <small>Identity review: <span class="status-pill ${identityVerified ? 'status-active' : 'status-neutral'}">${identityVerified ? 'Verified' : escapeHtml(customer.kyc_status || 'not_started')}</span>${identityVerified ? ` • ${escapeHtml(customer.verified_name)}` : ''}</small>
          <div class="quick-actions admin-customer-actions">
            <button type="button" class="${nextStatus === 'active' ? 'secondary' : ''}" data-customer-id="${escapeHtml(customer.id)}" data-next-status="${nextStatus}">${actionLabel}</button>
          </div>
        </li>
      `;
    }).join('') || '<li>No customers found.</li>';

    customerList.querySelectorAll('[data-customer-id]').forEach((button) => {
      button.addEventListener('click', async () => {
        const customerId = button.dataset.customerId;
        const nextStatus = button.dataset.nextStatus;
        if (nextStatus === 'blocked' && !confirm('Block this customer from using their account?')) return;
        try {
          const result = await api(`/api/admin/customers/${encodeURIComponent(customerId)}/status`, {
            method: 'PATCH',
            body: JSON.stringify({ status: nextStatus }),
          });
          alert(result.status === 'blocked' ? 'Customer account blocked.' : 'Customer access restored.');
          await renderAdminDashboard();
        } catch (error) {
          alert(error.message);
        }
      });
    });

    const adminDepositsList = document.getElementById('adminDepositsList');
    adminDepositsList.innerHTML = deposits.map((deposit) => {
      const statusClass = deposit.status === 'approved'
        ? 'status-active'
        : (deposit.status === 'rejected' ? 'status-blocked' : 'status-neutral');
      return `
        <li>
          <div class="admin-customer-head">
            <strong>${escapeHtml(deposit.full_name)} • ₦${Number(deposit.amount).toLocaleString()}</strong>
            <span class="status-pill ${statusClass}">${escapeHtml(deposit.status)}</span>
          </div>
          <small>${escapeHtml(deposit.method || 'deposit')} • ${escapeHtml(deposit.bank_name || 'Bank transfer')} • ${escapeHtml(deposit.account_number || 'No wallet account')}</small>
          <small>Reference: ${escapeHtml(deposit.payment_reference || '—')} • ${new Date(deposit.created_at).toLocaleString()}</small>
        </li>
      `;
    }).join('') || '<li>No deposits found.</li>';

    const adminTransfersList = document.getElementById('adminTransfersList');
    adminTransfersList.innerHTML = transfers.map((transfer) => {
      const statusClass = transfer.status === 'completed'
        ? 'status-active'
        : (['failed', 'rejected'].includes(transfer.status) ? 'status-blocked' : 'status-neutral');
      return `
        <li>
          <div class="admin-customer-head">
            <strong>${escapeHtml(transfer.sender_name)} • ₦${Number(transfer.amount).toLocaleString()}</strong>
            <span class="status-pill ${statusClass}">${escapeHtml(transfer.status)}</span>
          </div>
          <small>${escapeHtml(transfer.direction)} • To ${escapeHtml(transfer.recipient_display_name || 'Unknown recipient')} • ${escapeHtml(transfer.bank_name || 'Apex Bank')}</small>
          <small>${escapeHtml(transfer.sender_account_number)} → ${escapeHtml(transfer.recipient_account_display || '—')} • Fee ₦${Number(transfer.fee).toLocaleString()}</small>
          <small>Reference: ${escapeHtml(transfer.reference)} • ${new Date(transfer.created_at).toLocaleString()}</small>
          ${transfer.settlement_reference ? `<small>Payment reference: ${escapeHtml(transfer.settlement_reference)}</small>` : ''}
        </li>
      `;
    }).join('') || '<li>No transfers found.</li>';

    const pendingExternalTransfersList = document.getElementById('pendingExternalTransfersList');
    pendingExternalTransfersList.innerHTML = (data.pendingExternalTransfers || []).map((transfer) => {
      const total = Number(transfer.amount) + Number(transfer.fee);
      const balance = Number(transfer.sender_balance);
      const canPay = balance >= total;
      return `
        <li>
          <div class="admin-customer-head">
            <strong>${escapeHtml(transfer.sender_name)} • ₦${Number(transfer.amount).toLocaleString()}</strong>
            <span class="status-pill status-neutral">pending review</span>
          </div>
          <small>${escapeHtml(transfer.bank_name || 'External bank')} • ${escapeHtml(transfer.recipient_name)}</small>
          <small>Recipient account: ${escapeHtml(transfer.bank_account_number)} • Request ${escapeHtml(transfer.reference)}</small>
          <small>Wallet ${escapeHtml(transfer.sender_account_number)} • Available ₦${balance.toLocaleString()} • Fee ₦${Number(transfer.fee).toLocaleString()} • Wallet debit ₦${total.toLocaleString()}</small>
          <small>Submitted ${new Date(transfer.created_at).toLocaleString()}${canPay ? '' : ' • Balance is currently below the transfer total'}</small>
          <div class="quick-actions" style="margin-top: 10px;">
            <button data-transfer-complete="${escapeHtml(transfer.id)}" data-transfer-amount="${Number(transfer.amount)}" data-transfer-total="${total}" data-transfer-account="${escapeHtml(transfer.bank_account_number)}" ${canPay ? '' : 'disabled'}>Mark paid</button>
            <button data-transfer-reject="${escapeHtml(transfer.id)}" class="secondary">Reject</button>
          </div>
        </li>
      `;
    }).join('') || '<li>No pending external transfers.</li>';

    pendingExternalTransfersList.querySelectorAll('[data-transfer-complete]').forEach((button) => {
      button.addEventListener('click', async () => {
        const settlementReference = prompt('Enter the outgoing bank payment reference:');
        if (settlementReference === null) return;
        if (settlementReference.trim().length < 3) {
          alert('Enter a bank payment reference with at least 3 characters.');
          return;
        }
        const amount = Number(button.dataset.transferAmount).toLocaleString();
        const total = Number(button.dataset.transferTotal).toLocaleString();
        if (!confirm(`Confirm that ₦${amount} was sent to account ${button.dataset.transferAccount}? This will debit ₦${total} from the customer's wallet, including the fee.`)) return;
        try {
          const result = await api(`/api/admin/transfers/${button.dataset.transferComplete}/complete`, {
            method: 'POST',
            body: JSON.stringify({ settlementReference }),
          });
          alert(result.message);
          await renderAdminDashboard();
        } catch (error) {
          alert(error.message);
        }
      });
    });

    pendingExternalTransfersList.querySelectorAll('[data-transfer-reject]').forEach((button) => {
      button.addEventListener('click', async () => {
        const reason = prompt('Reason for rejection?', 'Transfer request could not be completed.');
        if (reason === null) return;
        try {
          const result = await api(`/api/admin/transfers/${button.dataset.transferReject}/reject`, {
            method: 'POST',
            body: JSON.stringify({ reason }),
          });
          alert(result.message);
          await renderAdminDashboard();
        } catch (error) {
          alert(error.message);
        }
      });
    });

    const pendingList = document.getElementById('pendingDepositsList');
    pendingList.querySelectorAll('.deposit-receipt-viewer').forEach((viewer) => {
      if (viewer.dataset.objectUrl) URL.revokeObjectURL(viewer.dataset.objectUrl);
    });
    pendingList.innerHTML = (data.pendingDeposits || []).map((deposit) => `
      <li>
        <strong>${escapeHtml(deposit.full_name)}</strong>
        <small>${escapeHtml(deposit.account_number)} • ₦${Number(deposit.amount).toLocaleString()} • ${escapeHtml(deposit.bank_name || 'Bank transfer')}</small>
        <small>Transfer reference: ${escapeHtml(deposit.payment_reference || '—')} • ${new Date(deposit.created_at).toLocaleString()}</small>
        ${deposit.receipt_url
          ? `<button type="button" class="secondary deposit-receipt-button" data-deposit-receipt="${escapeHtml(deposit.id)}">View payment screenshot</button>
             <div class="deposit-receipt-viewer hidden" aria-live="polite"></div>`
          : '<small>No payment screenshot attached.</small>'}
        <small class="muted">Verify the transfer against the bank record; an uploaded screenshot alone does not confirm payment.</small>
        <div class="quick-actions" style="margin-top: 10px;">
          <button data-approve="${escapeHtml(deposit.id)}">Approve</button>
          <button data-reject="${escapeHtml(deposit.id)}" class="secondary">Reject</button>
        </div>
      </li>
    `).join('') || '<li>No pending deposits.</li>';

    pendingList.querySelectorAll('[data-deposit-receipt]').forEach((button) => {
      button.addEventListener('click', async () => {
        const viewer = button.parentElement.querySelector('.deposit-receipt-viewer');
        if (button.dataset.loaded === 'true') {
          viewer.classList.toggle('hidden');
          button.textContent = viewer.classList.contains('hidden') ? 'View payment screenshot' : 'Hide payment screenshot';
          return;
        }

        button.disabled = true;
        button.textContent = 'Loading screenshot…';
        try {
          const response = await fetch(apiUrl(`/api/admin/deposits/${encodeURIComponent(button.dataset.depositReceipt)}/receipt`), {
            headers: { Authorization: `Bearer ${state.adminToken}` },
          });
          if (!response.ok) {
            const data = await response.json().catch(() => ({}));
            throw new Error(data.error || 'Could not load the payment screenshot.');
          }
          const imageUrl = URL.createObjectURL(await response.blob());
          const image = document.createElement('img');
          image.src = imageUrl;
          image.alt = 'Customer-submitted payment screenshot';
          if (viewer.dataset.objectUrl) URL.revokeObjectURL(viewer.dataset.objectUrl);
          viewer.dataset.objectUrl = imageUrl;
          viewer.textContent = '';
          viewer.appendChild(image);
          viewer.classList.remove('hidden');
          button.dataset.loaded = 'true';
          button.textContent = 'Hide payment screenshot';
        } catch (error) {
          button.textContent = 'View payment screenshot';
          alert(error.message);
        } finally {
          button.disabled = false;
        }
      });
    });

    pendingList.querySelectorAll('[data-approve]').forEach((button) => {
      button.addEventListener('click', async () => {
        try {
          const res = await api(`/api/admin/deposits/${button.dataset.approve}/approve`, { method: 'POST' });
          alert(res.message);
          await renderAdminDashboard();
        } catch (error) {
          alert(error.message);
        }
      });
    });

    pendingList.querySelectorAll('[data-reject]').forEach((button) => {
      button.addEventListener('click', async () => {
        const reason = prompt('Reason for rejection?', 'Deposit not verified.');
        if (!reason) return;
        try {
          const res = await api(`/api/admin/deposits/${button.dataset.reject}/reject`, { method: 'POST', body: JSON.stringify({ reason }) });
          alert(res.message);
          await renderAdminDashboard();
        } catch (error) {
          alert(error.message);
        }
      });
    });

    const pendingAirtimeList = document.getElementById('pendingAirtimeList');
    pendingAirtimeList.innerHTML = (data.pendingAirtime || []).map((request) => `
      <li>
        <strong>${escapeHtml(request.full_name)} • ₦${Number(request.amount).toLocaleString()}</strong>
        <small>${escapeHtml(request.network)} • ${escapeHtml(request.phone_number)} • ${escapeHtml(request.account_number)}</small>
        <small>Reference: ${escapeHtml(request.reference)} • ${new Date(request.created_at).toLocaleString()}</small>
        <div class="quick-actions" style="margin-top: 10px;">
          <button data-airtime-complete="${escapeHtml(request.id)}">Mark fulfilled</button>
          <button data-airtime-reject="${escapeHtml(request.id)}" class="secondary">Reject &amp; refund</button>
        </div>
      </li>
    `).join('') || '<li>No pending airtime requests.</li>';

    pendingAirtimeList.querySelectorAll('[data-airtime-complete]').forEach((button) => {
      button.addEventListener('click', async () => {
        if (!confirm('Confirm that airtime was fulfilled outside this app?')) return;
        try {
          const result = await api(`/api/admin/airtime/${button.dataset.airtimeComplete}/complete`, { method: 'POST' });
          alert(result.message);
          await renderAdminDashboard();
        } catch (error) {
          alert(error.message);
        }
      });
    });

    pendingAirtimeList.querySelectorAll('[data-airtime-reject]').forEach((button) => {
      button.addEventListener('click', async () => {
        const reason = prompt('Reason for rejection?', 'Airtime request could not be fulfilled.');
        if (!reason) return;
        try {
          const result = await api(`/api/admin/airtime/${button.dataset.airtimeReject}/reject`, { method: 'POST', body: JSON.stringify({ reason }) });
          alert(result.message);
          await renderAdminDashboard();
        } catch (error) {
          alert(error.message);
        }
      });
    });

    const transactionList = document.getElementById('adminTransactionsList');
    transactionList.innerHTML = (data.recentTransactions || []).map((t) => `
      <div class="transaction-row">
        <div>
          <strong>${escapeHtml(t.full_name)}</strong>
          <small>${new Date(t.created_at).toLocaleString()}</small>
        </div>
        <span class="${t.direction === 'in' ? 'amount-positive' : 'amount-negative'}">${t.direction === 'in' ? '+' : '-'}₦${Number(t.amount).toLocaleString()}</span>
      </div>
    `).join('') || '<div>No recent activity.</div>';

    const kycList = document.getElementById('kycReviewList');
    kycList.innerHTML = (data.pendingKyc || []).map((record) => `
      <li>
        <strong>${escapeHtml(record.full_name)}</strong>
        <small>${escapeHtml(record.account_number || 'No account')} • ${escapeHtml(record.document_type)} • ${escapeHtml(record.document_reference)}</small>
        <div class="quick-actions" style="margin-top: 10px;">
          <button data-kyc-approve="${escapeHtml(record.customer_id)}">Approve</button>
          <button data-kyc-reject="${escapeHtml(record.customer_id)}" class="secondary">Reject</button>
        </div>
      </li>
    `).join('') || '<li>No pending KYC reviews.</li>';

    kycList.querySelectorAll('[data-kyc-approve]').forEach((button) => {
      button.addEventListener('click', async () => {
        try {
          const res = await api(`/api/admin/kyc/${button.dataset.kycApprove}/approve`, { method: 'POST' });
          alert(res.message || 'KYC approved.');
          await renderAdminDashboard();
        } catch (error) {
          alert(error.message);
        }
      });
    });

    kycList.querySelectorAll('[data-kyc-reject]').forEach((button) => {
      button.addEventListener('click', async () => {
        const reason = prompt('Reason for rejection?', 'Documents require additional verification.');
        if (!reason) return;
        try {
          const res = await api(`/api/admin/kyc/${button.dataset.kycReject}/reject`, { method: 'POST', body: JSON.stringify({ reason }) });
          alert(res.message || 'KYC rejected.');
          await renderAdminDashboard();
        } catch (error) {
          alert(error.message);
        }
      });
    });

    const loanList = document.getElementById('adminLoanList');
    loanList.innerHTML = (loans.applications || []).map((application) => `
      <li>
        <strong>${escapeHtml(application.fullName)} • ${escapeHtml(application.status)}</strong>
        <small>${escapeHtml(application.accountNumber || 'No wallet account')} • AI: ${escapeHtml(application.aiRecommendation || 'pending')}</small>
        <small>Reason: ${escapeHtml(application.aiReason || '—')} • Terms: ₦${Number(application.terms?.principal || 0).toLocaleString()} / ₦${Number(application.terms?.repaymentAmount || 0).toLocaleString()} in ${Number(application.terms?.repaymentDays || 7)} days</small>
        ${application.documents.map((document) => `<div><small>${escapeHtml(document.type)} • ${escapeHtml(document.verificationStatus)}</small><button type="button" class="secondary tiny" data-loan-document-app="${escapeHtml(application.id)}" data-loan-document="${escapeHtml(document.id)}">View document</button>${document.verificationStatus === 'pending' ? `<button type="button" class="secondary tiny" data-loan-document-verify="${escapeHtml(application.id)}" data-loan-document-id="${escapeHtml(document.id)}">Mark verified</button>` : ''}</div>`).join('')}
        <div class="quick-actions" style="margin-top: 10px;">
          <button type="button" class="secondary" data-loan-assess="${escapeHtml(application.id)}">Run de-identified AI assessment</button>
          <button type="button" class="secondary" data-loan-answers="${escapeHtml(application.id)}">View full application</button>
          ${application.status !== 'accepted' && application.status !== 'disbursed' ? `
            <button data-loan-decision="${escapeHtml(application.id)}" data-loan-action="approved">Approve</button>
            <button data-loan-decision="${escapeHtml(application.id)}" data-loan-action="more_information_required" class="secondary">More information</button>
            <button data-loan-decision="${escapeHtml(application.id)}" data-loan-action="rejected" class="secondary">Reject</button>
          ` : ''}
          ${application.status === 'accepted' ? `<button data-loan-disburse="${escapeHtml(application.id)}">Disburse loan</button>` : ''}
        </div>
      </li>
    `).join('') || '<li>No loan applications.</li>';
    loanList.querySelectorAll('[data-loan-decision]').forEach((button) => {
      button.addEventListener('click', async () => {
        const reason = prompt('Authorized lending decision reason:', 'Reviewed by an authorised Apex lending administrator.');
        if (!reason) return;
        try {
          await api(`/api/admin/loans/applications/${encodeURIComponent(button.dataset.loanDecision)}/decision`, {
            method: 'POST',
            body: JSON.stringify({ decision: button.dataset.loanAction, reason }),
          });
          await renderAdminDashboard();
        } catch (error) {
          alert(error.message);
        }
      });
    });
    loanList.querySelectorAll('[data-loan-disburse]').forEach((button) => {
      button.addEventListener('click', async () => {
        if (!confirm('Confirm authorized disbursement after customer term acceptance?')) return;
        try {
          await api(`/api/admin/loans/applications/${encodeURIComponent(button.dataset.loanDisburse)}/disburse`, {
            method: 'POST',
            body: JSON.stringify({ confirmDisbursement: true }),
          });
          await renderAdminDashboard();
        } catch (error) {
          alert(error.message);
        }
      });
    });
    loanList.querySelectorAll('[data-loan-document]').forEach((button) => {
      button.addEventListener('click', async () => {
        const response = await fetch(apiUrl(`/api/admin/loans/applications/${encodeURIComponent(button.dataset.loanDocumentApp)}/document/${encodeURIComponent(button.dataset.loanDocument)}`), {
          headers: { Authorization: `Bearer ${state.adminToken}` },
        });
        if (!response.ok) {
          const data = await response.json().catch(() => ({}));
          alert(data.error || 'Could not open loan document.');
          return;
        }
        const blobUrl = URL.createObjectURL(await response.blob());
        window.open(blobUrl, '_blank', 'noopener,noreferrer');
      });
    });
    loanList.querySelectorAll('[data-loan-document-verify]').forEach((button) => {
      button.addEventListener('click', async () => {
        try {
          await api(`/api/admin/loans/applications/${encodeURIComponent(button.dataset.loanDocumentVerify)}/documents/${encodeURIComponent(button.dataset.loanDocumentId)}/verification`, {
            method: 'POST',
            body: JSON.stringify({ decision: 'verified' }),
          });
          await renderAdminDashboard();
        } catch (error) {
          alert(error.message);
        }
      });
    });
    loanList.querySelectorAll('[data-loan-assess]').forEach((button) => {
      button.addEventListener('click', async () => {
        try {
          const result = await api(`/api/admin/loans/applications/${encodeURIComponent(button.dataset.loanAssess)}/assess`, { method: 'POST' });
          alert(`AI recommendation: ${result.recommendation}\n${result.reason}`);
          await renderAdminDashboard();
        } catch (error) {
          alert(error.message);
        }
      });
    });
    loanList.querySelectorAll('[data-loan-answers]').forEach((button) => {
      button.addEventListener('click', async () => {
        try {
          const details = await api(`/api/admin/loans/applications/${encodeURIComponent(button.dataset.loanAnswers)}/full`);
          alert(JSON.stringify(details.answers, null, 2));
        } catch (error) {
          alert(error.message);
        }
      });
    });

    const communitySettingsForm = document.getElementById('communitySettingsForm');
    const communitySettingsStatus = document.getElementById('communitySettingsStatus');
    communitySettingsForm.elements.rank0.value = community.settings.rankPayments[0];
    communitySettingsForm.elements.rank1.value = community.settings.rankPayments[1];
    communitySettingsForm.elements.rank2.value = community.settings.rankPayments[2];
    communitySettingsForm.elements.rank3.value = community.settings.rankPayments[3];
    communitySettingsForm.elements.rank4.value = community.settings.rankPayments[4];
    communitySettingsForm.elements.rank5.value = community.settings.rankPayments[5];
    communitySettingsForm.elements.rank6.value = community.settings.rankPayments[6];
    communitySettingsForm.elements.promotionTaskThreshold.value = community.settings.promotionTaskThreshold;
    communitySettingsForm.elements.bonusPerApprovedTask.value = community.settings.bonusPerApprovedTask;
    communitySettingsForm.elements.maximumTotalMonthly.value = community.settings.maximumTotalMonthly;
    communitySettingsForm.elements.bonusRuleDescription.value = community.settings.bonusRuleDescription || '';
    communitySettingsForm.onsubmit = async (event) => {
      event.preventDefault();
      const form = event.currentTarget;
      const values = new FormData(form);
      const payload = {
        rankPayments: Array.from({ length: 7 }, (_, index) => Number(values.get(`rank${index}`))),
        promotionTaskThreshold: Number(values.get('promotionTaskThreshold')),
        bonusPerApprovedTask: Number(values.get('bonusPerApprovedTask')),
        maximumTotalMonthly: Number(values.get('maximumTotalMonthly')),
        bonusRuleDescription: values.get('bonusRuleDescription'),
      };
      try {
        await api('/api/admin/community-program/settings', { method: 'PUT', body: JSON.stringify(payload) });
        communitySettingsStatus.textContent = 'Community program settings saved.';
        await renderAdminDashboard();
      } catch (error) {
        communitySettingsStatus.textContent = error.message;
      }
    };

    const communityApplicationsList = document.getElementById('adminCommunityApplications');
    communityApplicationsList.innerHTML = (community.applications || []).map((application) => `
      <li>
        <strong>${escapeHtml(application.answers.fullName)} • ${escapeHtml(application.answers.whatsappGroup)}</strong>
        <small>${escapeHtml(application.answers.phoneNumber)} • WhatsApp ${escapeHtml(application.answers.whatsappNumber)}</small>
        <small>Status: ${escapeHtml(application.status)}${application.currentRank !== null ? ` • Rank ${application.currentRank}` : ''}${application.termExpiresAt ? ` • Term ends ${new Date(application.termExpiresAt).toLocaleDateString()}` : ''}</small>
        <small>${escapeHtml(application.answers.experience || '')}</small>
        ${application.status === 'active' ? `<small>Promotion progress: ${application.approvedTasksAtCurrentRank}/${community.settings.promotionTaskThreshold} approved tasks at current rank.</small>${Number(application.currentRank) < 6 ? `<button type="button" class="secondary tiny" data-community-promote="${escapeHtml(application.id)}">Approve next-rank promotion</button>` : ''}` : ''}
        <div class="quick-actions" style="margin-top: 10px;">
          ${['pending_review', 'shortlisted'].includes(application.status) ? `
            ${application.status === 'pending_review' ? `<button type="button" data-community-decision="${escapeHtml(application.id)}" data-community-action="shortlisted">Shortlist</button>` : `<button type="button" data-community-decision="${escapeHtml(application.id)}" data-community-action="approved">Approve 3-month term</button>`}
            <button type="button" class="secondary" data-community-decision="${escapeHtml(application.id)}" data-community-action="rejected">Reject</button>
          ` : ''}
        </div>
      </li>
    `).join('') || '<li>No community admin applications.</li>';
    communityApplicationsList.querySelectorAll('[data-community-decision]').forEach((button) => {
      button.addEventListener('click', async () => {
        const action = button.dataset.communityAction;
        const reason = prompt('Decision notes for the applicant:', action === 'approved' ? 'Approved for a three-month term.' : 'Reviewed by Apex administration.');
        if (reason === null) return;
        try {
          await api(`/api/admin/community-program/applications/${encodeURIComponent(button.dataset.communityDecision)}/decision`, {
            method: 'POST',
            body: JSON.stringify({ decision: action, reason }),
          });
          await renderAdminDashboard();
        } catch (error) {
          alert(error.message);
        }
      });
    });
    communityApplicationsList.querySelectorAll('[data-community-promote]').forEach((button) => {
      button.addEventListener('click', async () => {
        if (!confirm('Approve advancement by exactly one rank after verifying at least three eligible tasks?')) return;
        try {
          const result = await api(`/api/admin/community-program/applications/${encodeURIComponent(button.dataset.communityPromote)}/promote`, { method: 'POST' });
          alert(`Approved promotion to Rank ${result.rank}.`);
          await renderAdminDashboard();
        } catch (error) {
          alert(error.message);
        }
      });
    });

    const communityTasksList = document.getElementById('adminCommunityTasks');
    communityTasksList.innerHTML = (community.tasks || []).map((task) => `
      <li>
        <strong>${escapeHtml(task.answers.fullName)} • ${escapeHtml(task.answers.whatsappGroup)}</strong>
        <small>${escapeHtml(task.date)} • ${escapeHtml(task.slot)} Nigeria time • Rank ${task.rankAtSubmission}</small>
        <small>${escapeHtml(task.note || 'No notes')}</small>
        <button type="button" class="secondary tiny" data-community-evidence="${escapeHtml(task.id)}">View encrypted work evidence</button>
        <div class="community-evidence-viewer hidden" aria-live="polite"></div>
        <div class="quick-actions" style="margin-top: 10px;">
          <button type="button" data-community-review="${escapeHtml(task.id)}" data-community-review-action="approved">Approve task</button>
          <button type="button" class="secondary" data-community-review="${escapeHtml(task.id)}" data-community-review-action="rejected">Reject task</button>
        </div>
      </li>
    `).join('') || '<li>No work submissions await review.</li>';
    communityTasksList.querySelectorAll('[data-community-evidence]').forEach((button) => {
      button.addEventListener('click', async () => {
        const viewer = button.parentElement.querySelector('.community-evidence-viewer');
        button.disabled = true;
        try {
          const response = await fetch(apiUrl(`/api/admin/community-program/work/${encodeURIComponent(button.dataset.communityEvidence)}/evidence`), {
            headers: { Authorization: `Bearer ${state.adminToken}` },
          });
          if (!response.ok) {
            const result = await response.json().catch(() => ({}));
            throw new Error(result.error || 'Could not load work evidence.');
          }
          const objectUrl = URL.createObjectURL(await response.blob());
          const image = document.createElement('img');
          image.src = objectUrl;
          image.alt = 'Customer-submitted community work evidence';
          viewer.replaceChildren(image);
          viewer.dataset.objectUrl = objectUrl;
          viewer.classList.remove('hidden');
        } catch (error) {
          alert(error.message);
        } finally {
          button.disabled = false;
        }
      });
    });
    communityTasksList.querySelectorAll('[data-community-review]').forEach((button) => {
      button.addEventListener('click', async () => {
        const action = button.dataset.communityReviewAction;
        const reason = prompt(action === 'rejected' ? 'Reason for rejection?' : 'Optional review notes:', action === 'rejected' ? '' : 'Chart/work reviewed.');
        if (reason === null || (action === 'rejected' && !reason.trim())) return;
        try {
          await api(`/api/admin/community-program/work/${encodeURIComponent(button.dataset.communityReview)}/review`, {
            method: 'POST',
            body: JSON.stringify({ decision: action, reason }),
          });
          await renderAdminDashboard();
        } catch (error) {
          alert(error.message);
        }
      });
    });

    const payrollMonth = document.getElementById('communityPayrollMonth');
    if (!payrollMonth.value) {
      const currentParts = new Intl.DateTimeFormat('en-CA', {
        timeZone: 'Africa/Lagos',
        year: 'numeric',
        month: '2-digit',
      }).formatToParts(new Date());
      const currentFields = Object.fromEntries(currentParts.map(({ type, value }) => [type, value]));
      const previousMonth = new Date(Date.UTC(Number(currentFields.year), Number(currentFields.month) - 2, 1));
      payrollMonth.value = previousMonth.toISOString().slice(0, 7);
    }
    const payrollList = document.getElementById('adminCommunityPayroll');
    const loadPayroll = async () => {
      try {
        const payroll = await api(`/api/admin/community-program/payroll?month=${encodeURIComponent(payrollMonth.value)}`);
        payrollList.innerHTML = payroll.members.map((member) => `
          <li>
            <strong>${escapeHtml(member.fullName)} • ${escapeHtml(member.whatsappGroup)} • Rank ${member.rank}</strong>
            <small>${escapeHtml(member.payrollMonth)} • Rank payment ₦${member.rankPayment.toLocaleString()} • ${member.approvedTaskCount} approved tasks • Additional ₦${member.additionalPayment.toLocaleString()} • Total ₦${member.totalPayment.toLocaleString()}</small>
            ${member.paid ? `<small>Already credited: ₦${Number(member.alreadyPaidAmount).toLocaleString()}</small>` : `<button type="button" data-community-pay="${escapeHtml(member.applicationId)}">Approve &amp; credit funded payroll</button>`}
          </li>
        `).join('') || '<li>No members eligible for this completed month.</li>';
        payrollList.querySelectorAll('[data-community-pay]').forEach((button) => {
          button.addEventListener('click', async () => {
            if (!confirm('Confirm that work was reviewed and the payroll funds are available. This creates a customer wallet credit.')) return;
            try {
              await api(`/api/admin/community-program/payroll/${encodeURIComponent(button.dataset.communityPay)}/process`, {
                method: 'POST',
                body: JSON.stringify({
                  month: payrollMonth.value,
                  confirmWorkVerified: true,
                  confirmFundsAvailable: true,
                }),
              });
              await renderAdminDashboard();
            } catch (error) {
              alert(error.message);
            }
          });
        });
      } catch (error) {
        payrollList.textContent = error.message;
      }
    };
    payrollMonth.onchange = loadPayroll;
    await loadPayroll();

    const aidApplicationsList = document.getElementById('adminAidApplications');
    aidApplicationsList.innerHTML = (aid.applications || []).map((application) => `
      <li>
        <strong>${escapeHtml(application.answers.fullName || application.answers.parentFullName || 'Applicant')} • ${application.aidType === 'school_fee' ? 'School fee' : 'Allowance'} • ${escapeHtml(application.status)}</strong>
        <small>${escapeHtml(application.answers.phoneNumber || application.answers.parentPhone || '')} • ${escapeHtml(application.answers.institution || '')}</small>
        <small>Requested ₦${Number(application.requestedAmount).toLocaleString()} • Proposed Apex advance ₦${Number(application.awardAmount || 0).toLocaleString()} • Repay ₦${Number(application.repaymentTotal || 0).toLocaleString()}</small>
        <small>${application.status === 'shortlisted' ? 'Shortlisting is not final approval or a promise of funding.' : escapeHtml(application.adminReason || '')}</small>
        ${application.documents.map((document) => `<div><small>${escapeHtml(document.type)} • ${escapeHtml(document.verificationStatus)}</small><button type="button" class="secondary tiny" data-aid-document-app="${escapeHtml(application.id)}" data-aid-document="${escapeHtml(document.id)}">View document</button>${document.verificationStatus === 'pending' ? `<button type="button" class="secondary tiny" data-aid-document-verify="${escapeHtml(application.id)}" data-aid-document-id="${escapeHtml(document.id)}">Verify document</button>` : ''}</div>`).join('')}
        <div class="quick-actions" style="margin-top: 10px;">
          ${['pending_review', 'shortlisted'].includes(application.status) ? `
            ${application.status === 'pending_review' ? `<button type="button" data-aid-decision="${escapeHtml(application.id)}" data-aid-action="shortlisted">Shortlist (not approval)</button>` : ''}
            <button type="button" data-aid-decision="${escapeHtml(application.id)}" data-aid-action="approved">Approve with terms</button>
            <button type="button" class="secondary" data-aid-decision="${escapeHtml(application.id)}" data-aid-action="more_information_required">Request more information</button>
            <button type="button" class="secondary" data-aid-decision="${escapeHtml(application.id)}" data-aid-action="rejected">Reject</button>
          ` : ''}
          ${application.status === 'accepted' ? `<button type="button" data-aid-disburse="${escapeHtml(application.id)}">Confirm funded disbursement</button><button type="button" class="secondary" data-aid-reschedule="${escapeHtml(application.id)}">Reschedule; customer must reaccept</button>` : ''}
        </div>
      </li>
    `).join('') || '<li>No school-fee or allowance applications.</li>';
    aidApplicationsList.querySelectorAll('[data-aid-document]').forEach((button) => {
      button.addEventListener('click', async () => {
        try {
          const response = await fetch(apiUrl(`/api/admin/aid/applications/${encodeURIComponent(button.dataset.aidDocumentApp)}/document/${encodeURIComponent(button.dataset.aidDocument)}`), {
            headers: { Authorization: `Bearer ${state.adminToken}` },
          });
          if (!response.ok) {
            const result = await response.json().catch(() => ({}));
            throw new Error(result.error || 'Could not open document.');
          }
          const url = URL.createObjectURL(await response.blob());
          window.open(url, '_blank', 'noopener,noreferrer');
        } catch (error) {
          alert(error.message);
        }
      });
    });
    aidApplicationsList.querySelectorAll('[data-aid-document-verify]').forEach((button) => {
      button.addEventListener('click', async () => {
        try {
          await api(`/api/admin/aid/applications/${encodeURIComponent(button.dataset.aidDocumentVerify)}/documents/${encodeURIComponent(button.dataset.aidDocumentId)}/verification`, {
            method: 'POST',
            body: JSON.stringify({ decision: 'verified' }),
          });
          await renderAdminDashboard();
        } catch (error) {
          alert(error.message);
        }
      });
    });
    aidApplicationsList.querySelectorAll('[data-aid-decision]').forEach((button) => {
      button.addEventListener('click', async () => {
        const application = aid.applications.find((item) => item.id === button.dataset.aidDecision);
        const action = button.dataset.aidAction;
        const reason = prompt('Admin decision notes:', action === 'approved' ? 'Approved subject to the disclosed terms.' : 'Reviewed by Apex administration.');
        if (reason === null) return;
        const payload = { decision: action, reason };
        if (action === 'approved') {
          payload.plannedDisbursementDate = prompt('Planned disbursement date (YYYY-MM-DD):', new Date().toLocaleDateString('en-CA', { timeZone: 'Africa/Lagos' }));
          if (!payload.plannedDisbursementDate) return;
          if (application.aidType === 'school_fee') {
            payload.approvedInvoiceAmount = Number(prompt('Verified school invoice amount (₦):', String(application.requestedAmount)));
            if (!payload.approvedInvoiceAmount) return;
          }
        }
        try {
          await api(`/api/admin/aid/applications/${encodeURIComponent(application.id)}/decision`, { method: 'POST', body: JSON.stringify(payload) });
          await renderAdminDashboard();
        } catch (error) {
          alert(error.message);
        }
      });
    });
    aidApplicationsList.querySelectorAll('[data-aid-disburse]').forEach((button) => {
      button.addEventListener('click', async () => {
        const paymentReference = prompt('Confirm the completed payment and enter its reference:');
        if (!paymentReference) return;
        if (!confirm('Confirm the school/customer was paid from available funds? The school-fee payment is made externally; allowance credits the wallet.')) return;
        try {
          await api(`/api/admin/aid/applications/${encodeURIComponent(button.dataset.aidDisburse)}/disburse`, {
            method: 'POST',
            body: JSON.stringify({ paymentReference, confirmPaid: true }),
          });
          await renderAdminDashboard();
        } catch (error) {
          alert(error.message);
        }
      });
    });
    aidApplicationsList.querySelectorAll('[data-aid-reschedule]').forEach((button) => {
      button.addEventListener('click', async () => {
        const plannedDisbursementDate = prompt('New planned payment date (YYYY-MM-DD):');
        if (!plannedDisbursementDate) return;
        try {
          await api(`/api/admin/aid/applications/${encodeURIComponent(button.dataset.aidReschedule)}/reschedule`, {
            method: 'POST',
            body: JSON.stringify({ plannedDisbursementDate }),
          });
          await renderAdminDashboard();
        } catch (error) {
          alert(error.message);
        }
      });
    });

    const auditList = document.getElementById('auditList');
    const auditData = await api('/api/admin/audit');
    auditList.innerHTML = (auditData || []).map((entry) => `
      <li>
        <strong>${escapeHtml(entry.action)}</strong>
        <small>${escapeHtml(entry.actor_type)} • ${new Date(entry.created_at).toLocaleString()}</small>
      </li>
    `).join('') || '<li>No audit records.</li>';

    const integrationConfigStatus = document.getElementById('integrationConfigStatus');
    try {
      const integrationConfig = await api('/api/admin/integration-config');
      integrationConfigStatus.textContent = `GroqCloud API key: ${integrationConfig.groqAssistantConfigured ? 'saved' : 'not saved'} • MetaApi read-only token: ${integrationConfig.metaApiReadOnlyConfigured ? 'saved' : 'not saved'} • MetaApi trade-enabled token: ${integrationConfig.metaApiTradingConfigured ? 'saved' : 'not saved'} • Live trading: ${integrationConfig.liveTradingEnabled ? 'configured' : 'disabled'}`;
    } catch (error) {
      integrationConfigStatus.textContent = error.message;
    }

    show('adminAuthView', false);
    show('adminDashboardView', true);
    document.getElementById('adminLogoutBtn').classList.remove('hidden');
  } catch (error) {
    localStorage.removeItem('smcAdminToken');
    state.adminToken = '';
    show('adminAuthView', true);
    show('adminDashboardView', false);
    console.error(error);
    await showAdminAccessView();
    const adminAccessStatus = document.getElementById('adminAccessStatus');
    if (adminAccessStatus) {
      adminAccessStatus.textContent = error.message === 'Invalid or expired admin token.'
        ? 'Your admin session expired. Sign in again to continue.'
        : error.message;
    }
  }
}

async function showAdminAccessView() {
  show('adminDashboardView', false);
  show('adminLogoutBtn', false);
  const status = document.getElementById('adminAccessStatus');
  try {
    const response = await fetch(apiUrl('/api/setup/status'));
    const result = await response.json().catch(() => ({}));
    if (!response.ok) {
      if (response.status === 403) {
        show('adminSetupView', false);
        show('adminAuthView', true);
        show('adminRecoveryView', false);
        show('adminRecoveryButton', false);
        if (status) status.textContent = '';
        return;
      }
      throw new Error(result.error || `Could not check administrator setup (${response.status}).`);
    }
    show('adminSetupView', result.setupRequired);
    show('adminAuthView', !result.setupRequired);
    show('adminRecoveryView', false);
    show('adminRecoveryButton', !result.setupRequired && result.adminRecoveryAvailable);
    if (status) status.textContent = '';
  } catch (error) {
    show('adminSetupView', false);
    show('adminAuthView', true);
    show('adminRecoveryView', false);
    show('adminRecoveryButton', false);
    if (status) status.textContent = error.message;
  }
}

function bindAdminForms() {
  if (!document.getElementById('adminLoginForm')) return;

  document.getElementById('adminSetupForm').addEventListener('submit', async (event) => {
    event.preventDefault();
    const form = event.currentTarget;
    const payload = Object.fromEntries(new FormData(form).entries());
    try {
      const httpResponse = await fetch(apiUrl('/api/setup/admin'), {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
      });
      const data = await httpResponse.json().catch(() => ({}));
      if (!httpResponse.ok) throw new Error(data.error || `Administrator setup failed (${httpResponse.status}).`);
      const response = data;
      form.reset();
      show('adminSetupView', false);
      show('adminAuthView', true);
      document.getElementById('adminAccessStatus').textContent = response.message;
    } catch (error) {
      alert(error.message);
    }
  });

  document.getElementById('adminLoginForm').addEventListener('submit', async (event) => {
    event.preventDefault();
    const form = event.currentTarget;
    const payload = Object.fromEntries(new FormData(form).entries());
    try {
      const httpResponse = await fetch(apiUrl('/api/auth/admin-login'), {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
      });
      const data = await httpResponse.json().catch(() => ({}));
      if (!httpResponse.ok) {
        throw new Error(data.error || `Admin login request failed (${httpResponse.status}).`);
      }
      const response = data;

      state.adminToken = response.token;
      localStorage.setItem('smcAdminToken', response.token);
      form.reset();
      await renderAdminDashboard();
    } catch (error) {
      alert(error.message);
    }
  });

  document.getElementById('adminRecoveryButton').addEventListener('click', () => {
    show('adminAuthView', false);
    show('adminRecoveryView', true);
    document.getElementById('adminRecoveryStatus').textContent = '';
  });

  document.getElementById('adminRecoveryBackButton').addEventListener('click', () => {
    show('adminRecoveryView', false);
    show('adminAuthView', true);
  });

  document.getElementById('adminRecoveryForm').addEventListener('submit', async (event) => {
    event.preventDefault();
    const form = event.currentTarget;
    const payload = Object.fromEntries(new FormData(form).entries());
    const status = document.getElementById('adminRecoveryStatus');
    const loginStatus = document.getElementById('adminAccessStatus');
    status.textContent = 'Resetting admin credentials on this computer…';
    try {
      const response = await fetch(apiUrl('/api/setup/reset-admin'), {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
      }).then(async (res) => {
        const data = await res.json();
        if (!res.ok) throw new Error(data.error || 'Admin recovery failed.');
        return data;
      });
      document.querySelector('#adminLoginForm [name="username"]').value = response.username;
      form.reset();
      show('adminRecoveryView', false);
      show('adminAuthView', true);
      loginStatus.textContent = response.message;
    } catch (error) {
      status.textContent = error.message;
    }
  });

  document.getElementById('adminLogoutBtn').addEventListener('click', () => {
    localStorage.removeItem('smcAdminToken');
    state.adminToken = '';
    showAdminAccessView();
    show('adminDashboardView', false);
    document.getElementById('adminLogoutBtn').classList.add('hidden');
  });

  const integrationSettingsForm = document.getElementById('integrationSettingsForm');
  if (integrationSettingsForm) integrationSettingsForm.addEventListener('submit', async (event) => {
    event.preventDefault();
    const form = event.currentTarget;
    const status = document.getElementById('integrationConfigStatus');
    const submitButton = form.querySelector('button[type="submit"]');
    submitButton.disabled = true;
    status.textContent = 'Saving API settings locally…';
    try {
      const result = await api('/api/admin/integration-config', {
        method: 'PUT',
        body: JSON.stringify(Object.fromEntries(new FormData(form).entries())),
      });
      form.reset();
      status.textContent = `${result.message} GroqCloud API key: ${result.groqAssistantConfigured ? 'saved' : 'not saved'}; MetaApi read-only token: ${result.metaApiReadOnlyConfigured ? 'saved' : 'not saved'}.`;
    } catch (error) {
      status.textContent = error.message;
    } finally {
      submitButton.disabled = false;
    }
  });

  const testGroqConnectionButton = document.getElementById('testGroqConnectionButton');
  if (testGroqConnectionButton) testGroqConnectionButton.addEventListener('click', async () => {
    const status = document.getElementById('groqConnectionTestStatus');
    testGroqConnectionButton.disabled = true;
    status.textContent = 'Testing Groq connection with a generic ping…';
    try {
      const result = await api('/api/admin/integration-config/test', {
        method: 'POST',
        body: JSON.stringify({}),
      });
      status.textContent = result.message;
    } catch (error) {
      status.textContent = error.message;
    } finally {
      testGroqConnectionButton.disabled = false;
    }
  });

  const testMetaApiConnectionButton = document.getElementById('testMetaApiConnectionButton');
  if (testMetaApiConnectionButton) testMetaApiConnectionButton.addEventListener('click', async () => {
    const status = document.getElementById('integrationConfigStatus');
    testMetaApiConnectionButton.disabled = true;
    status.textContent = 'Testing MetaApi token connection…';
    try {
      const result = await api('/api/admin/integration-config/test', {
        method: 'POST',
        body: JSON.stringify({ provider: 'metaapi' }),
      });
      status.textContent = result.message;
    } catch (error) {
      status.textContent = error.message;
    } finally {
      testMetaApiConnectionButton.disabled = false;
    }
  });
}

window.addEventListener('DOMContentLoaded', () => {
  bindTabs();
  bindCustomerActionButtons();
  bindPageNavigation();
  bindCustomerForms();
  bindAdminForms();
  if (document.getElementById('registerForm')) loadCustomerSession();
  if (document.getElementById('adminLoginForm')) renderAdminDashboard();
});

window.addEventListener('storage', (event) => {
  if (!document.getElementById('registerForm') || event.key !== 'smcToken' || event.newValue === state.token) return;
  state.token = event.newValue || '';
  state.sessionGeneration += 1;
  clearCustomerWorkspace();
  show('authView', true);
  show('dashboardView', false);
  show('customerBottomNav', false);
  if (state.token && document.getElementById('registerForm')) loadCustomerSession();
});
