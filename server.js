const express = require('express');
const cors = require('cors');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const jwt = require('jsonwebtoken');
const rateLimit = require('express-rate-limit');
const initSqlJs = require('sql.js');
const {
  calculateExternalTransferFee,
  calculateExternalTransferBalance,
  freeExternalTransfersLeft,
} = require('./transfer-rules');
const { estimateInvestment, INVESTMENT_PLANS } = require('./investment-rules');
const {
  SCANNER_WEEKLY_PRICE,
  getScannerAccessExpiry,
  isScannerSubscriptionActive,
} = require('./scanner-subscription-rules');
const { mergeLocalEnvContents } = require('./local-env-settings');
const { createGroqResponse, GroqRequestError } = require('./groq-client');
const { decodeDepositReceipt } = require('./deposit-receipt');
const { decodeLoanDocument, MAX_LOAN_DOCUMENTS } = require('./loan-documents');
const { decryptBytes, decryptJson, encryptBytes, encryptJson, parseEncryptionKey } = require('./loan-security');
const {
  MIN_BANKING_DAYS,
  getBankingAgeDays,
  getLoanEligibility,
  getLoanReminderType,
  getLoanTerms,
  getSubscriptionExpiry,
} = require('./loan-rules');
const { AI_TRADING_PLANS, validateTradeOrder } = require('./trading-rules');
const { createMetaApiClient, MetaApiRequestError } = require('./metaapi-client');
const {
  APPROVED_WHATSAPP_GROUPS,
  DAILY_WORK_SLOTS,
  DEFAULT_PROMOTION_TASK_THRESHOLD,
  DEFAULT_RANK_PAYMENTS,
  addCalendarMonths,
  createMonthlyInstallments,
  getLagosDate,
  getLagosMonthRange,
  getMonthlyCommunityPayment,
  getSchoolFeeAdvanceTerms,
  validateCommunitySettings,
} = require('./community-program-rules');
const rootEnvPath = path.join(__dirname, '.env');
require('dotenv').config({ path: rootEnvPath });
const localEnvPath = process.env.APEX_INTEGRATION_SETTINGS_PATH
  ? path.resolve(process.env.APEX_INTEGRATION_SETTINGS_PATH)
  : rootEnvPath;
if (localEnvPath !== rootEnvPath) require('dotenv').config({ path: localEnvPath });

const PORT = Number(process.env.PORT || 3000);
const configuredJwtSecret = process.env.JWT_SECRET || '';
const JWT_SECRET = configuredJwtSecret.length >= 32 && !configuredJwtSecret.startsWith('replace-')
  ? configuredJwtSecret
  : crypto.randomBytes(64).toString('hex');
const ADMIN_USERNAME = (process.env.ADMIN_USERNAME || '').trim();
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || '';
const SESSION_TTL_DAYS = Number(process.env.SESSION_TTL_DAYS || 7);
const app = express();
const dataDir = path.join(__dirname, 'data');
if (!fs.existsSync(dataDir)) fs.mkdirSync(dataDir, { recursive: true });
const dbPath = path.join(dataDir, 'smc-bank.db');
const depositReceiptDir = path.join(dataDir, 'deposit-receipts');
const loanDocumentDir = path.join(dataDir, 'loan-documents');
const communityWorkDir = path.join(dataDir, 'community-work');

let SQLDatabase = null;

const dbRun = (sqlString, params = []) => SQLDatabase.run(sqlString, params);
const dbGet = (sqlString, params = []) => {
  const stmt = SQLDatabase.prepare(sqlString);
  if (Array.isArray(params) && params.length) stmt.bind(params);
  if (!stmt.step()) {
    stmt.free();
    return undefined;
  }
  const row = stmt.getAsObject();
  stmt.free();
  return row;
};
const dbAll = (sqlString, params = []) => {
  const stmt = SQLDatabase.prepare(sqlString);
  if (Array.isArray(params) && params.length) stmt.bind(params);
  const rows = [];
  while (stmt.step()) rows.push(stmt.getAsObject());
  stmt.free();
  return rows;
};
function ensureColumn(table, column, definition) {
  const columns = dbAll(`PRAGMA table_info(${table})`);
  if (!columns.some((item) => item.name === column)) {
    dbRun(`ALTER TABLE ${table} ADD COLUMN ${column} ${definition}`);
  }
}
const dbTx = (callback) => {
  dbRun('BEGIN');
  try {
    callback();
    dbRun('COMMIT');
  } catch (error) {
    dbRun('ROLLBACK');
    throw error;
  }
};

function persistDatabase() {
  const data = SQLDatabase.export();
  fs.writeFileSync(dbPath, Buffer.from(data));
}

function hashPassword(password) {
  return crypto.pbkdf2Sync(password, 'smc-bank-salt', 100000, 64, 'sha512').toString('hex');
}

function verifyPassword(password, hash) {
  return hashPassword(password) === hash;
}

function signToken(sub, role, authVersion = 0) {
  const claims = { sub, role };
  if (role === 'customer' || role === 'admin') claims.authVersion = Number(authVersion);
  return jwt.sign(claims, JWT_SECRET, { expiresIn: `${SESSION_TTL_DAYS}d` });
}

function requireCustomer(req, res, next) {
  const authHeader = req.headers.authorization || '';
  const token = authHeader.startsWith('Bearer ') ? authHeader.slice(7) : null;
  if (!token) return res.status(401).json({ error: 'Authentication required.' });

  try {
    const payload = jwt.verify(token, JWT_SECRET);
    if (payload.role !== 'customer') return res.status(403).json({ error: 'Customer access required.' });
    const customer = dbGet('SELECT * FROM customers WHERE id = ?', [payload.sub]);
    if (!customer) return res.status(401).json({ error: 'Unknown customer session.' });
    if (Number(payload.authVersion || 0) !== Number(customer.auth_version || 0)) {
      return res.status(401).json({ error: 'Your session has expired. Sign in again.' });
    }
    if (customer.status !== 'active') {
      return res.status(403).json({ error: 'Your account is blocked. Contact Apex Bank support.' });
    }
    req.customer = customer;
    next();
  } catch (error) {
    return res.status(401).json({ error: 'Invalid or expired token.' });
  }
}

function requireAdmin(req, res, next) {
  const authHeader = req.headers.authorization || '';
  const token = authHeader.startsWith('Bearer ') ? authHeader.slice(7) : null;
  if (!token) return res.status(401).json({ error: 'Admin authentication required.' });

  try {
    const payload = jwt.verify(token, JWT_SECRET);
    if (payload.role !== 'admin') return res.status(403).json({ error: 'Admin access required.' });
    const admin = dbGet('SELECT * FROM admins WHERE id = ? AND is_active = 1', [payload.sub]);
    if (!admin) return res.status(403).json({ error: 'Invalid admin session.' });
    if (Number(payload.authVersion || 0) !== Number(admin.auth_version || 0)) {
      return res.status(401).json({ error: 'Your admin session has expired. Sign in again.' });
    }
    req.admin = admin;
    next();
  } catch (error) {
    return res.status(401).json({ error: 'Invalid or expired admin token.' });
  }
}

function accountNumber() {
  for (let attempt = 0; attempt < 10; attempt += 1) {
    const candidate = `APEX-${String(crypto.randomInt(0, 10000000000)).padStart(10, '0')}`;
    if (!dbGet('SELECT id FROM accounts WHERE account_number = ?', [candidate])) return candidate;
  }
  throw new Error('Could not generate a unique Apex account number.');
}

function generateReference(prefix) {
  return `${prefix}-${Date.now()}-${Math.random().toString(36).slice(2, 10).toUpperCase()}`;
}

function createAuditLog(action, actorType, actorId, details) {
  dbRun('INSERT INTO audit_logs (id, action, actor_type, actor_id, details, created_at) VALUES (?, ?, ?, ?, ?, CURRENT_TIMESTAMP)', [crypto.randomUUID(), action, actorType, actorId, JSON.stringify(details || {})]);
}

function createNotification(customerId, title, message, kind = 'info') {
  dbRun('INSERT INTO notifications (id, customer_id, title, message, kind, is_read, created_at) VALUES (?, ?, ?, ?, ?, 0, CURRENT_TIMESTAMP)', [crypto.randomUUID(), customerId, title, message, kind]);
}

function getAccountById(accountId) {
  return dbGet('SELECT * FROM accounts WHERE id = ?', [accountId]);
}

function getScannerSubscription(customerId) {
  const subscription = dbGet('SELECT purchased_at, expires_at FROM scanner_subscriptions WHERE customer_id = ?', [customerId]);
  return {
    price: SCANNER_WEEKLY_PRICE,
    active: Boolean(subscription && isScannerSubscriptionActive(subscription.expires_at)),
    purchasedAt: subscription ? subscription.purchased_at : null,
    expiresAt: subscription ? subscription.expires_at : null,
  };
}

function getActiveTradingSubscription(customerId) {
  const now = new Date().toISOString();
  return dbGet(`SELECT * FROM ai_trading_subscriptions
    WHERE customer_id = ? AND expires_at > ?
    ORDER BY expires_at DESC LIMIT 1`, [customerId, now]);
}

function getOwnedMt5Account(customerId, accountId) {
  return dbGet('SELECT * FROM mt5_accounts WHERE id = ? AND customer_id = ?', [accountId, customerId]);
}

function getApplicationDocuments(application) {
  return JSON.parse(application.documents_json || '[]');
}

function countSuccessfulLoanRepayments(customerId) {
  return Number(dbGet("SELECT COUNT(*) AS count FROM loans WHERE customer_id = ? AND status = 'paid'", [customerId]).count);
}

function getLoanTermsForCustomer(customerId) {
  return getLoanTerms(countSuccessfulLoanRepayments(customerId));
}

function getLoanAccountActivity(customerId) {
  const activity = dbGet(`SELECT COUNT(*) AS transactionCount, MAX(created_at) AS lastActivity
    FROM ledger_entries WHERE customer_id = ?`, [customerId]);
  return {
    transactionCount: Number(activity.transactionCount || 0),
    lastActivity: activity.lastActivity || null,
  };
}

function getLoanEligibilityForCustomer(customerId, customer = null, documentStatuses = null) {
  const applicant = customer || dbGet('SELECT id, created_at, status FROM customers WHERE id = ?', [customerId]);
  const latestApplication = documentStatuses === null
    ? dbGet(`SELECT documents_json FROM loan_applications
      WHERE customer_id = ? ORDER BY created_at DESC LIMIT 1`, [customerId])
    : null;
  const statuses = documentStatuses || (latestApplication
    ? getApplicationDocuments(latestApplication).map((document) => ({
      type: document.type,
      status: document.verificationStatus,
    }))
    : []);
  const eligibility = getLoanEligibility({
    registeredAt: applicant.created_at,
    accountStatus: applicant.status,
    documentStatuses: statuses,
  });
  const activity = getLoanAccountActivity(customerId);
  const activeLoan = dbGet("SELECT id FROM loans WHERE customer_id = ? AND status = 'active' LIMIT 1", [customerId]);
  return {
    ...eligibility,
    activeLoan: Boolean(activeLoan),
    eligible: eligibility.eligible && !activeLoan,
    transactionCount: activity.transactionCount,
    lastActivity: activity.lastActivity,
    successfulRepayments: countSuccessfulLoanRepayments(customerId),
  };
}

async function assessLoanApplication(application) {
  const payload = decryptJson(application.encrypted_payload, getLoanEncryptionKey());
  const customer = dbGet('SELECT id, created_at, status FROM customers WHERE id = ?', [application.customer_id]);
  const documents = getApplicationDocuments(application);
  const eligibility = getLoanEligibilityForCustomer(
    application.customer_id,
    customer,
    documents.map((document) => ({ type: document.type, status: document.verificationStatus })),
  );
  const loanTerms = JSON.parse(application.terms_json || '{}');
  if (!eligibility.minimumPeriodMet || !eligibility.accountActive
    || !eligibility.requiredDocumentsVerified || eligibility.activeLoan) {
    const missing = [];
    if (!eligibility.minimumPeriodMet) missing.push('Minimum 60 banking days');
    if (!eligibility.accountActive) missing.push('Active Apex account');
    if (eligibility.activeLoan) missing.push('Repay the current loan');
    missing.push(...eligibility.missingDocuments, ...eligibility.unverifiedDocuments.map((type) => `${type} verification`));
    dbRun(`UPDATE loan_applications SET eligibility_json = ?, ai_recommendation = ?,
      ai_reason = ?, ai_missing_information = ?, assessment_source = ?, updated_at = CURRENT_TIMESTAMP
      WHERE id = ?`,
    [JSON.stringify(eligibility), 'MORE INFORMATION REQUIRED',
      'Mandatory Apex eligibility and document checks must be completed before the AI review.',
      JSON.stringify(missing), 'hard_gate', application.id]);
    return { recommendation: 'MORE INFORMATION REQUIRED', reason: 'Mandatory eligibility or document checks are incomplete.', missing, eligibility };
  }

  const monthlyIncome = Number(payload.monthlyIncome);
  const monthlyExpenses = Number(payload.monthlyExpenses);
  const monthlyDebtPayments = Number(payload.monthlyDebtPayments || 0);
  const affordability = {
    income: Number.isFinite(monthlyIncome) ? monthlyIncome : 0,
    expenses: Number.isFinite(monthlyExpenses) ? monthlyExpenses : 0,
    debtPayments: Number.isFinite(monthlyDebtPayments) ? monthlyDebtPayments : 0,
    disposableIncome: Math.max(0, monthlyIncome - monthlyExpenses - monthlyDebtPayments),
  };
  const userPayload = {
    bankingDays: eligibility.bankingDays,
    transactionCount: eligibility.transactionCount,
    successfulRepayments: eligibility.successfulRepayments,
    affordability,
    loanPurposeCategory: ['education', 'medical', 'business', 'emergency', 'household', 'other']
      .includes(String(payload.loanPurposeCategory || '').toLowerCase())
      ? String(payload.loanPurposeCategory).toLowerCase()
      : 'other',
    requestedAmount: loanTerms.principal,
    previousBorrowingCategory: ['none', 'repaid', 'unpaid', 'unknown']
      .includes(String(payload.previousBorrowingCategory || '').toLowerCase())
      ? String(payload.previousBorrowingCategory).toLowerCase()
      : 'unknown',
    documentStatuses: documents.map(({ type, verificationStatus }) => ({ type, verificationStatus })),
    loanTerms,
  };
  let recommendation = 'MORE INFORMATION REQUIRED';
  let reason = 'The AI assessment did not return a valid result.';
  let missing = ['AI assessment returned an invalid response.'];
  let source = 'groq_deidentified';
  try {
    const answer = await createGroqResponse([
      {
        role: 'system',
        content: [{ type: 'input_text', text: 'Assess this loan using only the supplied non-identifying data. Return exactly three lines: RECOMMENDATION: APPROVED, REJECTED, or MORE INFORMATION REQUIRED; REASON: concise explanation; MISSING: comma-separated missing or inconsistent items, or NONE. Never override the 60-day requirement or required verified documents. Do not request or output personal identifiers.' }],
      },
      { role: 'user', content: [{ type: 'input_text', text: JSON.stringify(userPayload) }] },
    ]);
    const recommendationMatch = answer.match(/RECOMMENDATION:\s*(APPROVED|REJECTED|MORE INFORMATION REQUIRED)/i);
    const reasonMatch = answer.match(/REASON:\s*(.+?)(?:\n|$)/i);
    const missingMatch = answer.match(/MISSING:\s*(.+?)(?:\n|$)/i);
    if (recommendationMatch) recommendation = recommendationMatch[1].toUpperCase();
    if (reasonMatch) reason = reasonMatch[1].trim().slice(0, 1000);
    if (missingMatch) {
      missing = /^none$/i.test(missingMatch[1])
        ? []
        : missingMatch[1].split(',').map((item) => item.trim()).filter(Boolean);
    }
  } catch (error) {
    source = 'groq_unavailable';
    reason = error instanceof GroqRequestError
      ? error.message
      : 'The AI assessment service is unavailable. Try again after the service is restored.';
    missing = ['AI assessment service unavailable'];
  }
  dbRun(`UPDATE loan_applications SET eligibility_json = ?, ai_recommendation = ?, ai_reason = ?,
    ai_missing_information = ?, assessment_source = ?, updated_at = CURRENT_TIMESTAMP
    WHERE id = ?`,
  [JSON.stringify(eligibility), recommendation, reason, JSON.stringify(missing), source, application.id]);
  return { recommendation, reason, missing, eligibility };
}

function getCommunityProgramSettings() {
  const row = dbGet('SELECT settings_json FROM community_program_settings WHERE id = 1');
  if (!row) throw new Error('Community program settings are unavailable.');
  return JSON.parse(row.settings_json);
}

function getActiveCommunityApplication(customerId) {
  return dbGet(`SELECT * FROM community_admin_applications
    WHERE customer_id = ? AND status = 'active' AND term_expires_at > ?
    ORDER BY created_at DESC LIMIT 1`, [customerId, new Date().toISOString()]);
}

function getCommunityWorkStats(application, startDate, endDate) {
  return {
    approved: Number(dbGet(`SELECT COUNT(*) AS count FROM community_work_submissions
      WHERE application_id = ? AND status = 'approved'
        AND task_date >= ? AND task_date <= ?`,
    [application.id, startDate, endDate]).count),
    pending: Number(dbGet(`SELECT COUNT(*) AS count FROM community_work_submissions
      WHERE application_id = ? AND status = 'pending_review'
        AND task_date >= ? AND task_date <= ?`,
    [application.id, startDate, endDate]).count),
  };
}

function getCommunityCustomerOverview(customerId) {
  const settings = getCommunityProgramSettings();
  const application = dbGet(`SELECT * FROM community_admin_applications
    WHERE customer_id = ? ORDER BY created_at DESC LIMIT 1`, [customerId]);
  const activeApplication = getActiveCommunityApplication(customerId);
  const rank = activeApplication ? Number(activeApplication.current_rank || 0) : null;
  const today = getLagosDate();
  const startOfMonth = `${today.slice(0, 7)}-01`;
  const monthStats = activeApplication
    ? getCommunityWorkStats(activeApplication, startOfMonth, today)
    : { approved: 0, pending: 0 };
  const currentRankApprovedTasks = activeApplication
    ? Number(dbGet(`SELECT COUNT(*) AS count FROM community_work_submissions
      WHERE application_id = ? AND status = 'approved' AND rank_at_submission = ?`,
    [activeApplication.id, rank]).count)
    : 0;
  const lastSalaryPayment = activeApplication
    ? dbGet(`SELECT payroll_month, total_payment, created_at FROM community_salary_payments
      WHERE customer_id = ? ORDER BY payroll_month DESC LIMIT 1`, [customerId])
    : null;
  const payouts = activeApplication
    ? dbAll(`SELECT payroll_month, rank, rank_payment, approved_task_count, additional_payment,
        total_payment, created_at FROM community_salary_payments
      WHERE customer_id = ? ORDER BY payroll_month DESC LIMIT 12`, [customerId])
    : [];
  return {
    groups: APPROVED_WHATSAPP_GROUPS,
    workSlots: DAILY_WORK_SLOTS,
    rankPayments: settings.rankPayments,
    promotionTaskThreshold: settings.promotionTaskThreshold,
    additionalEarningsConfigured: settings.bonusPerApprovedTask > 0 && Boolean(settings.bonusRuleDescription),
    additionalEarningsRule: settings.bonusPerApprovedTask > 0 ? settings.bonusRuleDescription : '',
    maximumTotalMonthly: settings.bonusPerApprovedTask > 0 ? settings.maximumTotalMonthly : null,
    rankPayment: rank === null ? null : settings.rankPayments[rank],
    currentRank: rank,
    membershipStatus: activeApplication ? 'active'
      : application?.status === 'active' && Date.parse(application.term_expires_at || '') <= Date.now()
        ? 'expired'
        : application?.status || 'not_applied',
    application: application ? {
      id: application.id,
      status: application.status,
      currentRank: application.current_rank,
      termExpiresAt: application.term_expires_at,
      reason: application.admin_reason,
    } : null,
    progress: {
      approvedTasksAtCurrentRank: currentRankApprovedTasks,
      promotionTaskThreshold: settings.promotionTaskThreshold,
    },
    monthStats,
    lastSalaryPayment,
    payouts,
  };
}

function processLoanReminders(now = Date.now()) {
  const loans = dbAll("SELECT id, customer_id, repayment_amount, amount_repaid, due_at FROM loans WHERE status = 'active'");
  let remindersCreated = false;
  for (const loan of loans) {
    const dueAt = Date.parse(loan.due_at);
    if (!Number.isFinite(dueAt)) continue;
    const outstanding = Number(loan.repayment_amount) - Number(loan.amount_repaid);
    const reminderType = getLoanReminderType(loan.due_at, now);
    const reminder = reminderType === 'overdue'
      ? {
        type: 'overdue',
        title: 'Apex loan repayment is past due',
        message: `Your loan has ₦${outstanding.toLocaleString()} outstanding. Please review your repayment and contact Apex support if you need help. No automatic late fee or transfer restriction has been applied.`,
      }
      : reminderType === 'due_soon'
        ? {
          type: 'due_soon',
          title: 'Apex loan repayment is due soon',
          message: `Your ₦${outstanding.toLocaleString()} outstanding loan repayment is due ${new Date(loan.due_at).toLocaleString()}.`,
        }
        : null;
    if (!reminder || dbGet('SELECT id FROM loan_reminders WHERE loan_id = ? AND reminder_type = ? AND reminder_date = ?',
      [loan.id, reminder.type, loan.due_at])) continue;
    dbRun(`INSERT INTO loan_reminders (id, loan_id, reminder_type, reminder_date)
      VALUES (?, ?, ?, ?)`,
    [crypto.randomUUID(), loan.id, reminder.type, loan.due_at]);
    createNotification(loan.customer_id, reminder.title, reminder.message, reminder.type === 'overdue' ? 'warning' : 'info');
    remindersCreated = true;
  }
  if (remindersCreated) persistDatabase();
}

function getAidCustomerOverview(customerId) {
  const applications = dbAll(`SELECT id, aid_type, status, requested_amount, approved_invoice_amount,
      award_amount, repayment_total, repayment_schedule_json, customer_terms_accepted_at,
      admin_reason, created_at, updated_at
    FROM aid_applications WHERE customer_id = ? ORDER BY created_at DESC LIMIT 20`, [customerId]);
  const awards = dbAll(`SELECT id, application_id, aid_type, principal, repayment_total, amount_repaid,
      due_at, installment_schedule_json, status, disbursed_at
    FROM aid_awards WHERE customer_id = ? ORDER BY created_at DESC`, [customerId]).map((award) => ({
    ...award,
    installment_schedule: JSON.parse(award.installment_schedule_json || '[]'),
  }));
  return { applications: applications.map((application) => ({
    ...application,
    repayment_schedule: JSON.parse(application.repayment_schedule_json || '[]'),
  })), awards };
}

function getPublicLoanApplication(application) {
  if (!application) return null;
  const eligibility = JSON.parse(application.eligibility_json || '{}');
  return {
    id: application.id,
    status: application.status,
    aiRecommendation: application.ai_recommendation,
    aiReason: application.ai_reason,
    aiMissingInformation: JSON.parse(application.ai_missing_information || '[]'),
    documents: getApplicationDocuments(application).map(({ id, type, verificationStatus }) => ({ id, type, verificationStatus })),
    eligibility,
    terms: JSON.parse(application.terms_json || '{}'),
    adminDecision: application.admin_decision,
    adminReason: application.admin_reason,
    customerTermsAcceptedAt: application.customer_terms_accepted_at,
    createdAt: application.created_at,
    updatedAt: application.updated_at,
  };
}

function getCustomerLoanOverview(customerId) {
  const application = dbGet('SELECT * FROM loan_applications WHERE customer_id = ? ORDER BY created_at DESC LIMIT 1', [customerId]);
  const loans = dbAll(`SELECT id, principal, repayment_amount, amount_repaid, due_at, status, disbursed_at
    FROM loans WHERE customer_id = ? ORDER BY created_at DESC`, [customerId]);
  const repayments = dbAll(`SELECT r.loan_id, r.amount, r.created_at
    FROM loan_repayments r WHERE r.customer_id = ? ORDER BY r.created_at DESC`, [customerId]);
  return {
    eligibility: getLoanEligibilityForCustomer(customerId),
    terms: getLoanTermsForCustomer(customerId),
    application: getPublicLoanApplication(application),
    loans,
    repayments,
    lateFeePolicy: 'No late-payment penalty is configured. No late fee is charged.',
  };
}

function requireScannerSubscription(req, res, next) {
  if (!getScannerSubscription(req.customer.id).active) {
    return res.status(403).json({ error: 'Purchase weekly Apex AI scanner access to analyze charts.' });
  }
  next();
}

function getEligibleExternalTransfersUsed(accountId) {
  const result = dbGet(`SELECT COUNT(*) AS count
    FROM transfers
    WHERE sender_account_id = ?
      AND direction = 'external'
      AND status IN ('completed', 'pending_review')
      AND amount >= 100
      AND amount <= 4000
      AND created_at >= date('now', 'start of month')`, [accountId]);
  return Number(result.count);
}

function findInternalRecipient(identifier) {
  return dbGet(`SELECT a.*, c.full_name, c.verified_name, c.status AS customer_status
    FROM accounts a
    JOIN customers c ON c.id = a.customer_id
    WHERE UPPER(a.account_number) = UPPER(?) OR c.phone = ?`, [identifier, identifier]);
}

function validateTransferCustomer(customer, res) {
  if (customer.status !== 'active') {
    res.status(403).json({ error: 'Your account is not active and cannot make transfers.' });
    return false;
  }
  if (customer.kyc_status !== 'verified' || !customer.verified_name) {
    res.status(403).json({ error: 'Complete manual identity verification to continue.' });
    return false;
  }
  return true;
}

function getCustomerByEmailOrPhone(identifier) {
  return dbGet('SELECT * FROM customers WHERE email = ? OR phone = ?', [identifier, identifier]);
}

function sanitizeCustomer(customer) {
  const identityVerified = Boolean(customer.kyc_status === 'verified' && customer.verified_name);
  return {
    id: customer.id,
    fullName: customer.full_name,
    email: customer.email,
    phone: customer.phone,
    kycStatus: identityVerified ? 'verified' : customer.kyc_status,
    kycTier: customer.kyc_tier,
    verifiedName: customer.verified_name || '',
    identityVerified,
    withdrawalPinSet: Boolean(customer.withdrawal_pin_hash),
    accountId: customer.account_id,
    status: customer.status,
  };
}

function ensureSeedData() {
  try {
    ensureLoanEncryptionKey();
  } catch (error) {
    console.error('Loan encryption key setup failed:', error.message);
  }
  dbRun(`CREATE TABLE IF NOT EXISTS customers (
      id TEXT PRIMARY KEY,
      telegram_id TEXT,
      full_name TEXT NOT NULL,
      email TEXT UNIQUE,
      phone TEXT UNIQUE,
      password_hash TEXT,
      kyc_status TEXT DEFAULT 'not_started',
      kyc_tier TEXT DEFAULT 'tier_0',
      verified_name TEXT,
      status TEXT DEFAULT 'active',
      account_id TEXT,
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    )`);
  ensureColumn('customers', 'verified_name', 'TEXT');
  ensureColumn('customers', 'withdrawal_pin_hash', 'TEXT');
  ensureColumn('customers', 'withdrawal_pin_failed_attempts', 'INTEGER NOT NULL DEFAULT 0');
  ensureColumn('customers', 'withdrawal_pin_locked_until', 'TEXT');
  ensureColumn('customers', 'auth_version', 'INTEGER NOT NULL DEFAULT 0');
  dbRun('DROP TABLE IF EXISTS email_otp_challenges');

  dbRun(`CREATE TABLE IF NOT EXISTS accounts (
      id TEXT PRIMARY KEY,
      customer_id TEXT NOT NULL UNIQUE,
      account_number TEXT UNIQUE NOT NULL,
      balance INTEGER NOT NULL DEFAULT 0,
      currency TEXT NOT NULL DEFAULT 'NGN',
      tier TEXT NOT NULL DEFAULT 'tier_0',
      welcome_bonus_claimed INTEGER NOT NULL DEFAULT 0,
      status TEXT NOT NULL DEFAULT 'active',
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    )`);
  ensureColumn('accounts', 'welcome_bonus_claimed', 'INTEGER NOT NULL DEFAULT 0');

  dbRun(`CREATE TABLE IF NOT EXISTS scanner_subscriptions (
      customer_id TEXT PRIMARY KEY,
      purchased_at TEXT NOT NULL,
      expires_at TEXT NOT NULL,
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    )`);

  dbRun(`CREATE TABLE IF NOT EXISTS admins (
      id TEXT PRIMARY KEY,
      username TEXT UNIQUE NOT NULL,
      password_hash TEXT NOT NULL,
      role TEXT NOT NULL DEFAULT 'superadmin',
      permissions TEXT NOT NULL DEFAULT '[]',
      is_active INTEGER NOT NULL DEFAULT 1,
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    )`);
  ensureColumn('admins', 'auth_version', 'INTEGER NOT NULL DEFAULT 0');

  dbRun(`CREATE TABLE IF NOT EXISTS deposits (
      id TEXT PRIMARY KEY,
      customer_id TEXT NOT NULL,
      account_id TEXT NOT NULL,
      amount INTEGER NOT NULL,
      payment_reference TEXT UNIQUE NOT NULL,
      bank_name TEXT,
      method TEXT,
      status TEXT NOT NULL DEFAULT 'pending_review',
      notification_message TEXT,
      receipt_url TEXT,
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    )`);

  dbRun(`CREATE TABLE IF NOT EXISTS transfers (
      id TEXT PRIMARY KEY,
      sender_account_id TEXT NOT NULL,
      recipient_account_id TEXT,
      recipient_name TEXT,
      bank_name TEXT,
      bank_account_number TEXT,
      amount INTEGER NOT NULL,
      fee INTEGER NOT NULL DEFAULT 0,
      status TEXT NOT NULL DEFAULT 'pending',
      direction TEXT NOT NULL DEFAULT 'internal',
      reference TEXT UNIQUE NOT NULL,
      idempotency_key TEXT UNIQUE,
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    )`);
  ensureColumn('transfers', 'settlement_reference', 'TEXT');

  dbRun(`CREATE TABLE IF NOT EXISTS ledger_entries (
      id TEXT PRIMARY KEY,
      customer_id TEXT NOT NULL,
      account_id TEXT NOT NULL,
      entry_type TEXT NOT NULL,
      direction TEXT NOT NULL,
      amount INTEGER NOT NULL,
      balance_after INTEGER NOT NULL,
      transaction_reference TEXT UNIQUE,
      reference TEXT,
      metadata TEXT,
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    )`);

  dbRun(`CREATE TABLE IF NOT EXISTS notifications (
      id TEXT PRIMARY KEY,
      customer_id TEXT NOT NULL,
      title TEXT NOT NULL,
      message TEXT NOT NULL,
      kind TEXT NOT NULL DEFAULT 'info',
      is_read INTEGER NOT NULL DEFAULT 0,
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    )`);

  dbRun(`CREATE TABLE IF NOT EXISTS support_tickets (
      id TEXT PRIMARY KEY,
      customer_id TEXT NOT NULL,
      subject TEXT NOT NULL,
      message TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'open',
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    )`);

  dbRun(`CREATE TABLE IF NOT EXISTS audit_logs (
      id TEXT PRIMARY KEY,
      action TEXT NOT NULL,
      actor_type TEXT NOT NULL,
      actor_id TEXT,
      details TEXT,
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    )`);

  dbRun(`CREATE TABLE IF NOT EXISTS kyc_records (
      id TEXT PRIMARY KEY,
      customer_id TEXT NOT NULL,
      document_type TEXT,
      document_reference TEXT,
      status TEXT NOT NULL DEFAULT 'pending',
      provider TEXT,
      details TEXT,
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    )`);

  dbRun(`CREATE TABLE IF NOT EXISTS airtime_requests (
      id TEXT PRIMARY KEY,
      customer_id TEXT NOT NULL,
      account_id TEXT NOT NULL,
      network TEXT NOT NULL,
      phone_number TEXT NOT NULL,
      amount INTEGER NOT NULL,
      reference TEXT UNIQUE NOT NULL,
      idempotency_key TEXT UNIQUE,
      status TEXT NOT NULL DEFAULT 'pending_review',
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    )`);
  ensureColumn('airtime_requests', 'idempotency_key', 'TEXT');
  dbRun('CREATE UNIQUE INDEX IF NOT EXISTS idx_airtime_idempotency_key ON airtime_requests(idempotency_key) WHERE idempotency_key IS NOT NULL');

  dbRun(`CREATE TABLE IF NOT EXISTS mt5_accounts (
      id TEXT PRIMARY KEY,
      customer_id TEXT NOT NULL,
      metaapi_account_id TEXT UNIQUE,
      provisioning_transaction_id TEXT NOT NULL UNIQUE,
      broker_name TEXT NOT NULL,
      login TEXT NOT NULL,
      server TEXT NOT NULL,
      expected_mode TEXT NOT NULL,
      region TEXT,
      connection_status TEXT NOT NULL DEFAULT 'provisioning',
      account_state TEXT,
      auto_trading_enabled INTEGER NOT NULL DEFAULT 0,
      max_volume REAL,
      daily_loss_limit REAL,
      max_open_positions INTEGER NOT NULL DEFAULT 1,
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    )`);
  ensureColumn('mt5_accounts', 'password_encrypted', 'TEXT');
  dbRun('CREATE INDEX IF NOT EXISTS idx_mt5_customer ON mt5_accounts(customer_id, created_at DESC)');

  dbRun(`CREATE TABLE IF NOT EXISTS ai_trading_subscriptions (
      id TEXT PRIMARY KEY,
      customer_id TEXT NOT NULL,
      plan_id TEXT NOT NULL,
      price INTEGER NOT NULL,
      started_at TEXT NOT NULL,
      expires_at TEXT NOT NULL,
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    )`);
  dbRun('CREATE INDEX IF NOT EXISTS idx_ai_trading_subscriptions_customer ON ai_trading_subscriptions(customer_id, expires_at DESC)');

  dbRun(`CREATE TABLE IF NOT EXISTS trading_execution_requests (
      id TEXT PRIMARY KEY,
      customer_id TEXT NOT NULL,
      mt5_account_id TEXT NOT NULL,
      subscription_id TEXT NOT NULL,
      client_id TEXT NOT NULL UNIQUE,
      symbol TEXT NOT NULL,
      action TEXT NOT NULL,
      volume REAL NOT NULL,
      stop_loss REAL NOT NULL,
      take_profit REAL NOT NULL,
      state TEXT NOT NULL,
      broker_order_id TEXT,
      broker_message TEXT,
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    )`);
  dbRun('CREATE INDEX IF NOT EXISTS idx_trading_execution_customer_date ON trading_execution_requests(customer_id, created_at, state)');

  dbRun(`CREATE TABLE IF NOT EXISTS loan_applications (
      id TEXT PRIMARY KEY,
      customer_id TEXT NOT NULL,
      encrypted_payload TEXT NOT NULL,
      documents_json TEXT NOT NULL,
      eligibility_json TEXT NOT NULL,
      terms_json TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'pending_assessment',
      ai_recommendation TEXT,
      ai_reason TEXT,
      ai_missing_information TEXT,
      assessment_source TEXT,
      admin_decision TEXT,
      admin_reason TEXT,
      admin_decided_by TEXT,
      admin_decided_at TEXT,
      customer_terms_accepted_at TEXT,
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    )`);
  dbRun('CREATE INDEX IF NOT EXISTS idx_loan_applications_customer ON loan_applications(customer_id, created_at DESC)');

  dbRun(`CREATE TABLE IF NOT EXISTS loans (
      id TEXT PRIMARY KEY,
      customer_id TEXT NOT NULL,
      application_id TEXT NOT NULL UNIQUE,
      principal INTEGER NOT NULL,
      repayment_amount INTEGER NOT NULL,
      amount_repaid INTEGER NOT NULL DEFAULT 0,
      due_at TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'active',
      authorized_by TEXT NOT NULL,
      disbursed_at TEXT NOT NULL,
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    )`);
  dbRun('CREATE INDEX IF NOT EXISTS idx_loans_customer_status ON loans(customer_id, status, due_at)');

  dbRun(`CREATE TABLE IF NOT EXISTS loan_repayments (
      id TEXT PRIMARY KEY,
      customer_id TEXT NOT NULL,
      loan_id TEXT NOT NULL,
      amount INTEGER NOT NULL,
      idempotency_key TEXT NOT NULL UNIQUE,
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    )`);

  dbRun(`CREATE TABLE IF NOT EXISTS loan_reminders (
      id TEXT PRIMARY KEY,
      loan_id TEXT NOT NULL,
      reminder_type TEXT NOT NULL,
      reminder_date TEXT NOT NULL,
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      UNIQUE(loan_id, reminder_type, reminder_date)
    )`);
  dbRun(`CREATE TABLE IF NOT EXISTS loan_documents (
      id TEXT PRIMARY KEY,
      application_id TEXT NOT NULL,
      customer_id TEXT NOT NULL,
      document_type TEXT NOT NULL,
      original_name TEXT,
      mime_type TEXT NOT NULL,
      encrypted_payload TEXT NOT NULL,
      verification_status TEXT NOT NULL DEFAULT 'pending',
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    )`);

  dbRun(`CREATE TABLE IF NOT EXISTS community_program_settings (
      id INTEGER PRIMARY KEY CHECK (id = 1),
      settings_json TEXT NOT NULL,
      updated_by TEXT,
      updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    )`);
  if (!dbGet('SELECT id FROM community_program_settings WHERE id = 1')) {
    dbRun('INSERT INTO community_program_settings (id, settings_json) VALUES (1, ?)', [JSON.stringify({
      rankPayments: DEFAULT_RANK_PAYMENTS,
      promotionTaskThreshold: DEFAULT_PROMOTION_TASK_THRESHOLD,
      bonusPerApprovedTask: 0,
      maximumTotalMonthly: 0,
      bonusRuleDescription: '',
    })]);
  }

  dbRun(`CREATE TABLE IF NOT EXISTS community_admin_applications (
      id TEXT PRIMARY KEY,
      customer_id TEXT NOT NULL,
      encrypted_payload TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'pending_review',
      current_rank INTEGER,
      rank_started_at TEXT,
      approved_at TEXT,
      term_expires_at TEXT,
      admin_reason TEXT,
      admin_decided_by TEXT,
      admin_decided_at TEXT,
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    )`);
  dbRun(`CREATE UNIQUE INDEX IF NOT EXISTS idx_community_one_active_application
    ON community_admin_applications(customer_id)
    WHERE status IN ('pending_review', 'shortlisted', 'active')`);
  dbRun('CREATE INDEX IF NOT EXISTS idx_community_applications_status ON community_admin_applications(status, created_at)');

  dbRun(`CREATE TABLE IF NOT EXISTS community_work_submissions (
      id TEXT PRIMARY KEY,
      application_id TEXT NOT NULL,
      customer_id TEXT NOT NULL,
      task_date TEXT NOT NULL,
      task_slot TEXT NOT NULL,
      encrypted_file_name TEXT NOT NULL,
      note TEXT NOT NULL DEFAULT '',
      status TEXT NOT NULL DEFAULT 'pending_review',
      rank_at_submission INTEGER NOT NULL,
      admin_reason TEXT,
      reviewed_by TEXT,
      reviewed_at TEXT,
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      UNIQUE(customer_id, task_date, task_slot)
    )`);
  dbRun('CREATE INDEX IF NOT EXISTS idx_community_work_period ON community_work_submissions(customer_id, task_date, status)');

  dbRun(`CREATE TABLE IF NOT EXISTS community_rank_history (
      id TEXT PRIMARY KEY,
      application_id TEXT NOT NULL,
      customer_id TEXT NOT NULL,
      rank INTEGER NOT NULL,
      effective_at TEXT NOT NULL,
      approved_by TEXT NOT NULL,
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    )`);
  dbRun('CREATE INDEX IF NOT EXISTS idx_community_rank_period ON community_rank_history(application_id, effective_at)');

  dbRun(`CREATE TABLE IF NOT EXISTS community_salary_payments (
      id TEXT PRIMARY KEY,
      application_id TEXT NOT NULL,
      customer_id TEXT NOT NULL,
      payroll_month TEXT NOT NULL,
      rank INTEGER NOT NULL,
      rank_payment INTEGER NOT NULL,
      approved_task_count INTEGER NOT NULL,
      additional_payment INTEGER NOT NULL,
      total_payment INTEGER NOT NULL,
      transaction_reference TEXT NOT NULL UNIQUE,
      approved_by TEXT NOT NULL,
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      UNIQUE(customer_id, payroll_month)
    )`);

  dbRun(`CREATE TABLE IF NOT EXISTS aid_applications (
      id TEXT PRIMARY KEY,
      customer_id TEXT NOT NULL,
      aid_type TEXT NOT NULL,
      encrypted_payload TEXT NOT NULL,
      documents_json TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'pending_review',
      requested_amount INTEGER NOT NULL,
      approved_invoice_amount INTEGER,
      award_amount INTEGER,
      repayment_total INTEGER,
      repayment_schedule_json TEXT,
      customer_terms_accepted_at TEXT,
      planned_disbursement_at TEXT,
      admin_reason TEXT,
      admin_decided_by TEXT,
      admin_decided_at TEXT,
      disbursement_reference TEXT,
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    )`);
  dbRun('CREATE INDEX IF NOT EXISTS idx_aid_applications_customer ON aid_applications(customer_id, created_at DESC)');
  dbRun('CREATE INDEX IF NOT EXISTS idx_aid_applications_status ON aid_applications(status, aid_type, created_at)');

  dbRun(`CREATE TABLE IF NOT EXISTS aid_awards (
      id TEXT PRIMARY KEY,
      application_id TEXT NOT NULL UNIQUE,
      customer_id TEXT NOT NULL,
      aid_type TEXT NOT NULL,
      principal INTEGER NOT NULL,
      repayment_total INTEGER NOT NULL,
      amount_repaid INTEGER NOT NULL DEFAULT 0,
      due_at TEXT NOT NULL,
      installment_schedule_json TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'active',
      disbursed_at TEXT NOT NULL,
      authorized_by TEXT NOT NULL,
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    )`);
  dbRun('CREATE INDEX IF NOT EXISTS idx_aid_awards_customer ON aid_awards(customer_id, status, due_at)');

  dbRun(`CREATE TABLE IF NOT EXISTS aid_repayments (
      id TEXT PRIMARY KEY,
      customer_id TEXT NOT NULL,
      award_id TEXT NOT NULL,
      amount INTEGER NOT NULL,
      idempotency_key TEXT NOT NULL UNIQUE,
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    )`);

  const existingAdmin = dbGet('SELECT * FROM admins WHERE username = ?', [ADMIN_USERNAME]);
  const canConfigureAdmin = ADMIN_USERNAME
    && ADMIN_PASSWORD.length >= 12
    && !['Admin@123', 'replace-this-admin-password'].includes(ADMIN_PASSWORD);
  if (canConfigureAdmin) {
    if (existingAdmin) {
      dbRun('UPDATE admins SET password_hash = ?, is_active = 1 WHERE id = ?', [hashPassword(ADMIN_PASSWORD), existingAdmin.id]);
    } else {
      dbRun('INSERT INTO admins (id, username, password_hash, role, permissions, is_active) VALUES (?, ?, ?, ?, ?, 1)', [crypto.randomUUID(), ADMIN_USERNAME, hashPassword(ADMIN_PASSWORD), 'superadmin', '[]']);
    }
  }

  const builtInAdmin = dbGet('SELECT * FROM admins WHERE username = ?', ['superadmin']);
  if (builtInAdmin && verifyPassword('Admin@123', builtInAdmin.password_hash)
    && (!canConfigureAdmin || builtInAdmin.username !== ADMIN_USERNAME)) {
    dbRun('UPDATE admins SET is_active = 0 WHERE id = ?', [builtInAdmin.id]);
  }

  if (!dbGet('SELECT id FROM admins WHERE is_active = 1 LIMIT 1')) {
    console.warn('No active administrator is configured. Complete setup from /admin on this computer.');
  }

  persistDatabase();
}

function isLoopbackRequest(req) {
  const address = String(req.socket.remoteAddress || '').replace(/^::ffff:/, '');
  return address === '127.0.0.1' || address === '::1';
}

function writeLocalIntegrationSettings(settings) {
  const existing = fs.existsSync(localEnvPath) ? fs.readFileSync(localEnvPath, 'utf8') : '';
  const withoutEmailSettings = existing.split(/\r?\n/).filter((line) => (
    !/^\s*(?:export\s+)?(?:RESEND_API_KEY|RESEND_FROM_EMAIL)\s*=/.test(line)
  )).join('\n');
  const contents = mergeLocalEnvContents(withoutEmailSettings, settings);
  fs.writeFileSync(localEnvPath, contents, { encoding: 'utf8', mode: 0o600 });
  Object.entries(settings).forEach(([key, value]) => { process.env[key] = value; });
}

function ensureLoanEncryptionKey() {
  const configuredKey = (process.env.DATA_ENCRYPTION_KEY || '').trim();
  if (configuredKey) {
    if (!parseEncryptionKey(configuredKey)) {
      throw new Error('DATA_ENCRYPTION_KEY must decode to exactly 32 bytes as hexadecimal or base64.');
    }
    return;
  }
  writeLocalIntegrationSettings({ DATA_ENCRYPTION_KEY: crypto.randomBytes(32).toString('hex') });
}

function getLoanEncryptionKey() {
  const key = parseEncryptionKey(process.env.DATA_ENCRYPTION_KEY);
  if (!key) throw serviceError(503, 'Encrypted loan storage is not configured on this server.');
  return key;
}

function getMetaApiClient() {
  return createMetaApiClient({ token: (process.env.METAAPI_TRADING_TOKEN || '').trim() });
}

function serviceError(statusCode, message) {
  const error = new Error(message);
  error.statusCode = statusCode;
  return error;
}

function hashWithdrawalPin(pin) {
  const salt = crypto.randomBytes(16).toString('hex');
  const digest = crypto.pbkdf2Sync(pin, salt, 200000, 64, 'sha512').toString('hex');
  return `${salt}:${digest}`;
}

function verifyWithdrawalPin(customer, pin) {
  const lockExpiry = customer.withdrawal_pin_locked_until ? Date.parse(customer.withdrawal_pin_locked_until) : 0;
  if (lockExpiry > Date.now()) {
    return { ok: false, status: 429, error: 'Withdrawal PIN is temporarily locked. Try again later.' };
  }
  if (!customer.withdrawal_pin_hash) {
    return { ok: false, status: 409, error: 'Create a withdrawal PIN in the app before continuing.' };
  }
  if (!/^\d{4}$/.test(String(pin || ''))) {
    return { ok: false, status: 400, error: 'Enter your four-digit withdrawal PIN.' };
  }

  const [salt, storedDigest] = customer.withdrawal_pin_hash.split(':');
  const calculatedDigest = crypto.pbkdf2Sync(String(pin), salt, 200000, 64, 'sha512').toString('hex');
  const matches = /^[a-f0-9]{128}$/i.test(storedDigest || '')
    && crypto.timingSafeEqual(Buffer.from(calculatedDigest, 'hex'), Buffer.from(storedDigest, 'hex'));
  if (!matches) {
    const attempts = Number(customer.withdrawal_pin_failed_attempts || 0) + 1;
    const lockedUntil = attempts >= 5 ? new Date(Date.now() + 15 * 60 * 1000).toISOString() : null;
    dbRun('UPDATE customers SET withdrawal_pin_failed_attempts = ?, withdrawal_pin_locked_until = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?', [lockedUntil ? 0 : attempts, lockedUntil, customer.id]);
    persistDatabase();
    return {
      ok: false,
      status: lockedUntil ? 429 : 401,
      error: lockedUntil ? 'Too many incorrect PIN attempts. Try again in 15 minutes.' : 'Incorrect withdrawal PIN.',
    };
  }

  dbRun('UPDATE customers SET withdrawal_pin_failed_attempts = 0, withdrawal_pin_locked_until = NULL WHERE id = ?', [customer.id]);
  persistDatabase();
  return { ok: true };
}

const configuredAppOrigins = String(process.env.APP_ALLOWED_ORIGINS || '')
  .split(',')
  .map((origin) => origin.trim())
  .filter(Boolean)
  .map((origin) => {
    let parsed;
    try {
      parsed = new URL(origin);
    } catch (error) {
      throw new Error('APP_ALLOWED_ORIGINS must contain comma-separated HTTP(S) origins.');
    }
    if (parsed.protocol !== 'https:'
      || parsed.username || parsed.password || parsed.pathname !== '/'
      || parsed.search || parsed.hash) {
      throw new Error('APP_ALLOWED_ORIGINS must contain HTTPS origins only, without credentials, paths, or query strings.');
    }
    return parsed.origin;
  });
const allowedOrigins = new Set([
  `http://localhost:${PORT}`,
  `http://127.0.0.1:${PORT}`,
  `http://[::1]:${PORT}`,
  ...configuredAppOrigins,
]);
app.use(cors({
  origin: (origin, callback) => callback(null, !origin || allowedOrigins.has(origin)),
}));
app.use(express.json({
  limit: '7mb',
}));
app.use((req, res, next) => {
  if (['/customer', '/admin', '/app.js', '/styles.css'].includes(req.path)) {
    res.set('Cache-Control', 'no-store, max-age=0');
  }
  next();
});
const publicDir = fs.existsSync(path.join(__dirname, 'public'))
  ? path.join(__dirname, 'public')
  : __dirname;
app.use(express.static(publicDir));

const apiLimiter = rateLimit({ windowMs: 60 * 1000, max: 120, standardHeaders: true, legacyHeaders: false });
const aiLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: 10,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: 'AI request limit reached. Please try again in a minute.' },
});
app.use('/api/', apiLimiter);
app.get('/api/health', (req, res) => {
  res.json({ ok: true, app: 'Apex Bank API', timestamp: new Date().toISOString() });
});

app.get('/api/config', (req, res) => {
  res.json({
    brand: 'Apex Bank',
    color: '#0d6b4b',
    externalTransferEnabled: false,
    metaApiReadOnlyConfigured: Boolean(process.env.METAAPI_READONLY_TOKEN),
    metaApiTradingConfigured: Boolean((process.env.METAAPI_TRADING_TOKEN || '').trim()),
    metaApiTradingConfigured: Boolean(process.env.METAAPI_TRADING_TOKEN),
    groqAssistantConfigured: Boolean((process.env.GROQ_API_KEY || '').trim()),
    supportedBanks: [
      { code: '044', name: 'Access Bank' },
      { code: '011', name: 'First Bank' },
      { code: '058', name: 'Guaranty Trust Bank' },
      { code: '232', name: 'Sterling Bank' },
      { code: '033', name: 'United Bank for Africa' },
      { code: '214', name: 'First City Monument Bank' },
      { code: '050', name: 'Ecobank' },
      { code: '070', name: 'Fidelity Bank' },
      { code: '032', name: 'Union Bank' },
      { code: '057', name: 'Zenith Bank' },
      { code: '221', name: 'Stanbic IBTC Bank' },
      { code: '035', name: 'Wema Bank' },
      { code: '076', name: 'Polaris Bank' },
      { code: '301', name: 'Jaiz Bank' },
      { code: '090267', name: 'Kuda' },
      { code: '999992', name: 'OPay' },
      { code: '999991', name: 'PalmPay' },
      { code: '50515', name: 'Moniepoint' },
    ],
  });
});

app.post('/api/auth/register', (req, res) => {
  const { fullName: rawFullName, phone: rawPhone, email: rawEmail, password } = req.body || {};
  const fullName = String(rawFullName || '').trim();
  const phone = String(rawPhone || '').trim();
  const email = String(rawEmail || '').trim().toLowerCase();
  if (!fullName || !phone || !email || !password) {
    return res.status(400).json({ error: 'fullName, phone, email and password are required.' });
  }
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
    return res.status(400).json({ error: 'Enter a valid email address.' });
  }
  if (typeof password !== 'string' || password.length < 8) {
    return res.status(400).json({ error: 'Password must be at least 8 characters.' });
  }
  if (dbGet('SELECT id FROM customers WHERE email = ? OR phone = ?', [email, phone])) {
    return res.status(409).json({ error: 'A customer with that email or phone already exists.' });
  }

  const customerId = crypto.randomUUID();
  const accountId = crypto.randomUUID();
  const accountNumberValue = accountNumber();
  try {
    dbTx(() => {
      dbRun('INSERT INTO customers (id, full_name, email, phone, password_hash, kyc_status, kyc_tier, status) VALUES (?, ?, ?, ?, ?, ?, ?, ?)', [customerId, fullName, email, phone, hashPassword(password), 'not_started', 'tier_0', 'active']);
      dbRun('INSERT INTO accounts (id, customer_id, account_number, balance, currency, tier, welcome_bonus_claimed, status) VALUES (?, ?, ?, 0, ?, ?, 0, ?)', [accountId, customerId, accountNumberValue, 'NGN', 'tier_0', 'active']);
      dbRun('UPDATE customers SET account_id = ? WHERE id = ?', [accountId, customerId]);
      createAuditLog('customer.registered', 'customer', customerId, { accountNumber: accountNumberValue });
    });
    persistDatabase();
  } catch (error) {
    console.error('Customer registration failed:', error.message);
    return res.status(500).json({ error: 'Registration failed.' });
  }
  const customer = dbGet('SELECT * FROM customers WHERE id = ?', [customerId]);
  res.status(201).json({ token: signToken(customerId, 'customer', customer.auth_version), customer: sanitizeCustomer(customer) });
});

app.post('/api/auth/login', (req, res) => {
  const { identifier, password } = req.body || {};
  if (!identifier || !password) {
    return res.status(400).json({ error: 'identifier and password are required.' });
  }
  const customer = dbGet('SELECT * FROM customers WHERE email = ? OR phone = ?', [String(identifier).toLowerCase(), String(identifier)]);
  if (!customer || !verifyPassword(password, customer.password_hash)) {
    return res.status(401).json({ error: 'Invalid customer credentials.' });
  }
  if (customer.status !== 'active') {
    return res.status(403).json({ error: 'Your account is blocked. Contact Apex Bank support.' });
  }
  res.json({ token: signToken(customer.id, 'customer', customer.auth_version), customer: sanitizeCustomer(customer) });
});

app.post('/api/auth/admin-login', (req, res) => {
  const { username, password } = req.body || {};
  if (!username || !password) {
    return res.status(400).json({ error: 'username and password are required.' });
  }

  const admin = dbGet('SELECT * FROM admins WHERE username = ? AND is_active = 1', [username]);
  if (!admin || !verifyPassword(password, admin.password_hash)) {
    return res.status(401).json({ error: 'Invalid admin credentials.' });
  }

  const token = signToken(admin.id, 'admin', admin.auth_version);
  res.json({ token, admin: { id: admin.id, username: admin.username, role: admin.role } });
});

app.get('/api/setup/status', (req, res) => {
  if (!isLoopbackRequest(req)) return res.status(403).json({ error: 'Initial setup is available only from this computer.' });
  const activeAdmin = dbGet('SELECT id FROM admins WHERE is_active = 1 LIMIT 1');
  const activeAdminCount = Number(dbGet('SELECT COUNT(*) AS count FROM admins WHERE is_active = 1').count);
  res.json({ setupRequired: !activeAdmin, adminRecoveryAvailable: activeAdminCount === 1 });
});

app.post('/api/setup/reset-admin', (req, res) => {
  if (!isLoopbackRequest(req)) return res.status(403).json({ error: 'Admin recovery is available only from this computer.' });
  const activeAdmins = dbAll('SELECT * FROM admins WHERE is_active = 1');
  if (activeAdmins.length !== 1) {
    return res.status(409).json({ error: 'Local password recovery requires exactly one active administrator. Contact an existing administrator.' });
  }

  const { username, password, confirmPassword } = req.body || {};
  const cleanUsername = String(username || '').trim();
  if (!/^[A-Za-z0-9._-]{3,32}$/.test(cleanUsername)) {
    return res.status(400).json({ error: 'Username must be 3–32 letters, numbers, dots, underscores or hyphens.' });
  }
  if (typeof password !== 'string' || password.length < 12 || ['Admin@123', 'replace-this-admin-password'].includes(password)) {
    return res.status(400).json({ error: 'Choose a unique administrator password of at least 12 characters.' });
  }
  if (password !== confirmPassword) return res.status(400).json({ error: 'The passwords do not match.' });

  const activeAdmin = activeAdmins[0];
  const usernameOwner = dbGet('SELECT id FROM admins WHERE username = ?', [cleanUsername]);
  if (usernameOwner && usernameOwner.id !== activeAdmin.id) {
    return res.status(409).json({ error: 'That administrator username is already in use.' });
  }

  dbTx(() => {
    dbRun('UPDATE admins SET username = ?, password_hash = ?, auth_version = auth_version + 1, is_active = 1 WHERE id = ?', [cleanUsername, hashPassword(password), activeAdmin.id]);
    createAuditLog('admin.local_recovery', 'system', null, { recoveredAdminId: activeAdmin.id, username: cleanUsername });
  });
  persistDatabase();
  res.json({ ok: true, username: cleanUsername, message: 'Administrator credentials were reset locally. Sign in with the new username and password.' });
});

app.post('/api/setup/admin', (req, res) => {
  if (!isLoopbackRequest(req)) return res.status(403).json({ error: 'Initial setup is available only from this computer.' });
  if (dbGet('SELECT id FROM admins WHERE is_active = 1 LIMIT 1')) {
    return res.status(409).json({ error: 'An active administrator is already configured.' });
  }
  const { username, password, confirmPassword } = req.body || {};
  const cleanUsername = String(username || '').trim();
  if (!/^[A-Za-z0-9._-]{3,32}$/.test(cleanUsername)) {
    return res.status(400).json({ error: 'Username must be 3–32 letters, numbers, dots, underscores or hyphens.' });
  }
  if (typeof password !== 'string' || password.length < 12 || password === 'Admin@123') {
    return res.status(400).json({ error: 'Choose a unique administrator password of at least 12 characters.' });
  }
  if (password !== confirmPassword) return res.status(400).json({ error: 'The passwords do not match.' });
  if (dbGet('SELECT id FROM admins WHERE username = ?', [cleanUsername])) {
    return res.status(409).json({ error: 'That administrator username is already in use.' });
  }

  dbTx(() => {
    dbRun('INSERT INTO admins (id, username, password_hash, role, permissions, is_active) VALUES (?, ?, ?, ?, ?, 1)', [
      crypto.randomUUID(),
      cleanUsername,
      hashPassword(password),
      'superadmin',
      '[]',
    ]);
    createAuditLog('admin.initial_setup', 'admin', cleanUsername, { username: cleanUsername });
  });
  persistDatabase();
  res.status(201).json({ ok: true, message: 'Administrator created. Sign in with your new credentials.' });
});

app.get('/api/customer/me', requireCustomer, (req, res) => {
  const customer = req.customer;
  const account = dbGet('SELECT * FROM accounts WHERE customer_id = ?', [customer.id]);
  const notifications = dbAll('SELECT * FROM notifications WHERE customer_id = ? ORDER BY created_at DESC LIMIT 10', [customer.id]);
  const transactions = dbAll('SELECT * FROM ledger_entries WHERE customer_id = ? ORDER BY created_at DESC LIMIT 20', [customer.id]);
  const eligibleTransfersUsed = account ? getEligibleExternalTransfersUsed(account.id) : 0;
  const mt5Accounts = dbAll('SELECT id, metaapi_account_id, broker_name, login, server, expected_mode, region, connection_status, account_state, auto_trading_enabled, created_at, updated_at FROM mt5_accounts WHERE customer_id = ? ORDER BY created_at DESC', [customer.id]);
  const tradingSubscription = getActiveTradingSubscription(customer.id);
  const subscriptionView = tradingSubscription
    ? {
        id: tradingSubscription.id,
        planId: tradingSubscription.plan_id,
        plan: AI_TRADING_PLANS[tradingSubscription.plan_id],
        startedAt: tradingSubscription.started_at,
        expiresAt: tradingSubscription.expires_at,
      }
    : null;
  res.json({
    customer: sanitizeCustomer(customer),
    account,
    scannerSubscription: getScannerSubscription(customer.id),
    mt5Accounts,
    tradingSubscription: subscriptionView,
    loan: getCustomerLoanOverview(customer.id),
    notifications,
    transactions,
    eligibleTransfersUsed,
    freeTransfersLeft: freeExternalTransfersLeft(eligibleTransfersUsed),
  });
});

app.get('/api/customer/legacy/mt5/accounts', requireCustomer, (req, res) => {
  const accounts = dbAll(`SELECT id, metaapi_account_id, broker_name, login, server, expected_mode,
      region, connection_status, account_state, auto_trading_enabled, max_volume,
      daily_loss_limit, max_open_positions, created_at, updated_at
    FROM mt5_accounts WHERE customer_id = ? ORDER BY created_at DESC`, [req.customer.id]);
  res.json({
    metaApiConfigured: Boolean((process.env.METAAPI_TRADING_TOKEN || '').trim()),
    liveTradingEnabled: Boolean((process.env.METAAPI_TRADING_TOKEN || '').trim()),
    accounts,
  });
});

app.post('/api/customer/legacy/mt5/accounts', requireCustomer, async (req, res) => {
  const { brokerName, login, password, server, accountMode } = req.body || {};
  const cleanBroker = String(brokerName || '').trim();
  const cleanLogin = String(login || '').trim();
  const cleanPassword = String(password || '');
  const cleanServer = String(server || '').trim();
  const mode = String(accountMode || '').trim().toLower();
  if (!cleanBroker || !cleanLogin || !/^\d+$/.test(cleanLogin)) {
    return res.status(400).json({ error: 'Enter the broker name and an MT5 login number containing digits only.' });
  }
  if (!cleanPassword || cleanPassword.length > 512 || /[\r\n\0]/.test(cleanPassword)) {
    return res.status(400).json({ error: 'Enter a valid MT5 password or investor/master authorisation.' });
  }
  if (!cleanServer || cleanServer.length > 200) {
    return res.status(400).json({ error: 'Enter the exact broker MT5 server name.' });
  }
  if (!['real', 'demo'].includes(mode)) {
    return res.status(400).json({ error: 'Choose REAL or DEMO account mode.' });
  }

  const existing = dbGet('SELECT id FROM mt5_accounts WHERE customer_id = ? AND login = ? AND server = ?', [req.customer.id, cleanLogin, cleanServer]);
  if (existing) return res.status(409).json({ error: 'This MT5 account is already connected to your Apex account.' });

  const transactionId = crypto.randomUUID().replace(/-/g, '');
  const recordId = crypto.randomUUID();
  try {
    const result = await getMetaApiClient().createAccount({
      login: cleanLogin,
      password: cleanPassword,
      server: cleanServer,
      name: `Apex-${req.customer.full_name}-${recordId.slice(0, 8)}`,
      brokerName: cleanBroker,
      transactionId,
    });
    if (result.status === 202) {
      dbRun(`INSERT INTO mt5_accounts
        (id, customer_id, metaapi_account_id, provisioning_transaction_id, broker_name, login, server, expected_mode,
         connection_status, account_state)
        VALUES (?, ?, NULL, ?, ?, ?, ?, ?, 'provisioning', 'PENDING')`,
      [recordId, req.customer.id, transactionId, cleanBroker, cleanLogin, cleanServer, mode]);
    } else {
      const metaApiAccountId = result.data?.id;
      if (!metaApiAccountId) throw new Error('MetaApi did not return an account id.');
      dbRun(`INSERT INTO mt5_accounts
        (id, customer_id, metaapi_account_id, provisioning_transaction_id, broker_name, login, server, expected_mode,
         connection_status, account_state)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'connected', ?)`,
      [recordId, req.customer.id, metaApiAccountId, transactionId, cleanBroker, cleanLogin, cleanServer, mode, result.data?.state || 'DEPLOYED']);
    }
    persistDatabase();
    createAuditLog('mt5_account.connected', 'customer', req.customer.id, {
      brokerName: cleanBroker,
      loginLastFour: cleanLogin.slice(-4),
      accountMode: mode,
      metaApiStatus: result.status,
    });
    persistDatabase();
    return res.status(201).json({
      ok: true,
      recordId,
      status: result.status === 202 ? 'provisioning' : 'connected',
      message: result.status === 202
        ? 'The broker account is being provisioned. Recheck its status later.'
        : 'The MT5 broker account was connected.',
    });
  } catch (error) {
    if (error instanceof MetaApiRequestError) return res.status(error.status).json({ error: error.message });
    console.error('MT5 account connection failed:', error.message);
    return res.status(502).json({ error: 'The MT5 account could not be connected. Verify the broker credentials and try again.' });
  }
});

app.post('/api/customer/legacy/mt5/accounts/:recordId/deploy', requireCustomer, async (req, res) => {
  const account = getOwnedMt5Account(req.customer.id, req.params.recordId);
  if (!account || !account.metaapi_account_id) return res.status(404).json({ error: 'Connected MT5 account not found.' });
  try {
    await getMetaApiClient().deployAccount(account.metaapi_account_id);
    dbRun('UPDATE mt5_accounts SET connection_status = ?, account_state = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?', ['connected', 'DEPLOYED', account.id]);
    persistDatabase();
    return res.json({ ok: true, status: 'connected', message: 'The MT5 account was reconnected.' });
  } catch (error) {
    if (error instanceof MetaApiRequestError) return res.status(error.status).json({ error: error.message });
    return res.status(502).json({ error: 'The MT5 account could not be reconnected.' });
  }
});

app.post('/api/customer/legacy/mt5/accounts/:recordId/disconnect', requireCustomer, async (req, res) => {
  const account = getOwnedMt5Account(req.customer.id, req.params.recordId);
  if (!account || !account.metaapi_account_id) return res.status(404).json({ error: 'Connected MT5 account not found.' });
  try {
    await getMetaApiClient().undeployAccount(account.metaapi_account_id);
    dbRun(`UPDATE mt5_accounts SET connection_status = 'disconnected', account_state = 'UNDEPLOYED',
      auto_trading_enabled = 0, updated_at = CURRENT_TIMESTAMP WHERE id = ?`, [account.id]);
    persistDatabase();
    return res.json({ ok: true, status: 'disconnected', message: 'The MT5 account was disconnected and automated trading was disabled.' });
  } catch (error) {
    if (error instanceof MetaApiRequestError) return res.status(error.status).json({ error: error.message });
    return res.status(502).json({ error: 'The MT5 account could not be disconnected.' });
  }
});

app.get('/api/customer/legacy/mt5/accounts/:recordId/snapshot', requireCustomer, async (req, res) => {
  const account = getOwnedMt5Account(req.customer.id, req.params.recordId);
  if (!account || !account.metaapi_account_id) return res.status(404).json({ error: 'Connected MT5 account not found.' });
  if (!account.region) {
    try {
      const provisioning = await getMetaApiClient().readAccount(account.metaapi_account_id);
      if (provisioning.data?.region) {
        dbRun('UPDATE mt5_accounts SET region = ?, account_state = ?, connection_status = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?',
          [provisioning.data.region, provisioning.data.state || null, provisioning.data.connectionStatus === 'CONNECTED' ? 'connected' : 'disconnected', account.id]);
        account.region = provisioning.data.region;
        persistDatabase();
      }
    } catch (error) {
      if (error instanceof MetaApiRequestError) return res.status(error.status).json({ error: error.message });
    }
  }
  if (!account.region) return res.status(409).json({ error: 'MetaApi has not assigned a trading region yet. Recheck the account later.' });

  try {
    const client = getMetaApiClient();
    const [information, positions, orders] = await Promise.all([
      client.readAccountInformation(account.metaapi_account_id, account.region),
      client.readPositions(account.metaapi_account_id, account.region),
      client.readOrders(account.metaapi_account_id, account.region),
    ]);
    return res.json({
      broker: information.data,
      positions: positions.data || [],
      openOrders: orders.data || [],
      account: {
        id: account.id,
        brokerName: account.broker_name,
        login: account.login,
        server: account.server,
        mode: account.expected_mode,
      },
    });
  } catch (error) {
    if (error instanceof MetaApiRequestError) return res.status(error.status).json({ error: error.message });
    return res.status(502).json({ error: 'The broker account state could not be loaded.' });
  }
});

app.get('/api/customer/legacy/mt5/accounts/:recordId/history', requireCustomer, async (req, res) => {
  const account = getOwnedMt5Account(req.customer.id, req.params.recordId);
  if (!account || !account.metaapi_account_id || !account.region) return res.status(404).json({ error: 'Connected MT5 account not found.' });
  const end = new Date();
  const start = new Date(end.getTime() - 30 * 86400000);
  try {
    const result = await getMetaApiClient().readDeals(account.metaapi_account_id, account.region, start.toISOString(), end.toISOString(), 1000);
    return res.json({ history: result.data || [] });
  } catch (error) {
    if (error instanceof MetaApiRequestError) return res.status(error.status).json({ error: error.message });
    return res.status(502).json({ error: 'Trading history could not be loaded.' });
  }
});

app.get('/api/customer/trading/subscriptions', requireCustomer, (req, res) => {
  res.json({
    packages: Object.entries(AI_TRADING_PLANS).map(([id, plan]) => ({ id, ...plan })),
    active: getActiveTradingSubscription(req.customer.id)
      ? (() => {
          const subscription = getActiveTradingSubscription(req.customer.id);
          return {
            id: subscription.id,
            planId: subscription.plan_id,
            plan: AI_TRADING_PLANS[subscription.plan_id],
            startedAt: subscription.started_at,
            expiresAt: subscription.expires_at,
          };
        })()
      : null,
  });
});

app.post('/api/customer/trading/subscriptions/purchase', requireCustomer, (req, res) => {
  const planId = String(req.body?.planId || '').trim();
  const plan = AI_TRADING_PLANS[planId];
  if (!plan) return res.status(400).json({ error: 'Choose a valid AI trading package.' });
  const account = dbGet('SELECT * FROM accounts WHERE customer_id = ?', [req.customer.id]);
  if (!account || account.status !== 'active') return res.status(403).json({ error: 'Your wallet is not active.' });
  if (getActiveTradingSubscription(req.customer.id)) {
    return res.status(409).json({ error: 'An AI trading subscription is already active. Renew manually after it expires.' });
  }
  if (Number(account.balance) < plan.price) {
    return res.status(400).json({ error: `Your wallet balance is too low. The ${plan.name} package costs ₦${plan.price.toLocaleString()}.` });
  }

  const startedAt = new Date().toISOString();
  const expiresAt = getSubscriptionExpiry(plan, startedAt);
  const updatedBalance = Number(account.balance) - plan.price;
  const reference = generateReference('AIT');
  const subscriptionId = crypto.randomUUID();
  dbTx(() => {
    dbRun('UPDATE accounts SET balance = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?', [updatedBalance, account.id]);
    dbRun(`INSERT INTO ai_trading_subscriptions
      (id, customer_id, plan_id, price, started_at, expires_at)
      VALUES (?, ?, ?, ?, ?, ?)`,
    [subscriptionId, req.customer.id, planId, plan.price, startedAt, expiresAt]);
    dbRun(`INSERT INTO ledger_entries
      (id, customer_id, account_id, entry_type, direction, amount, balance_after,
       transaction_reference, reference, metadata)
      VALUES (?, ?, ?, 'ai_trading_subscription', 'out', ?, ?, ?, ?, ?)`,
    [crypto.randomUUID(), req.customer.id, account.id, plan.price, updatedBalance, reference,
      'APEX_AI_TRADING_PURCHASE', JSON.stringify({ subscriptionId, planId, startedAt, expiresAt })]);
    createNotification(req.customer.id, `${plan.name} activated`, `${plan.name} is active until ${new Date(expiresAt).toLocaleString()} with no automatic renewal.`, 'success');
    createAuditLog('ai_trading_subscription.purchased', 'customer', req.customer.id, { planId, price: plan.price, expiresAt, reference });
  });
  persistDatabase();
  res.status(201).json({
    ok: true,
    balance: updatedBalance,
    subscription: { id: subscriptionId, planId, plan, startedAt, expiresAt },
  });
});

app.patch('/api/customer/mt5/accounts/:recordId/trading-controls', requireCustomer, (req, res) => {
  const account = getOwnedMt5Account(req.customer.id, req.params.recordId);
  if (!account) return res.status(404).json({ error: 'MT5 account not found.' });
  const { autoTradingEnabled, maxVolume, dailyLossLimit, maxOpenPositions } = req.body || {};
  const numericVolume = Number(maxVolume);
  const numericDailyLoss = Number(dailyLossLimit);
  const numericPositions = Number(maxOpenPositions);
  if (!Number.isFinite(numericVolume) || numericVolume <= 0 || numericVolume > 100
    || !Number.isFinite(numericDailyLoss) || numericDailyLoss <= 0
    || !Number.isInteger(numericPositions) || numericPositions < 1 || numericPositions > 10) {
    return res.status(400).json({ error: 'Set a valid maximum volume, daily loss limit, and 1–10 maximum open positions.' });
  }
  if (autoTradingEnabled === true) {
    const subscription = getActiveTradingSubscription(req.customer.id);
    if (!subscription) return res.status(403).json({ error: 'An active AI trading subscription is required for automated trading.' });
  }
  dbRun(`UPDATE mt5_accounts SET
      auto_trading_enabled = ?, max_volume = ?, daily_loss_limit = ?, max_open_positions = ?, updated_at = CURRENT_TIMESTAMP
    WHERE id = ?`,
  [autoTradingEnabled === true ? 1 : 0, numericVolume, numericDailyLoss, numericPositions, account.id]);
  createAuditLog('mt5_trading_controls.updated', 'customer', req.customer.id, {
    mt5RecordId: account.id,
    autoTradingEnabled: autoTradingEnabled === true,
    maxVolume: numericVolume,
    dailyLossLimit: numericDailyLoss,
    maxOpenPositions: numericPositions,
  });
  persistDatabase();
  res.json({
    ok: true,
    autoTradingEnabled: autoTradingEnabled === true,
    maxVolume: numericVolume,
    dailyLossLimit: numericDailyLoss,
    maxOpenPositions: numericPositions,
  });
});

app.post('/api/customer/mt5/accounts/:recordId/trade', requireCustomer, async (req, res) => {
  const account = getOwnedMt5Account(req.customer.id, req.params.recordId);
  if (!account || !account.metaapi_account_id || !account.region) {
    return res.status(404).json({ error: 'A connected MT5 account with a confirmed region is required.' });
  }
  if (req.body?.approved !== true) {
    return res.status(400).json({ error: 'Explicit manual approval is required before a broker trade is submitted.' });
  }
  const subscription = getActiveTradingSubscription(req.customer.id);
  if (!subscription) return res.status(403).json({ error: 'An active AI trading subscription is required.' });
  const plan = AI_TRADING_PLANS[subscription.plan_id];
  const order = validateTradeOrder(req.body || {}, plan);
  if (order.error) return res.status(400).json({ error: order.error });
  if (account.max_volume !== null && order.volume > Number(account.max_volume)) {
    return res.status(400).json({ error: 'Trade volume exceeds your configured maximum.' });
  }

  const today = new Date();
  const dayStart = new Date(today.getFullYear(), today.getMonth(), today.getDate()).toISOString();
  const brokerSuccessCount = dbGet(`SELECT COUNT(*) AS count FROM trading_execution_requests
    WHERE customer_id = ? AND created_at >= ? AND state = 'broker_confirmed'`, [req.customer.id, dayStart]).count;
  if (Number(brokerSuccessCount) >= plan.dailyLimit) {
    return res.status(429).json({ error: `${plan.name} allows ${plan.dailyLimit} executed trades per day.` });
  }

  const clientId = `APEX-${crypto.randomUUID()}`;
  const requestId = crypto.randomUUID();
  try {
    const brokerResult = await getMetaApiClient().placeMarketOrder(account.metaapi_account_id, account.region, {
      actionType: order.action === 'BUY' ? 'ORDER_TYPE_BUY' : 'ORDER_TYPE_SELL',
      symbol: order.symbol,
      volume: order.volume,
      stopLoss: order.stopLoss,
      takeProfit: order.takeProfit,
      stopLossUnits: 'ABSOLUTE_PRICE',
      takeProfitUnits: 'ABSOLUTE_PRICE',
      comment: 'Apex AI manual approved',
      clientId,
      magic: 0,
    });
    const brokerConfirmed = brokerResult.data?.numericCode === 10009
      || brokerResult.data?.stringCode === 'TRADE_RETCODE_DONE';
    dbRun(`INSERT INTO trading_execution_requests
      (id, customer_id, mt5_account_id, subscription_id, client_id, symbol, action, volume,
       stop_loss, take_profit, state, broker_order_id, broker_message)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    [requestId, req.customer.id, account.id, subscription.id, clientId, order.symbol, order.action,
      order.volume, order.stopLoss, order.takeProfit, brokerConfirmed ? 'broker_confirmed' : 'broker_rejected',
      brokerResult.data?.orderId || brokerResult.data?.positionId || null,
      brokerResult.data?.message || 'Broker response received']);
    persistDatabase();
    if (!brokerConfirmed) {
      return res.status(409).json({
        ok: false,
        brokerConfirmed: false,
        state: 'broker_rejected',
        message: brokerResult.data?.message || 'The broker rejected the trade.',
      });
    }
    createAuditLog('mt5_trade.broker_confirmed', 'customer', req.customer.id, {
      mt5RecordId: account.id,
      symbol: order.symbol,
      action: order.action,
      volume: order.volume,
      brokerOrderId: brokerResult.data?.orderId || brokerResult.data?.positionId || null,
    });
    persistDatabase();
    return res.json({
      ok: true,
      brokerConfirmed: true,
      state: 'broker_confirmed',
      brokerOrderId: brokerResult.data?.orderId || brokerResult.data?.positionId || null,
      brokerMessage: brokerResult.data?.message || 'Trade executed',
    });
  } catch (error) {
    if (error instanceof MetaApiRequestError) return res.status(error.status).json({ error: error.message });
    return res.status(502).json({ error: 'The broker trade result could not be confirmed.' });
  }
});

app.get('/api/customer/legacy/loans', requireCustomer, (req, res) => {
  res.json(getCustomerLoanOverview(req.customer.id));
});

app.post('/api/customer/legacy/loans/apply', requireCustomer, aiLimiter, async (req, res) => {
  const payload = req.body?.application;
  const consent = req.body?.consent;
  const nextOfKinConsent = req.body?.nextOfKinConsent;
  if (consent !== true || nextOfKinConsent !== true) {
    return res.status(400).json({ error: 'Your consent and consent for next-of-kin information are required.' });
  }
  if (!payload || typeof payload !== 'object') return res.status(400).json({ error: 'Complete the loan application form.' });

  const requiredFields = [
    'fullName', 'dateOfBirth', 'phoneNumber', 'residentialAddress', 'occupation',
    'employerName', 'monthlyIncome', 'monthlyExpenses', 'existingDebts',
    'loanPurpose', 'requestedAmount', 'expectedRepaymentDate', 'bankName',
    'bankAccountNumber', 'previousBorrowing', 'previousRepaymentHistory',
    'emergencyContactName', 'emergencyContactPhone', 'nextOfKinFullName',
    'nextOfKinRelationship', 'nextOfKinPhone', 'nextOfKinAddress',
    'customerDeclaration',
  ];
  const missing = requiredFields.filter((field) => {
    const value = payload[field];
    return value === undefined || value === null || String(value).trim() === '';
  });
  if (missing.length) return res.status(400).json({ error: `Complete the required application fields: ${missing.join(', ')}.` });

  const documents = Array.isArray(req.body?.documents) ? req.body.documents : [];
  if (!documents.length || documents.length > MAX_LOAN_DOCUMENTS) {
    return res.status(400).json({ error: 'Attach 1–4 required supporting documents.' });
  }
  const requiredDocumentTypes = ['identity', 'proof_of_address', 'income_evidence'];
  const documentTypes = new Set();
  const decodedDocuments = [];
  for (const item of documents) {
    const type = String(item?.type || '').trim();
    if (!requiredDocumentTypes.includes(type)) return res.status(400).json({ error: 'Use identity, proof_of_address, or income_evidence document types.' });
    if (documentTypes.has(type)) continue;
    const decoded = decodeLoanDocument(item);
    if (!decoded) return res.status(400).json({ error: 'Loan documents must be PNG, JPEG, or PDF files no larger than 1.5 MB.' });
    documentTypes.add(type);
    decodedDocuments.push({
      id: crypto.randomUUID(),
      type,
      originalName: String(item.originalName || '').slice(0, 180),
      mimeType: decoded.mimeType,
      verificationStatus: 'pending',
      decoded,
    });
  }
  const missingDocuments = requiredDocumentTypes.filter((type) => !documentTypes.has(type));
  if (missingDocuments.length) return res.status(400).json({ error: `Missing required documents: ${missingDocuments.join(', ')}.` });

  const eligibility = getLoanEligibilityForCustomer(req.customer.id, req.customer);
  const terms = getLoanTermsForCustomer(req.customer.id);
  if (!eligibility.minimumPeriodMet) {
    return res.status(403).json({
      error: `Apex Loans requires at least ${MIN_BANKING_DAYS} banking days. Your account is eligible after the required period.`,
      eligibility,
    });
  }
  if (!eligibility.accountActive) {
    return res.status(403).json({ error: 'The customer account must be active for a loan application.' });
  }

  let loanKey;
  let encryptedApplication;
  try {
    loanKey = getLoanEncryptionKey();
    encryptedApplication = encryptJson({ ...payload, consent: true, nextOfKinConsent: true }, loanKey);
  } catch (error) {
    return res.status(503).json({ error: error.message });
  }

  const applicationId = crypto.randomUUID();
  const eligibilityJson = JSON.stringify({
    bankingDays: eligibility.bankingDays,
    minimumPeriodMet: eligibility.minimumPeriodMet,
    accountActive: eligibility.accountActive,
    transactionCount: eligibility.transactionCount,
    successfulRepayments: eligibility.successfulRepayments,
  });
  const documentsJson = JSON.stringify(decodedDocuments.map(({ decoded, ...metadata }) => metadata));

  let aiRecommendation = 'MORE INFORMATION REQUIRED';
  let aiReason = 'Automated assessment could not confirm the application.';
  let aiMissing = ['Supporting documents require authorised review'];
  if (Boolean((process.env.GROQ_API_KEY || '').trim())) {
    try {
      const aiPayload = {
        eligibility,
        successfulRepayments: eligibility.successfulRepayments,
        monthlyIncomeBand: Number(payload.monthlyIncome) >= 100000 ? 'high' : Number(payload.monthlyIncome) >= 50000 ? 'medium' : 'low',
        monthlyExpensesBand: Number(payload.monthlyExpenses) >= 100000 ? 'high' : Number(payload.monthlyExpenses) >= 50000 ? 'medium' : 'low',
        existingDebtBand: Number(payload.existingDebts) >= 50000 ? 'high' : Number(payload.existingDebts) >= 10000 ? 'medium' : 'low',
        requestedAmount: terms.principal,
        repaymentAmount: terms.repaymentAmount,
        repaymentDays: terms.repaymentDays,
        previousBorrowing: String(payload.previousBorrowing || '').slice(0, 120),
        previousRepaymentHistory: String(payload.previousRepaymentHistory || '').slice(0, 120),
        documentStatus: decodedDocuments.map((document) => ({ type: document.type, status: 'pending_verification' })),
        minimumBankingDays: MIN_BANKING_DAYS,
      };
      const answer = await createGroqResponse([
        {
          role: 'system',
          content: [{
            type: 'input_text',
            text: 'You assess a loan application. Never receive names, addresses, phone numbers, bank details, identity numbers, or next-of-kin details. The 60-day minimum and mandatory document gates have already been enforced; never override them. Return exactly one of APPROVED, REJECTED, or MORE INFORMATION REQUIRED, followed by a short reason and missing information. Do not authorise disbursement.',
          }],
        },
        { role: 'user', content: [{ type: 'input_text', text: JSON.stringify(aiPayload) }] },
      ]);
      const normalized = String(answer).trim();
      if (/^APPROVED\b/i.test(normalized)) aiRecommendation = 'APPROVED';
      else if (/^REJECTED\b/i.test(normalized)) aiRecommendation = 'REJECTED';
      else aiRecommendation = 'MORE INFORMATION REQUIRED';
      aiReason = normalized.slice(0, 1000);
      aiMissing = aiRecommendation === 'MORE INFORMATION REQUIRED'
        ? ['The AI assessment requested additional review information']
        : [];
    } catch (error) {
      aiReason = 'Automated assessment unavailable; authorised administrator review is required.';
      aiMissing = ['Automated assessment unavailable'];
    }
  }

  dbTx(() => {
    dbRun(`INSERT INTO loan_applications
      (id, customer_id, encrypted_payload, documents_json, eligibility_json, terms_json,
       status, ai_recommendation, ai_reason, ai_missing_information, assessment_source,
       customer_terms_accepted_at)
      VALUES (?, ?, ?, ?, ?, ?, 'pending_admin_decision', ?, ?, ?, ?, CURRENT_TIMESTAMP)`,
    [applicationId, req.customer.id, encryptedApplication, documentsJson, eligibilityJson,
      JSON.stringify(terms), aiRecommendation, aiReason, JSON.stringify(aiMissing),
      Boolean((process.env.GROQ_API_KEY || '').trim()) ? 'groq_deidentified' : 'hard_gates_only']);
    for (const document of decodedDocuments) {
      const encryptedDocument = encryptBytes(document.decoded.bytes, loanKey).toString('base64');
      dbRun(`INSERT INTO loan_documents
        (id, application_id, customer_id, document_type, original_name, mime_type,
         encrypted_payload, verification_status)
        VALUES (?, ?, ?, ?, ?, ?, ?, 'pending')`,
      [document.id, applicationId, req.customer.id, document.type, document.originalName,
        document.mimeType, encryptedDocument]);
    }
    createNotification(req.customer.id, 'Loan application submitted', 'Your application is awaiting the required Apex administrator decision. No loan has been disbursed.', 'info');
    createAuditLog('loan_application.submitted', 'customer', req.customer.id, {
      applicationId,
      terms,
      documentTypes: Array.from(documentTypes),
      aiRecommendation,
    });
  });
  persistDatabase();
  res.status(201).json({
    ok: true,
    applicationId,
    status: 'pending_admin_decision',
    aiRecommendation,
    aiReason,
    terms,
    eligibility,
  });
});

app.post('/api/customer/legacy/loans/:loanId/repay', requireCustomer, (req, res) => {
  const loan = dbGet('SELECT * FROM loans WHERE id = ? AND customer_id = ?', [req.params.loanId, req.customer.id]);
  if (!loan) return res.status(404).json({ error: 'Loan not found.' });
  if (loan.status !== 'active') return res.status(409).json({ error: 'This loan is not active.' });
  const amount = Number(req.body?.amount);
  const idempotencyKey = String(req.body?.idempotencyKey || '').trim();
  if (!Number.isSafeInteger(amount) || amount <= 0) return res.status(400).json({ error: 'Enter a valid whole-naira repayment amount.' });
  if (!idempotencyKey || idempotencyKey.length > 100) return res.status(400).json({ error: 'A repayment idempotency key is required.' });
  const prior = dbGet('SELECT id FROM loan_repayments WHERE idempotency_key = ?', [idempotencyKey]);
  if (prior) return res.status(200).json({ ok: true, duplicate: true, loanId: loan.id });
  const account = dbGet('SELECT * FROM accounts WHERE customer_id = ?', [req.customer.id]);
  if (!account || account.status !== 'active') return res.status(403).json({ error: 'Your wallet is not active.' });
  const outstanding = Number(loan.repayment_amount) - Number(loan.amount_repaid);
  const payment = Math.min(amount, outstanding);
  if (payment > Number(account.balance)) return res.status(400).json({ error: 'Your wallet balance is too low for this repayment.' });

  const updatedBalance = Number(account.balance) - payment;
  const totalRepaid = Number(loan.amount_repaid) + payment;
  const isPaid = totalRepaid >= Number(loan.repayment_amount);
  const reference = generateReference('LOAN');
  dbTx(() => {
    dbRun('UPDATE accounts SET balance = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?', [updatedBalance, account.id]);
    dbRun('INSERT INTO loan_repayments (id, customer_id, loan_id, amount, idempotency_key) VALUES (?, ?, ?, ?, ?)',
      [crypto.randomUUID(), req.customer.id, loan.id, payment, idempotencyKey]);
    dbRun(`UPDATE loans SET amount_repaid = ?, status = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?`,
      [totalRepaid, isPaid ? 'paid' : 'active', loan.id]);
    dbRun(`INSERT INTO ledger_entries
      (id, customer_id, account_id, entry_type, direction, amount, balance_after,
       transaction_reference, reference, metadata)
      VALUES (?, ?, ?, 'loan_repayment', 'out', ?, ?, ?, ?, ?)`,
    [crypto.randomUUID(), req.customer.id, account.id, payment, updatedBalance, reference, 'APEX_LOAN_REPAYMENT',
      JSON.stringify({ loanId: loan.id, outstandingBefore: outstanding })]);
    createNotification(req.customer.id, isPaid ? 'Loan repaid' : 'Loan repayment received', isPaid
      ? 'Your loan repayment is complete and the loan is marked paid.'
      : `₦${payment.toLocaleString()} was applied to your loan.`, 'success');
  });
  persistDatabase();
  res.json({ ok: true, loanId: loan.id, amountPaid: payment, amountRepaid: totalRepaid, status: isPaid ? 'paid' : 'active', balance: updatedBalance });
});

app.put('/api/customer/withdrawal-pin', requireCustomer, (req, res) => {
  const { currentPassword, newPin, confirmPin } = req.body || {};
  if (!verifyPassword(String(currentPassword || ''), req.customer.password_hash)) {
    return res.status(401).json({ error: 'Your current account password is incorrect.' });
  }
  if (!/^\d{4}$/.test(String(newPin || ''))) {
    return res.status(400).json({ error: 'Choose a four-digit withdrawal PIN.' });
  }
  if (newPin !== confirmPin) return res.status(400).json({ error: 'The withdrawal PINs do not match.' });

  dbRun('UPDATE customers SET withdrawal_pin_hash = ?, withdrawal_pin_failed_attempts = 0, withdrawal_pin_locked_until = NULL, updated_at = CURRENT_TIMESTAMP WHERE id = ?', [hashWithdrawalPin(String(newPin)), req.customer.id]);
  createAuditLog('withdrawal_pin.created_or_changed', 'customer', req.customer.id, {});
  persistDatabase();
  res.json({ ok: true, withdrawalPinSet: true, message: 'Your four-digit withdrawal PIN has been saved.' });
});

app.post('/api/customer/investments/estimate', requireCustomer, (req, res) => {
  if (!validateTransferCustomer(req.customer, res)) return;
  const { amount: rawAmount, plan } = req.body || {};
  const amount = Number(rawAmount);
  if (!Number.isSafeInteger(amount) || amount < 2000 || amount > 5000000) {
    return res.status(400).json({ error: 'Enter a whole-naira estimate between ₦2,000 and ₦5,000,000.' });
  }
  if (!Object.prototype.hasOwnProperty.call(INVESTMENT_PLANS, plan)) {
    return res.status(400).json({ error: 'Choose a listed estimate plan.' });
  }

  const estimate = estimateInvestment(amount, plan);
  const maturityDate = new Date(Date.now() + estimate.termDays * 24 * 60 * 60 * 1000);
  res.json({
    ...estimate,
    plan: INVESTMENT_PLANS[plan].name,
    maturityDate: maturityDate.toISOString(),
    disclosure: 'Projected figures use the selected plan rate and term. This calculator does not debit your wallet or create an investment transaction.',
  });
});

app.post('/api/customer/scanner-subscription/purchase', requireCustomer, (req, res) => {
  const account = dbGet('SELECT * FROM accounts WHERE customer_id = ?', [req.customer.id]);
  if (!account || account.status !== 'active') {
    return res.status(403).json({ error: 'Your wallet is not active.' });
  }

  const currentSubscription = dbGet('SELECT purchased_at, expires_at FROM scanner_subscriptions WHERE customer_id = ?', [req.customer.id]);
  if (currentSubscription && isScannerSubscriptionActive(currentSubscription.expires_at)) {
    return res.status(409).json({
      error: 'Your Apex AI scanner access is already active.',
      expiresAt: currentSubscription.expires_at,
    });
  }
  if (Number(account.balance) < SCANNER_WEEKLY_PRICE) {
    return res.status(400).json({ error: 'Your wallet balance is too low. Add at least ₦2,000 to purchase weekly scanner access.' });
  }

  const purchasedAt = new Date().toISOString();
  const expiresAt = getScannerAccessExpiry(Date.parse(purchasedAt));
  const updatedBalance = Number(account.balance) - SCANNER_WEEKLY_PRICE;
  const reference = generateReference('AIS');
  dbTx(() => {
    dbRun('UPDATE accounts SET balance = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?', [updatedBalance, account.id]);
    if (currentSubscription) {
      dbRun('UPDATE scanner_subscriptions SET purchased_at = ?, expires_at = ?, updated_at = CURRENT_TIMESTAMP WHERE customer_id = ?', [purchasedAt, expiresAt, req.customer.id]);
    } else {
      dbRun('INSERT INTO scanner_subscriptions (customer_id, purchased_at, expires_at) VALUES (?, ?, ?)', [req.customer.id, purchasedAt, expiresAt]);
    }
    dbRun('INSERT INTO ledger_entries (id, customer_id, account_id, entry_type, direction, amount, balance_after, transaction_reference, reference, metadata) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)', [
      crypto.randomUUID(),
      req.customer.id,
      account.id,
      'scanner_subscription',
      'out',
      SCANNER_WEEKLY_PRICE,
      updatedBalance,
      reference,
      'APEX_AI_SCANNER_WEEKLY',
      JSON.stringify({ purchasedAt, expiresAt }),
    ]);
    createNotification(req.customer.id, 'Apex AI scanner access active', `₦${SCANNER_WEEKLY_PRICE.toLocaleString()} was deducted from your wallet. Scanner access is active until ${new Date(expiresAt).toLocaleString()}.`, 'success');
    createAuditLog('scanner_subscription.purchased', 'customer', req.customer.id, {
      amount: SCANNER_WEEKLY_PRICE,
      purchasedAt,
      expiresAt,
      reference,
    });
  });
  persistDatabase();
  res.status(201).json({
    ok: true,
    balance: updatedBalance,
    subscription: getScannerSubscription(req.customer.id),
    message: 'Weekly Apex AI Forex & Crypto scanner access is active for 7 days.',
  });
});

app.post('/api/customer/deposit', requireCustomer, (req, res) => {
  const { amount, bankName, method, paymentReference, receiptScreenshot } = req.body || {};
  const numericAmount = Number(amount);
  if (!Number.isSafeInteger(numericAmount) || numericAmount <= 0) {
    return res.status(400).json({ error: 'A valid whole-naira deposit amount is required.' });
  }
  const reference = String(paymentReference || '').trim();
  if (!reference || reference.length > 100) {
    return res.status(400).json({ error: 'Enter a transfer reference of no more than 100 characters.' });
  }
  let receipt = null;
  if (receiptScreenshot !== undefined && receiptScreenshot !== null) {
    receipt = decodeDepositReceipt(receiptScreenshot);
    if (!receipt) {
      return res.status(400).json({ error: 'Upload a valid PNG or JPEG payment screenshot no larger than 1.5 MB.' });
    }
  }

  const customer = req.customer;
  const account = dbGet('SELECT * FROM accounts WHERE customer_id = ?', [customer.id]);
  if (!account || account.status !== 'active') {
    return res.status(403).json({ error: 'Your wallet is not active.' });
  }

  const depositId = crypto.randomUUID();
  let receiptFileName = null;
  if (receipt) {
    receiptFileName = `${depositId}.${receipt.extension}`;
    try {
      fs.mkdirSync(depositReceiptDir, { recursive: true });
      fs.writeFileSync(path.join(depositReceiptDir, receiptFileName), receipt.bytes, { flag: 'wx', mode: 0o600 });
    } catch (error) {
      console.error('Deposit screenshot storage failed:', error.message);
      return res.status(500).json({ error: 'The payment screenshot could not be saved. Please try again.' });
    }
  }
  try {
    dbTx(() => {
      dbRun('INSERT INTO deposits (id, customer_id, account_id, amount, payment_reference, bank_name, method, status, receipt_url, notification_message) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)', [depositId, customer.id, account.id, numericAmount, reference, String(bankName || 'Bank transfer').trim().slice(0, 100), method || 'bank', 'pending_review', receiptFileName, 'Your deposit request has been received and is being processed.']);
      createNotification(customer.id, 'Deposit received', 'Your deposit request has been received and is being processed.', 'info');
      createAuditLog('deposit.submitted', 'customer', customer.id, { amount: numericAmount, reference, screenshotAttached: Boolean(receiptFileName) });
    });
  } catch (error) {
    if (receiptFileName) {
      try {
        fs.unlinkSync(path.join(depositReceiptDir, receiptFileName));
      } catch (cleanupError) {
        console.error('Could not remove an unlinked deposit screenshot:', cleanupError.message);
      }
    }
    if (String(error.message).includes('UNIQUE constraint failed: deposits.payment_reference')) {
      return res.status(409).json({ error: 'A deposit with the same transfer reference already exists.' });
    }
    console.error('Deposit request could not be saved:', error.message);
    return res.status(500).json({ error: 'The deposit request could not be saved. Please try again.' });
  }
  persistDatabase();
  res.status(201).json({ message: 'Your deposit request has been received and is being processed.', reference, status: 'pending_review', screenshotAttached: Boolean(receiptFileName) });
});

app.post('/api/customer/airtime', requireCustomer, (req, res) => {
  const { network, phoneNumber, amount } = req.body || {};
  const clientKey = String((req.body || {}).idempotencyKey || '').trim() || crypto.randomUUID();
  if (!/^[A-Za-z0-9._:-]{8,128}$/.test(clientKey)) {
    return res.status(400).json({ error: 'Invalid airtime request key.' });
  }
  const idempotencyKey = `${req.customer.id}:${clientKey}`;
  const numericAmount = Number(amount);
  const networks = ['MTN', 'Airtel', 'Glo', '9mobile'];
  const normalizedPhone = String(phoneNumber || '').trim();
  if (!networks.includes(network) || !/^\+?[0-9]{10,14}$/.test(normalizedPhone)) {
    return res.status(400).json({ error: 'Choose a supported network and enter a valid phone number.' });
  }
  if (!Number.isSafeInteger(numericAmount) || numericAmount < 50) {
    return res.status(400).json({ error: 'Enter a whole-naira airtime amount of at least ₦50.' });
  }
  if (!validateTransferCustomer(req.customer, res)) return;
  const existing = dbGet('SELECT reference, status FROM airtime_requests WHERE idempotency_key = ? AND customer_id = ?', [idempotencyKey, req.customer.id]);
  if (existing) return res.json({ ok: true, duplicate: true, ...existing, message: 'This airtime request was already submitted.' });

  const account = dbGet('SELECT * FROM accounts WHERE customer_id = ?', [req.customer.id]);
  if (!account || account.status !== 'active') return res.status(403).json({ error: 'Your wallet is not active.' });
  if (Number(account.balance) < numericAmount) return res.status(400).json({ error: 'Insufficient balance for this airtime request.' });

  const requestId = crypto.randomUUID();
  const reference = generateReference('AIR');
  const updatedBalance = Number(account.balance) - numericAmount;
  dbTx(() => {
    dbRun('INSERT INTO airtime_requests (id, customer_id, account_id, network, phone_number, amount, reference, idempotency_key, status) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)', [requestId, req.customer.id, account.id, network, normalizedPhone, numericAmount, reference, idempotencyKey, 'pending_review']);
    dbRun('UPDATE accounts SET balance = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?', [updatedBalance, account.id]);
    dbRun('INSERT INTO ledger_entries (id, customer_id, account_id, entry_type, direction, amount, balance_after, transaction_reference, reference, metadata) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)', [crypto.randomUUID(), req.customer.id, account.id, 'airtime_hold', 'out', numericAmount, updatedBalance, `AIR-HOLD-${requestId}`, reference, JSON.stringify({ network, phoneNumber: normalizedPhone, status: 'pending_review' })]);
    createNotification(req.customer.id, 'Airtime request pending', `₦${numericAmount.toLocaleString()} is held while your ${network} airtime request is reviewed. Completion time is not guaranteed.`, 'warning');
    createAuditLog('airtime.submitted', 'customer', req.customer.id, { amount: numericAmount, network, phoneNumber: normalizedPhone, reference });
  });
  persistDatabase();
  res.status(201).json({ ok: true, reference, status: 'pending_review', message: 'Airtime request submitted. The amount is held until an administrator fulfills or rejects it.' });
});

app.get('/api/admin/dashboard', requireAdmin, (req, res) => {
  const customerCount = dbGet('SELECT COUNT(*) AS count FROM customers', {}).count;
  const depositsPending = dbGet('SELECT COUNT(*) AS count FROM deposits WHERE status = ?', ['pending_review']).count;
  const airtimePending = dbGet('SELECT COUNT(*) AS count FROM airtime_requests WHERE status = ?', ['pending_review']).count;
  const transfersPending = dbGet("SELECT COUNT(*) AS count FROM transfers WHERE direction = 'external' AND status = 'pending_review'", {}).count;
  const totalBalance = dbGet('SELECT COALESCE(SUM(balance),0) AS total FROM accounts', {}).total;
  const recentTransactions = dbAll(`SELECT l.*, c.full_name
    FROM ledger_entries l
    JOIN customers c ON c.id = l.customer_id
    ORDER BY l.created_at DESC
    LIMIT 15`);
  const pendingDeposits = dbAll(`SELECT d.*, c.full_name, a.account_number
    FROM deposits d
    JOIN customers c ON c.id = d.customer_id
    JOIN accounts a ON a.id = d.account_id
    WHERE d.status = 'pending_review'
    ORDER BY d.created_at DESC`);
  const pendingKyc = dbAll(`SELECT k.*, c.full_name, a.account_number
    FROM kyc_records k
    JOIN customers c ON c.id = k.customer_id
    LEFT JOIN accounts a ON a.customer_id = c.id
    WHERE k.status = 'pending'
    ORDER BY k.created_at DESC`);
  const pendingAirtime = dbAll(`SELECT r.*, c.full_name, a.account_number
    FROM airtime_requests r
    JOIN customers c ON c.id = r.customer_id
    JOIN accounts a ON a.id = r.account_id
    WHERE r.status = 'pending_review'
    ORDER BY r.created_at DESC`);
  const pendingExternalTransfers = dbAll(`SELECT t.id, t.amount, t.fee, t.reference, t.bank_name,
      t.bank_account_number, t.recipient_name, t.created_at,
      c.full_name AS sender_name, a.account_number AS sender_account_number,
      a.balance AS sender_balance
    FROM transfers t
    JOIN accounts a ON a.id = t.sender_account_id
    JOIN customers c ON c.id = a.customer_id
    WHERE t.direction = 'external' AND t.status = 'pending_review'
    ORDER BY t.created_at ASC
    LIMIT 100`);
  res.json({
    customerCount,
    totalBalance,
    depositsPending,
    airtimePending,
    transfersPending,
    recentTransactions,
    pendingDeposits,
    pendingKyc,
    pendingAirtime,
    pendingExternalTransfers,
  });
});

app.get('/api/admin/customers', requireAdmin, (req, res) => {
  const customers = dbAll(`SELECT c.id, c.full_name, c.email, c.phone, c.kyc_status,
      c.verified_name, c.status, c.created_at,
      a.account_number, a.balance, a.tier
    FROM customers c
    LEFT JOIN accounts a ON a.customer_id = c.id
    ORDER BY c.created_at DESC`);
  res.json(customers);
});

app.patch('/api/admin/customers/:customerId/status', requireAdmin, (req, res) => {
  const { status } = req.body || {};
  if (!['active', 'blocked'].includes(status)) {
    return res.status(400).json({ error: 'Customer status must be active or blocked.' });
  }
  const customer = dbGet('SELECT id, status FROM customers WHERE id = ?', [req.params.customerId]);
  if (!customer) return res.status(404).json({ error: 'Customer not found.' });
  if (customer.status === status) return res.json({ ok: true, customerId: customer.id, status });

  dbTx(() => {
    dbRun('UPDATE customers SET status = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?', [status, customer.id]);
    createAuditLog(`customer.${status === 'blocked' ? 'blocked' : 'unblocked'}`, 'admin', req.admin.id, {
      customerId: customer.id,
      actorUsername: req.admin.username,
    });
    createNotification(
      customer.id,
      status === 'blocked' ? 'Account access blocked' : 'Account access restored',
      status === 'blocked'
        ? 'Your account access has been blocked. Contact Apex Bank support for assistance.'
        : 'Your account access has been restored.',
      status === 'blocked' ? 'warning' : 'success',
    );
  });
  persistDatabase();
  res.json({ ok: true, customerId: customer.id, status });
});

app.get('/api/admin/deposits', requireAdmin, (req, res) => {
  const deposits = dbAll(`SELECT d.id, d.customer_id, d.amount, d.payment_reference,
      d.bank_name, d.method, d.status, d.created_at, d.updated_at,
      c.full_name, a.account_number
    FROM deposits d
    JOIN customers c ON c.id = d.customer_id
    LEFT JOIN accounts a ON a.id = d.account_id
    ORDER BY d.created_at DESC
    LIMIT 100`);
  res.json(deposits);
});

app.get('/api/admin/deposits/:depositId/receipt', requireAdmin, (req, res, next) => {
  const deposit = dbGet('SELECT receipt_url FROM deposits WHERE id = ?', [req.params.depositId]);
  if (!deposit || !/^[0-9a-f-]{36}\.(png|jpg)$/.test(String(deposit.receipt_url || ''))) {
    return res.status(404).json({ error: 'Payment screenshot not found.' });
  }
  const fileName = deposit.receipt_url;
  const filePath = path.join(depositReceiptDir, fileName);
  if (!fs.existsSync(filePath)) {
    return res.status(404).json({ error: 'Payment screenshot is no longer available.' });
  }
  res.set({
    'Cache-Control': 'private, no-store',
    'Content-Type': fileName.endsWith('.png') ? 'image/png' : 'image/jpeg',
    'Content-Disposition': 'inline; filename="payment-receipt"',
    'X-Content-Type-Options': 'nosniff',
  });
  res.sendFile(filePath, (error) => {
    if (error && !res.headersSent) next(error);
  });
});

app.get('/api/admin/transfers', requireAdmin, (req, res) => {
  const transfers = dbAll(`SELECT t.id, t.amount, t.fee, t.status, t.direction, t.reference,
      t.settlement_reference,
      t.bank_name, t.recipient_name, t.created_at,
      sender_customer.full_name AS sender_name,
      sender.account_number AS sender_account_number,
      COALESCE(recipient_customer.full_name, t.recipient_name) AS recipient_display_name,
      CASE WHEN t.direction = 'external'
        THEN '****' || substr(t.bank_account_number, -4)
        ELSE recipient.account_number
      END AS recipient_account_display
    FROM transfers t
    JOIN accounts sender ON sender.id = t.sender_account_id
    JOIN customers sender_customer ON sender_customer.id = sender.customer_id
    LEFT JOIN accounts recipient ON recipient.id = t.recipient_account_id
    LEFT JOIN customers recipient_customer ON recipient_customer.id = recipient.customer_id
    ORDER BY t.created_at DESC
    LIMIT 100`);
  res.json(transfers);
});

app.post('/api/admin/transfers/:transferId/complete', requireAdmin, (req, res) => {
  const transfer = dbGet('SELECT * FROM transfers WHERE id = ?', [req.params.transferId]);
  if (!transfer) return res.status(404).json({ error: 'Transfer request not found.' });
  if (transfer.direction !== 'external') {
    return res.status(409).json({ error: 'Only external bank transfers can be completed from this queue.' });
  }
  if (transfer.status !== 'pending_review') {
    return res.status(409).json({ error: 'Only pending external transfers can be completed.' });
  }

  const settlementReference = String((req.body || {}).settlementReference || '').trim();
  if (settlementReference.length < 3 || settlementReference.length > 100) {
    return res.status(400).json({ error: 'Enter the outgoing bank payment reference (3–100 characters).' });
  }

  const account = getAccountById(transfer.sender_account_id);
  if (!account) return res.status(404).json({ error: 'Customer wallet account not found.' });
  let updatedBalance;
  try {
    updatedBalance = calculateExternalTransferBalance(
      Number(account.balance),
      Number(transfer.amount),
      Number(transfer.fee),
    );
  } catch (error) {
    return res.status(409).json({ error: error.message });
  }

  const total = Number(transfer.amount) + Number(transfer.fee);
  dbTx(() => {
    dbRun('UPDATE accounts SET balance = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?', [updatedBalance, account.id]);
    dbRun('UPDATE transfers SET status = ?, settlement_reference = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ? AND status = ?', [
      'completed',
      settlementReference,
      transfer.id,
      'pending_review',
    ]);
    dbRun('INSERT INTO ledger_entries (id, customer_id, account_id, entry_type, direction, amount, balance_after, transaction_reference, reference, metadata) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)', [
      crypto.randomUUID(),
      account.customer_id,
      account.id,
      'external_transfer',
      'out',
      total,
      updatedBalance,
      `${transfer.reference}-OUT`,
      settlementReference,
      JSON.stringify({
        transferReference: transfer.reference,
        amount: Number(transfer.amount),
        fee: Number(transfer.fee),
        recipient: transfer.recipient_name,
        bank: transfer.bank_name,
        recipientAccountLastFour: String(transfer.bank_account_number || '').slice(-4),
        settlementReference,
      }),
    ]);
    createNotification(
      account.customer_id,
      'External transfer completed',
      `Your ₦${Number(transfer.amount).toLocaleString()} transfer to ${transfer.recipient_name} was sent. Bank reference: ${settlementReference}. ₦${total.toLocaleString()} including the fee was deducted from your wallet.`,
      'success',
    );
    createAuditLog('transfer.external.completed', 'admin', req.admin.id, {
      transferId: transfer.id,
      amount: Number(transfer.amount),
      fee: Number(transfer.fee),
      settlementReference,
      actorUsername: req.admin.username,
    });
  });
  persistDatabase();
  res.json({ ok: true, balance: updatedBalance, message: 'Transfer marked paid and the customer wallet has been debited.' });
});

app.post('/api/admin/transfers/:transferId/reject', requireAdmin, (req, res) => {
  const transfer = dbGet('SELECT * FROM transfers WHERE id = ?', [req.params.transferId]);
  if (!transfer) return res.status(404).json({ error: 'Transfer request not found.' });
  if (transfer.direction !== 'external') {
    return res.status(409).json({ error: 'Only external bank transfers can be rejected from this queue.' });
  }
  if (transfer.status !== 'pending_review') {
    return res.status(409).json({ error: 'Only pending external transfers can be rejected.' });
  }

  const account = getAccountById(transfer.sender_account_id);
  if (!account) return res.status(404).json({ error: 'Customer wallet account not found.' });
  const reason = String((req.body || {}).reason || '').trim().slice(0, 200)
    || 'The external transfer request could not be completed.';
  dbTx(() => {
    dbRun('UPDATE transfers SET status = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ? AND status = ?', [
      'rejected',
      transfer.id,
      'pending_review',
    ]);
    createNotification(
      account.customer_id,
      'External transfer not completed',
      `${reason} No amount was deducted from your wallet.`,
      'warning',
    );
    createAuditLog('transfer.external.rejected', 'admin', req.admin.id, {
      transferId: transfer.id,
      amount: Number(transfer.amount),
      fee: Number(transfer.fee),
      reason,
      actorUsername: req.admin.username,
    });
  });
  persistDatabase();
  res.json({ ok: true, message: 'Transfer request rejected. The customer wallet was not debited.' });
});

app.get('/api/admin/legacy/loans', requireAdmin, (req, res) => {
  const applications = dbAll(`SELECT l.*, c.full_name, c.phone, c.created_at AS customer_registered_at,
      a.account_number, a.balance
    FROM loan_applications l
    JOIN customers c ON c.id = l.customer_id
    LEFT JOIN accounts a ON a.customer_id = c.id
    ORDER BY l.created_at DESC`);
  const loans = dbAll(`SELECT l.*, c.full_name, a.account_number
    FROM loans l
    JOIN customers c ON c.id = l.customer_id
    LEFT JOIN accounts a ON a.customer_id = c.id
    ORDER BY l.created_at DESC`);
  const result = applications.map((application) => {
    let payload = null;
    try {
      payload = decryptJson(application.encrypted_payload, getLoanEncryptionKey());
    } catch (error) {
      payload = { decryptionError: 'Encrypted application could not be opened.' };
    }
    const documents = dbAll(`SELECT id, document_type, original_name, mime_type, verification_status, created_at
      FROM loan_documents WHERE application_id = ?`, [application.id]);
    return {
      id: application.id,
      customerId: application.customer_id,
      fullName: application.full_name,
      phone: application.phone,
      accountNumber: application.account_number,
      balance: application.balance,
      status: application.status,
      aiRecommendation: application.ai_recommendation,
      aiReason: application.ai_reason,
      aiMissingInformation: JSON.parse(application.ai_missing_information || '[]'),
      eligibility: JSON.parse(application.eligibility_json || '{}'),
      terms: JSON.parse(application.terms_json || '{}'),
      adminDecision: application.admin_decision,
      adminReason: application.admin_reason,
      customerTermsAcceptedAt: application.customer_terms_accepted_at,
      createdAt: application.created_at,
      application: payload,
      documents,
    };
  });
  res.json({ applications: result, loans });
});

app.patch('/api/admin/legacy/loans/documents/:documentId', requireAdmin, (req, res) => {
  const status = String(req.body?.status || '').trim();
  if (!['pending', 'verified', 'rejected'].includes(status)) {
    return res.status(400).json({ error: 'Document status must be pending, verified, or rejected.' });
  }
  const document = dbGet('SELECT * FROM loan_documents WHERE id = ?', [req.params.documentId]);
  if (!document) return res.status(404).json({ error: 'Loan document not found.' });
  dbRun('UPDATE loan_documents SET verification_status = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?', [status, document.id]);
  const application = dbGet('SELECT * FROM loan_applications WHERE id = ?', [document.application_id]);
  if (application) {
    const documents = dbAll('SELECT document_type AS type, verification_status AS verificationStatus FROM loan_documents WHERE application_id = ?', [application.id]);
    const documentsJson = JSON.stringify(documents.map((item) => ({ type: item.type, verificationStatus: item.verificationStatus })));
    dbRun('UPDATE loan_applications SET documents_json = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?', [documentsJson, application.id]);
  }
  createAuditLog('loan_document.status_changed', 'admin', req.admin.id, { documentId: document.id, status });
  persistDatabase();
  res.json({ ok: true, documentId: document.id, status });
});

app.post('/api/admin/legacy/loans/:applicationId/decision', requireAdmin, (req, res) => {
  const decision = String(req.body?.decision || '').trim().toLowerCase();
  const reason = String(req.body?.reason || '').trim();
  if (!['approved', 'rejected', 'more_information_required'].includes(decision)) {
    return res.status(400).json({ error: 'Choose approved, rejected, or more_information_required.' });
  }
  if (reason.length > 1000) return res.status(400).json({ error: 'The decision reason is too long.' });
  const application = dbGet('SELECT * FROM loan_applications WHERE id = ?', [req.params.applicationId]);
  if (!application) return res.status(404).json({ error: 'Loan application not found.' });
  if (!['pending_admin_decision', 'more_information_required'].includes(application.status)) {
    return res.status(409).json({ error: 'This application has already received a final decision.' });
  }
  const customer = dbGet('SELECT * FROM customers WHERE id = ?', [application.customer_id]);
  const account = dbGet('SELECT * FROM accounts WHERE customer_id = ?', [application.customer_id]);
  if (!customer || !account) return res.status(404).json({ error: 'Customer or wallet not found.' });

  if (decision === 'approved') {
    const eligibility = getLoanEligibilityForCustomer(application.customer_id, customer);
    const requiredDocs = dbAll('SELECT document_type, verification_status FROM loan_documents WHERE application_id = ?', [application.id]);
    const allVerified = ['identity', 'proof_of_address', 'income_evidence'].every((type) =>
      requiredDocs.some((document) => document.document_type === type && document.verification_status === 'verified'));
    if (!eligibility.minimumPeriodMet || !eligibility.accountActive || !allVerified) {
      return res.status(403).json({ error: 'Approval denied: the 60-day rule, active account, and verified mandatory documents are required.' });
    }
    if (!application.customer_terms_accepted_at) {
      return res.status(403).json({ error: 'The customer has not accepted the disclosed loan terms.' });
    }
    const existingActive = dbGet("SELECT id FROM loans WHERE customer_id = ? AND status = 'active'", [application.customer_id]);
    if (existingActive) return res.status(409).json({ error: 'The customer has an active loan and cannot receive another disbursement.' });
  }

  if (decision === 'approved') {
    const terms = JSON.parse(application.terms_json || '{}');
    const loanId = crypto.randomUUID();
    const dueAt = new Date(Date.now() + Number(terms.repaymentDays || 7) * 86400000).toISOString();
    const updatedBalance = Number(account.balance) + Number(terms.principal);
    dbTx(() => {
      dbRun('UPDATE accounts SET balance = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?', [updatedBalance, account.id]);
      dbRun(`INSERT INTO loans
        (id, customer_id, application_id, principal, repayment_amount, amount_repaid, due_at,
         status, authorized_by, disbursed_at)
        VALUES (?, ?, ?, ?, ?, 0, ?, 'active', ?, CURRENT_TIMESTAMP)`,
      [loanId, application.customer_id, application.id, terms.principal, terms.repaymentAmount, dueAt, req.admin.id]);
      dbRun(`INSERT INTO ledger_entries
        (id, customer_id, account_id, entry_type, direction, amount, balance_after,
         transaction_reference, reference, metadata)
        VALUES (?, ?, ?, 'loan_disbursement', 'in', ?, ?, ?, 'APEX_LOAN_DISBURSEMENT', ?)`,
      [crypto.randomUUID(), application.customer_id, account.id, terms.principal, updatedBalance,
        generateReference('LD'), JSON.stringify({ applicationId: application.id, loanId, dueAt })]);
      dbRun(`UPDATE loan_applications SET status = 'approved', admin_decision = 'approved',
        admin_reason = ?, admin_decided_by = ?, admin_decided_at = CURRENT_TIMESTAMP,
        updated_at = CURRENT_TIMESTAMP WHERE id = ?`,
      [reason || 'Approved for disbursement by an authorised administrator', req.admin.id, application.id]);
      createNotification(application.customer_id, 'Apex Loan approved', `₦${terms.principal.toLocaleString()} was disbursed. Repay ₦${terms.repaymentAmount.toLocaleString()} by ${new Date(dueAt).toLocaleString()}.`, 'success');
      createAuditLog('loan_application.approved', 'admin', req.admin.id, { applicationId: application.id, loanId, principal: terms.principal, repaymentAmount: terms.repaymentAmount });
    });
    persistDatabase();
    return res.json({ ok: true, decision: 'approved', loanId, principal: terms.principal, repaymentAmount: terms.repaymentAmount, dueAt, balance: updatedBalance });
  }

  dbTx(() => {
    dbRun(`UPDATE loan_applications SET status = ?, admin_decision = ?, admin_reason = ?,
      admin_decided_by = ?, admin_decided_at = CASE WHEN ? = 'rejected' THEN CURRENT_TIMESTAMP ELSE NULL END,
      updated_at = CURRENT_TIMESTAMP WHERE id = ?`,
    [decision === 'rejected' ? 'rejected' : 'more_information_required', decision, reason,
      req.admin.id, decision, application.id]);
    createNotification(application.customer_id, decision === 'rejected' ? 'Apex Loan application rejected' : 'Apex Loan requires more information',
      reason || 'Your application requires an administrator review.', decision === 'rejected' ? 'warning' : 'info');
    createAuditLog('loan_application.decision', 'admin', req.admin.id, { applicationId: application.id, decision, reason });
  });
  persistDatabase();
  res.json({ ok: true, decision });
});

app.get('/api/admin/integration-config', requireAdmin, (req, res) => {
  if (!isLoopbackRequest(req)) return res.status(403).json({ error: 'Integration settings are available only from this computer.' });
  res.json({
    metaApiReadOnlyConfigured: Boolean(process.env.METAAPI_READONLY_TOKEN),
    metaApiTradingConfigured: Boolean(process.env.METAAPI_TRADING_TOKEN),
    groqAssistantConfigured: Boolean((process.env.GROQ_API_KEY || '').trim()),
    liveTradingEnabled: Boolean(process.env.METAAPI_TRADING_TOKEN),
  });
});

app.post('/api/admin/integration-config/test', requireAdmin, aiLimiter, async (req, res) => {
  if (!isLoopbackRequest(req)) return res.status(403).json({ error: 'Integration tests are available only from this computer.' });
  if (req.body?.provider === 'metaapi') {
    if (!process.env.METAAPI_TRADING_TOKEN) {
      return res.status(503).json({ error: 'Save a MetaApi trading token before testing.' });
    }
    try {
      await getMetaApiClient().testConnection();
      return res.json({ ok: true, message: 'MetaApi trading token connection succeeded.' });
    } catch (error) {
      if (error instanceof MetaApiRequestError) return res.status(error.status).json({ error: error.message });
      return res.status(502).json({ error: 'MetaApi connection test failed.' });
    }
  }
  try {
    await createGroqResponse([{
      role: 'user',
      content: [{ type: 'input_text', text: 'Reply with the single word OK.' }],
    }]);
    return res.json({ ok: true, message: 'Groq connection succeeded.' });
  } catch (error) {
    if (error instanceof GroqRequestError) {
      return res.status(error.status).json({ error: error.message });
    }
    console.error('Groq connection test failed:', error.message);
    return res.status(502).json({ error: 'Groq connection test failed. Please try again later.' });
  }
});

app.put('/api/admin/integration-config', requireAdmin, (req, res) => {
  if (!isLoopbackRequest(req)) return res.status(403).json({ error: 'Integration settings can only be changed from this computer.' });
  const body = req.body || {};
  const settings = {};
  const value = body.metaApiReadOnlyToken;
  if (value !== undefined && value !== '') {
    if (typeof value !== 'string' || !value.trim() || value.trim().length > 8192 || /[\r\n\0]/.test(value)) {
      return res.status(400).json({ error: 'Invalid MetaApi read-only token.' });
    }
    settings.METAAPI_READONLY_TOKEN = value.trim();
  }
  const tradingValue = body.metaApiTradingToken;
  if (tradingValue !== undefined && tradingValue !== '') {
    if (typeof tradingValue !== 'string' || !tradingValue.trim() || tradingValue.trim().length > 8192 || /[\r\n\0]/.test(tradingValue)) {
      return res.status(400).json({ error: 'Invalid MetaApi trading token.' });
    }
    settings.METAAPI_TRADING_TOKEN = tradingValue.trim();
  }
  const groqApiKey = body.groqApiKey;
  if (groqApiKey !== undefined && groqApiKey !== '') {
    if (typeof groqApiKey !== 'string' || !groqApiKey.trim() || groqApiKey.trim().length > 8192 || /[\r\n\0]/.test(groqApiKey)) {
      return res.status(400).json({ error: 'Invalid Groq API key.' });
    }
    settings.GROQ_API_KEY = groqApiKey.trim();
    settings.XAI_API_KEY = '';
    settings.XAI_MODEL = '';
  }
  if (!Object.keys(settings).length) return res.status(400).json({ error: 'Enter at least one setting to save.' });

  try {
    writeLocalIntegrationSettings(settings);
  } catch (error) {
    console.error('Could not save local integration settings:', error.message);
    return res.status(500).json({ error: 'Integration settings could not be saved to the local .env file.' });
  }
  createAuditLog('integration.settings.updated', 'admin', req.admin.id, {
    metaApiReadOnlyConfigured: Boolean(process.env.METAAPI_READONLY_TOKEN),
    metaApiTradingConfigured: Boolean(process.env.METAAPI_TRADING_TOKEN),
    groqAssistantConfigured: Boolean((process.env.GROQ_API_KEY || '').trim()),
  });
  persistDatabase();
  res.json({
    ok: true,
    metaApiReadOnlyConfigured: Boolean(process.env.METAAPI_READONLY_TOKEN),
    metaApiTradingConfigured: Boolean(process.env.METAAPI_TRADING_TOKEN),
    groqAssistantConfigured: Boolean((process.env.GROQ_API_KEY || '').trim()),
    liveTradingEnabled: Boolean(process.env.METAAPI_TRADING_TOKEN),
    message: 'Integration setting saved locally. API keys are not displayed again.',
  });
});

app.post('/api/admin/deposits/:depositId/approve', requireAdmin, (req, res) => {
  const deposit = dbGet('SELECT * FROM deposits WHERE id = ?', [req.params.depositId]);
  if (!deposit) return res.status(404).json({ error: 'Deposit not found.' });
  if (deposit.status !== 'pending_review') return res.status(409).json({ error: 'Only pending deposits can be approved.' });

  const account = dbGet('SELECT * FROM accounts WHERE id = ?', [deposit.account_id]);
  if (!account) return res.status(404).json({ error: 'Wallet account not found.' });
  const depositBalance = Number(account.balance) + Number(deposit.amount);
  const welcomeBonus = Number(account.welcome_bonus_claimed) !== 1 && Number(deposit.amount) >= 500 ? 100 : 0;
  const updatedBalance = depositBalance + welcomeBonus;

  dbTx(() => {
    dbRun('UPDATE deposits SET status = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?', ['approved', deposit.id]);
    dbRun('UPDATE accounts SET balance = ?, welcome_bonus_claimed = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?', [updatedBalance, welcomeBonus ? 1 : account.welcome_bonus_claimed, account.id]);
    dbRun('INSERT INTO ledger_entries (id, customer_id, account_id, entry_type, direction, amount, balance_after, transaction_reference, reference, metadata) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)', [crypto.randomUUID(), deposit.customer_id, account.id, 'deposit', 'in', deposit.amount, depositBalance, generateReference('DEP'), deposit.payment_reference, JSON.stringify({ source: 'admin_review' })]);
    if (welcomeBonus) {
      dbRun('INSERT INTO ledger_entries (id, customer_id, account_id, entry_type, direction, amount, balance_after, transaction_reference, reference, metadata) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)', [crypto.randomUUID(), deposit.customer_id, account.id, 'bonus', 'in', 100, updatedBalance, `WELCOME-${deposit.id}`, 'WELCOME_BONUS', JSON.stringify({ source: 'first_approved_deposit' })]);
    }
    createNotification(deposit.customer_id, 'Deposit confirmed', `Your deposit of ₦${Number(deposit.amount).toLocaleString()} has been confirmed and your available balance has been updated.`, 'success');
    if (welcomeBonus) createNotification(deposit.customer_id, 'Welcome bonus credited', 'Your ₦100 first-approved-deposit welcome bonus has been added to your wallet.', 'success');
    createAuditLog('deposit.approved', 'admin', req.admin.id, { depositId: deposit.id, amount: deposit.amount, welcomeBonus, actorUsername: req.admin.username });
  });
  persistDatabase();
  res.json({ ok: true, welcomeBonus, message: `Deposit approved and credited${welcomeBonus ? ' with the ₦100 welcome bonus' : ''}.` });
});

app.post('/api/admin/deposits/:depositId/reject', requireAdmin, (req, res) => {
  const { reason } = req.body || {};
  const deposit = dbGet('SELECT * FROM deposits WHERE id = ?', [req.params.depositId]);
  if (!deposit) return res.status(404).json({ error: 'Deposit not found.' });
  if (deposit.status !== 'pending_review') return res.status(409).json({ error: 'Only pending deposits can be rejected.' });

  dbTx(() => {
    dbRun('UPDATE deposits SET status = ?, notification_message = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?', ['rejected', reason || 'Deposit rejected after verification review.', deposit.id]);
    createNotification(deposit.customer_id, 'Deposit rejected', reason || 'Your deposit was not verified and has been rejected.', 'warning');
    createAuditLog('deposit.rejected', 'admin', req.admin.id, { depositId: deposit.id, reason: reason || 'manual review', actorUsername: req.admin.username });
  });
  persistDatabase();
  res.json({ ok: true, message: 'Deposit rejected and customer notified.' });
});

app.post('/api/admin/airtime/:requestId/complete', requireAdmin, (req, res) => {
  const request = dbGet('SELECT * FROM airtime_requests WHERE id = ?', [req.params.requestId]);
  if (!request) return res.status(404).json({ error: 'Airtime request not found.' });
  if (request.status !== 'pending_review') return res.status(409).json({ error: 'Only pending airtime requests can be completed.' });
  const hold = dbGet('SELECT id FROM ledger_entries WHERE transaction_reference = ?', [`AIR-HOLD-${request.id}`]);
  if (!hold) return res.status(409).json({ error: 'The wallet hold is missing; the request cannot be completed.' });

  dbTx(() => {
    dbRun('UPDATE airtime_requests SET status = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?', ['completed', request.id]);
    dbRun('UPDATE ledger_entries SET entry_type = ?, metadata = ? WHERE id = ?', ['airtime', JSON.stringify({ network: request.network, phoneNumber: request.phone_number, status: 'completed' }), hold.id]);
    createNotification(request.customer_id, 'Airtime request completed', `Your ${request.network} airtime request for ₦${Number(request.amount).toLocaleString()} has been marked fulfilled.`, 'success');
    createAuditLog('airtime.completed', 'admin', req.admin.id, { requestId: request.id, amount: request.amount, reference: request.reference, actorUsername: req.admin.username });
  });
  persistDatabase();
  res.json({ ok: true, message: 'Airtime request marked fulfilled. The held wallet amount has been charged.' });
});

app.post('/api/admin/airtime/:requestId/reject', requireAdmin, (req, res) => {
  const { reason } = req.body || {};
  const request = dbGet('SELECT * FROM airtime_requests WHERE id = ?', [req.params.requestId]);
  if (!request) return res.status(404).json({ error: 'Airtime request not found.' });
  if (request.status !== 'pending_review') return res.status(409).json({ error: 'Only pending airtime requests can be rejected.' });
  const account = dbGet('SELECT * FROM accounts WHERE id = ?', [request.account_id]);
  if (!account) return res.status(404).json({ error: 'Wallet account not found.' });
  const newBalance = Number(account.balance) + Number(request.amount);

  dbTx(() => {
    dbRun('UPDATE airtime_requests SET status = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?', ['rejected', request.id]);
    dbRun('UPDATE accounts SET balance = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?', [newBalance, account.id]);
    dbRun('INSERT INTO ledger_entries (id, customer_id, account_id, entry_type, direction, amount, balance_after, transaction_reference, reference, metadata) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)', [crypto.randomUUID(), request.customer_id, account.id, 'airtime_refund', 'in', request.amount, newBalance, `AIR-REFUND-${request.id}`, request.reference, JSON.stringify({ reason: reason || 'manual_review' })]);
    createNotification(request.customer_id, 'Airtime request rejected', `${reason || 'Your airtime request could not be fulfilled.'} The held amount has been returned to your wallet.`, 'warning');
    createAuditLog('airtime.rejected', 'admin', req.admin.id, { requestId: request.id, amount: request.amount, reason: reason || 'manual review', actorUsername: req.admin.username });
  });
  persistDatabase();
  res.json({ ok: true, message: 'Airtime request rejected and the held amount refunded.' });
});

app.post('/api/customer/transfer/internal/preview', requireCustomer, (req, res) => {
  const { recipientIdentifier, recipientAccountNumber, amount } = req.body || {};
  const identifier = String(recipientIdentifier || recipientAccountNumber || '').trim();
  const numericAmount = Number(amount);
  if (!identifier || !Number.isSafeInteger(numericAmount) || numericAmount <= 0) {
    return res.status(400).json({ error: 'Recipient account number or phone and a valid whole-naira amount are required.' });
  }
  if (!validateTransferCustomer(req.customer, res)) return;

  const sender = dbGet('SELECT * FROM accounts WHERE customer_id = ?', [req.customer.id]);
  if (!sender) return res.status(404).json({ error: 'Sender account not found.' });
  if (sender.status !== 'active') return res.status(403).json({ error: 'Your wallet is not active.' });

  const recipient = findInternalRecipient(identifier);
  if (!recipient) return res.status(404).json({ error: 'Recipient account not found.' });
  if (recipient.customer_id === sender.customer_id) return res.status(400).json({ error: 'You cannot transfer to your own account.' });
  if (recipient.customer_status !== 'active' || recipient.status !== 'active') {
    return res.status(403).json({ error: 'The recipient account cannot receive transfers.' });
  }
  if (Number(sender.balance) < numericAmount) return res.status(400).json({ error: 'Insufficient balance for this transfer.' });

  res.json({
    recipientName: recipient.verified_name || recipient.full_name,
    recipientNameVerified: Boolean(recipient.verified_name),
    recipientAccountNumber: recipient.account_number,
    bankName: 'Apex Bank',
    amount: numericAmount,
    fee: 0,
    total: numericAmount,
  });
});

app.get('/api/customer/recipient/lookup', requireCustomer, (req, res) => {
  const identifier = String(req.query.identifier || '').trim();
  if (!identifier || identifier.length > 64) {
    return res.status(400).json({ error: 'Enter an Apex account number or phone number.' });
  }
  const recipient = findInternalRecipient(identifier);
  if (!recipient || recipient.customer_status !== 'active' || recipient.status !== 'active') {
    return res.status(404).json({ error: 'No active Apex account matches that account number or phone.' });
  }
  res.json({
    recipientName: recipient.verified_name || recipient.full_name,
    recipientNameVerified: Boolean(recipient.verified_name),
    recipientAccountNumber: recipient.account_number,
    bankName: 'Apex Bank',
  });
});

app.post('/api/customer/transfer/internal', requireCustomer, (req, res) => {
  const { recipientIdentifier, recipientAccountNumber, amount, idempotencyKey } = req.body || {};
  const identifier = String(recipientIdentifier || recipientAccountNumber || '').trim();
  const numericAmount = Number(amount);
  if (!identifier || !Number.isSafeInteger(numericAmount) || numericAmount <= 0) {
    return res.status(400).json({ error: 'Recipient account number or phone and a valid whole-naira amount are required.' });
  }
  if (!validateTransferCustomer(req.customer, res)) return;

  const sender = dbGet('SELECT * FROM accounts WHERE customer_id = ?', [req.customer.id]);
  if (!sender) return res.status(404).json({ error: 'Sender account not found.' });
  if (sender.status !== 'active') return res.status(403).json({ error: 'Your wallet is not active.' });
  if (Number(sender.balance) < numericAmount) return res.status(400).json({ error: 'Insufficient balance for this transfer.' });

  const recipient = findInternalRecipient(identifier);
  if (!recipient) return res.status(404).json({ error: 'Recipient account not found.' });
  if (recipient.customer_id === sender.customer_id) return res.status(400).json({ error: 'You cannot transfer to your own account.' });
  if (recipient.customer_status !== 'active' || recipient.status !== 'active') {
    return res.status(403).json({ error: 'The recipient account cannot receive transfers.' });
  }

  const uniqueKey = idempotencyKey || `INT-${Date.now()}-${sender.id}`;
  const existing = dbGet('SELECT * FROM transfers WHERE idempotency_key = ?', [uniqueKey]);
  if (existing) return res.json({ ok: true, duplicate: true, transfer: existing, message: 'This transfer request was already processed.' });

  const reference = generateReference('INT');
  const recipientName = recipient.verified_name || recipient.full_name;

  dbTx(() => {
    const newSenderBalance = Number(sender.balance) - numericAmount;
    const newRecipientBalance = Number(recipient.balance) + numericAmount;
    dbRun('UPDATE accounts SET balance = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?', [newSenderBalance, sender.id]);
    dbRun('UPDATE accounts SET balance = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?', [newRecipientBalance, recipient.id]);
    dbRun('INSERT INTO transfers (id, sender_account_id, recipient_account_id, recipient_name, amount, fee, status, direction, reference, idempotency_key) VALUES (?, ?, ?, ?, ?, 0, ?, ?, ?, ?)', [crypto.randomUUID(), sender.id, recipient.id, recipientName, numericAmount, 'completed', 'internal', reference, uniqueKey]);
    dbRun('INSERT INTO ledger_entries (id, customer_id, account_id, entry_type, direction, amount, balance_after, transaction_reference, reference, metadata) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)', [crypto.randomUUID(), req.customer.id, sender.id, 'transfer', 'out', numericAmount, newSenderBalance, `${reference}-OUT`, 'SENDER_TRANSFER', JSON.stringify({ transferReference: reference, recipient: recipient.account_number })]);
    dbRun('INSERT INTO ledger_entries (id, customer_id, account_id, entry_type, direction, amount, balance_after, transaction_reference, reference, metadata) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)', [crypto.randomUUID(), recipient.customer_id, recipient.id, 'transfer', 'in', numericAmount, newRecipientBalance, `${reference}-IN`, 'RECIPIENT_TRANSFER', JSON.stringify({ transferReference: reference, sender: sender.account_number })]);
    createNotification(req.customer.id, 'Internal transfer sent', `₦${numericAmount.toLocaleString()} was sent to ${recipientName}.`, 'info');
    createNotification(recipient.customer_id, 'Incoming transfer', `₦${numericAmount.toLocaleString()} was transferred to your account from ${req.customer.full_name}.`, 'success');
    createAuditLog('transfer.internal', 'customer', req.customer.id, { recipientAccountNumber: recipient.account_number, amount: numericAmount, reference });
  });
  persistDatabase();
  res.status(201).json({ ok: true, message: 'Transfer completed successfully.', reference, recipientName, recipientNameVerified: Boolean(recipient.verified_name), fee: 0, amount: numericAmount, total: numericAmount });
});

app.post('/api/customer/transfer/external/preview', requireCustomer, (req, res) => {
  const { bankCode, bankName, recipientAccountNumber, recipientName, amount } = req.body || {};
  const cleanRecipientName = String(recipientName || '').trim();
  const numericAmount = Number(amount);
  if (!bankCode || !recipientAccountNumber || !cleanRecipientName || !Number.isSafeInteger(numericAmount) || numericAmount < 100) {
    return res.status(400).json({ error: 'Bank, recipient name, account number and a whole-naira amount of at least ₦100 are required.' });
  }
  if (!validateTransferCustomer(req.customer, res)) return;

  const senderAccount = dbGet('SELECT * FROM accounts WHERE customer_id = ?', [req.customer.id]);
  if (!senderAccount) return res.status(404).json({ error: 'Sender account not found.' });
  if (senderAccount.status !== 'active') return res.status(403).json({ error: 'Your wallet is not active.' });

  const used = getEligibleExternalTransfersUsed(senderAccount.id);
  const fee = calculateExternalTransferFee(numericAmount, used);
  const total = numericAmount + fee;
  if (Number(senderAccount.balance) < total) {
    return res.status(400).json({ error: 'Insufficient balance to cover the transfer amount and fee.' });
  }

  res.json({
    recipientName: cleanRecipientName,
    recipientNameVerified: false,
    bankName: bankName || bankCode,
    amount: numericAmount,
    fee,
    total,
    eligibleTransfersUsed: used,
    freeTransfersLeft: freeExternalTransfersLeft(used),
    message: 'Apex administrators review requests 24/7 and aim to complete them within 10 minutes after confirming payment. The wallet is charged when the transfer is marked paid.',
  });
});

app.post('/api/customer/transfer/external', requireCustomer, (req, res) => {
  const {
    bankCode, bankName, recipientAccountNumber, recipientName, amount,
    idempotencyKey, withdrawalPin,
  } = req.body || {};
  const cleanRecipientName = String(recipientName || '').trim();
  const numericAmount = Number(amount);
  if (!bankCode || !recipientAccountNumber || !cleanRecipientName || !Number.isSafeInteger(numericAmount) || numericAmount < 100) {
    return res.status(400).json({ error: 'Bank, recipient name, account number and a whole-naira amount of at least ₦100 are required.' });
  }
  if (!validateTransferCustomer(req.customer, res)) return;

  const senderAccount = dbGet('SELECT * FROM accounts WHERE customer_id = ?', [req.customer.id]);
  if (!senderAccount) return res.status(404).json({ error: 'Sender account not found.' });
  if (senderAccount.status !== 'active') return res.status(403).json({ error: 'Your wallet is not active.' });
  const uniqueKey = String(idempotencyKey || '').trim();
  if (!/^[A-Za-z0-9._:-]{8,128}$/.test(uniqueKey)) {
    return res.status(400).json({ error: 'A valid transfer request key is required.' });
  }
  const existing = dbGet('SELECT * FROM transfers WHERE idempotency_key = ? AND sender_account_id = ?', [uniqueKey, senderAccount.id]);
  if (existing) {
    return res.json({
      ok: true,
      duplicate: true,
      status: existing.status,
      reference: existing.reference,
      amount: Number(existing.amount),
      fee: Number(existing.fee),
      total: Number(existing.amount) + Number(existing.fee),
      message: 'This transfer request was already submitted.',
    });
  }

  const used = getEligibleExternalTransfersUsed(senderAccount.id);
  const fee = calculateExternalTransferFee(numericAmount, used);
  if (Number(senderAccount.balance) < numericAmount + fee) {
    return res.status(400).json({ error: 'Insufficient balance to cover the transfer amount and fee.' });
  }
  const pinCheck = verifyWithdrawalPin(req.customer, withdrawalPin);
  if (!pinCheck.ok) return res.status(pinCheck.status).json({ error: pinCheck.error });

  const status = 'pending_review';
  const reference = generateReference('EXT');
  const transferId = crypto.randomUUID();
  dbTx(() => {
    dbRun('INSERT INTO transfers (id, sender_account_id, recipient_name, bank_name, bank_account_number, amount, fee, status, direction, reference, idempotency_key) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)', [transferId, senderAccount.id, cleanRecipientName, bankName || bankCode, recipientAccountNumber, numericAmount, fee, status, 'external', reference, uniqueKey]);
    createNotification(req.customer.id, 'External transfer submitted', 'Apex administration reviews requests 24/7 and aims to complete them within 10 minutes after confirming payment. Your wallet is charged when the transfer is marked paid.', 'info');
    createAuditLog('transfer.external', 'customer', req.customer.id, { bankCode, amount: numericAmount, fee, total: numericAmount + fee, eligibleTransfersUsed: used, status, reference });
  });
  persistDatabase();
  res.status(201).json({
    ok: true,
    status,
    reference,
    fee,
    amount: numericAmount,
    total: numericAmount + fee,
    freeTransfersLeft: freeExternalTransfersLeft(used + (numericAmount <= 4000 ? 1 : 0)),
    message: 'Your external transfer request is with Apex administration for review. The wallet is charged when the transfer is marked paid.',
  });
});

app.get('/api/customer/transactions', requireCustomer, (req, res) => {
  const rows = dbAll('SELECT * FROM ledger_entries WHERE customer_id = ? ORDER BY created_at DESC', [req.customer.id]);
  res.json(rows);
});

app.get('/api/customer/notifications', requireCustomer, (req, res) => {
  const rows = dbAll('SELECT * FROM notifications WHERE customer_id = ? ORDER BY created_at DESC', [req.customer.id]);
  res.json(rows);
});

app.post('/api/customer/support', requireCustomer, (req, res) => {
  const { subject, message } = req.body || {};
  if (!subject || !message) return res.status(400).json({ error: 'Subject and message are required.' });

  const ticketId = crypto.randomUUID();
  dbRun('INSERT INTO support_tickets (id, customer_id, subject, message, status) VALUES (?, ?, ?, ?, ?)', [ticketId, req.customer.id, subject, message, 'open']);
  createNotification(req.customer.id, 'Support ticket created', 'Your support request has been received and will be reviewed by the Apex Bank support team.', 'info');
  persistDatabase();
  res.status(201).json({ ok: true, ticketId, status: 'open' });
});

app.post('/api/customer/assistant', requireCustomer, aiLimiter, async (req, res) => {
  const { question, consent } = req.body || {};
  const prompt = typeof question === 'string' ? question.trim() : '';
  if (!prompt || prompt.length > 2000) {
    return res.status(400).json({ error: 'Enter a question of 1–2,000 characters.' });
  }
  if (consent !== true) {
    return res.status(400).json({ error: 'Confirm that your question may be sent to the AI service before continuing.' });
  }

  try {
    const answer = await createGroqResponse([
      {
        role: 'system',
        content: [{
          type: 'input_text',
          text: 'You are an AI assistant for Apex Bank, a wallet prototype. Identify yourself as AI, not a human. Answer general questions about the app, but do not claim access to account data, successful payments, or services that are not connected. Do not request passwords, withdrawal PINs, API keys, or broker credentials. For financial or trading questions, provide general educational information only, explain uncertainty and risk, and never guarantee returns or trading outcomes. You cannot execute trades.',
        }],
      },
      { role: 'user', content: [{ type: 'input_text', text: prompt }] },
    ]);
    return res.json({ answer });
  } catch (error) {
    if (error instanceof GroqRequestError) {
      return res.status(error.status).json({ error: error.message });
    }
    console.error('Groq assistant request failed:', error.message);
    return res.status(502).json({ error: 'The AI assistant could not complete the request. Please try again later.' });
  }
});

app.post('/api/customer/chart-analysis', requireCustomer, requireScannerSubscription, aiLimiter, async (req, res) => {
  const { h4, h1, m15, consent } = req.body || {};
  if (consent !== true) {
    return res.status(400).json({ error: 'Confirm that all three chart images may be sent to the AI service before continuing.' });
  }

  const parseChartImage = (image) => {
    const supportedTypes = ['image/jpeg', 'image/png'];
    const base64Pattern = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;
    if (!image || !supportedTypes.includes(image.mimeType) || typeof image.data !== 'string') return null;
    if (!image.data || image.data.length > 2000000 || image.data.length % 4 !== 0 || !base64Pattern.test(image.data)) return null;
    const bytes = Buffer.from(image.data, 'base64');
    if (!bytes.length || bytes.length > 1500000 || bytes.toString('base64') !== image.data) return null;
    return { type: 'input_image', image_url: `data:${image.mimeType};base64,${image.data}` };
  };
  const h4Image = parseChartImage(h4);
  const h1Image = parseChartImage(h1);
  const m15Image = parseChartImage(m15);
  if (!h4Image || !h1Image || !m15Image) {
    return res.status(400).json({ error: 'Upload valid H4, H1, and M15 PNG or JPEG images, each no larger than 1.5 MB.' });
  }

  try {
    const answer = await createGroqResponse([
      {
        role: 'system',
        content: [{
          type: 'input_text',
          text: 'You are Apex AI, a technical chart-analysis assistant. Compare the supplied H4, H1, and M15 forex or crypto chart images in that order. Use H4 for broader bias, H1 for intermediate structure, and M15 for a possible trigger; explain timeframe alignment and use WAIT when they conflict. Assess technical analysis, price action, market structure, breakout and retest, and support/resistance. Apply Smart Money Concepts only when supported by visible evidence: BOS, CHoCH, liquidity pools or sweeps, order blocks, and fair value gaps. Assess RSI, MACD, and ADX only when those indicators are visible in the screenshots; never infer or fabricate indicator values from price alone, and say when an indicator is not shown. Never invent prices, levels, patterns, or confirmations; if chart labels are unreadable, say exact prices cannot be read. Return a plain-text report with these headings: SIGNAL (BUY, SELL, or WAIT); ANALYSIS USED FOR THIS SIGNAL; TREND AND MULTI-TIMEFRAME STRUCTURE; PRICE ACTION AND BREAKOUT/RETEST; SMC, LIQUIDITY, AND CONFLUENCE; SUPPORT AND RESISTANCE; MOMENTUM INDICATORS (RSI, MACD, ADX); BUY SETUP (conditional entry or not valid); SELL SETUP (conditional entry or not valid); INVALIDATION AND STOP LOSS; TAKE-PROFIT TARGETS; RISK-TO-REWARD; WHAT IS UNCERTAIN. Under ANALYSIS USED FOR THIS SIGNAL, list: 1. Technical Analysis; 2. Smart Money Concepts (SMC); 3. Price Action Analysis; 4. Market Structure Analysis; 5. BOS - Break Of Structure; 6. CHoCH - Change Of Character; 7. Breakout + Retest Analysis; 8. Order Block Analysis; 9. FVG - Fair Value Gap Analysis; 10. Liquidity Analysis; 11. Support & Resistance Analysis; 12. Multi-Timeframe Analysis (4H, 1H, 15M); 13. Momentum Indicators (RSI, MACD, ADX). For each item mark Applied, Limited, or Not visible/not confirmed and briefly state why; do not claim a method or indicator was used if the screenshots do not support it. Give a clear signal only when the screenshots support it. Entries, stops, targets, and ratios must be conditional educational scenarios, not personalized financial advice or guarantees. State that chart analysis may be wrong and does not place trades.',
        }],
      },
      {
        role: 'user',
        content: [
          { type: 'input_text', text: 'Analyze these screenshots together: the first is H4, the second H1, and the third M15. Give a concise but complete technical report, compare all three timeframes, and show how any proposed entry, invalidation, targets, and risk-to-reward follow from visible evidence.' },
          h4Image,
          h1Image,
          m15Image,
        ],
      },
    ], { model: process.env.GROQ_VISION_MODEL || 'qwen/qwen3.8-27b' });
    return res.json({ analysis: answer });
  } catch (error) {
    if (error instanceof GroqRequestError) {
      return res.status(error.status).json({ error: error.message });
    }
    console.error('Groq chart analysis failed:', error.message);
    return res.status(502).json({ error: 'Chart analysis could not be completed. Please try again later.' });
  }
});

app.get('/api/admin/audit', requireAdmin, (req, res) => {
  const entries = dbAll('SELECT * FROM audit_logs ORDER BY created_at DESC LIMIT 50');
  res.json(entries);
});

app.post('/api/admin/kyc/:customerId/approve', requireAdmin, (req, res) => {
  const customer = dbGet('SELECT * FROM customers WHERE id = ?', [req.params.customerId]);
  if (!customer) return res.status(404).json({ error: 'Customer not found.' });
  if (customer.kyc_status !== 'pending_review') return res.status(409).json({ error: 'Only pending identity reviews can be approved.' });

  dbTx(() => {
    dbRun('UPDATE customers SET kyc_status = ?, kyc_tier = ?, verified_name = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?', ['verified', 'tier_1', customer.full_name, customer.id]);
    dbRun('UPDATE accounts SET tier = ?, updated_at = CURRENT_TIMESTAMP WHERE customer_id = ?', ['tier_1', customer.id]);
    dbRun('UPDATE kyc_records SET status = ?, updated_at = CURRENT_TIMESTAMP WHERE customer_id = ? AND status = ?', ['approved', customer.id, 'pending']);
    createNotification(customer.id, 'Identity review approved', 'Your identity has been manually reviewed and your account tier has been upgraded.', 'success');
    createAuditLog('identity_review.approved', 'admin', req.admin.id, { customerId: customer.id, actorUsername: req.admin.username });
  });
  persistDatabase();
  res.json({ ok: true, customerId: customer.id, status: 'verified' });
});

app.post('/api/admin/kyc/:customerId/reject', requireAdmin, (req, res) => {
  const { reason } = req.body || {};
  const customer = dbGet('SELECT * FROM customers WHERE id = ?', [req.params.customerId]);
  if (!customer) return res.status(404).json({ error: 'Customer not found.' });
  if (customer.kyc_status !== 'pending_review') return res.status(409).json({ error: 'Only pending identity reviews can be rejected.' });

  dbTx(() => {
    dbRun('UPDATE customers SET kyc_status = ?, verified_name = NULL, updated_at = CURRENT_TIMESTAMP WHERE id = ?', ['rejected', customer.id]);
    dbRun('UPDATE kyc_records SET status = ?, updated_at = CURRENT_TIMESTAMP WHERE customer_id = ? AND status = ?', ['rejected', customer.id, 'pending']);
    createNotification(customer.id, 'Identity review rejected', reason || 'Your identity review requires additional verification before approval.', 'warning');
    createAuditLog('identity_review.rejected', 'admin', req.admin.id, { customerId: customer.id, reason: reason || 'manual review', actorUsername: req.admin.username });
  });
  persistDatabase();
  res.json({ ok: true, customerId: customer.id, status: 'rejected' });
});

app.post('/api/customer/kyc', requireCustomer, (req, res) => {
  const { documentType, documentReference } = req.body || {};
  const allowedDocumentTypes = ['national_id', 'passport', 'drivers_license', 'voters_card'];
  const referenceLastFour = String(documentReference || '').trim();
  if (!allowedDocumentTypes.includes(documentType) || !/^\d{4}$/.test(referenceLastFour)) {
    return res.status(400).json({ error: 'Choose an identity document and enter only its last four digits.' });
  }
  if (req.customer.kyc_status === 'verified') {
    return res.status(409).json({ error: 'Your identity has already been verified.' });
  }
  if (req.customer.kyc_status === 'pending_review') {
    return res.status(409).json({ error: 'Your identity review is already pending.' });
  }

  const recordId = crypto.randomUUID();
  dbTx(() => {
    dbRun('INSERT INTO kyc_records (id, customer_id, document_type, document_reference, status, provider, details) VALUES (?, ?, ?, ?, ?, ?, ?)', [recordId, req.customer.id, documentType, `****${referenceLastFour}`, 'pending', 'manual_review', JSON.stringify({ submittedOn: new Date().toISOString() })]);
    dbRun('UPDATE customers SET kyc_status = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?', ['pending_review', req.customer.id]);
    createNotification(req.customer.id, 'Identity review requested', 'Your identity review request is awaiting an Apex Bank administrator. Do not send full identity numbers in this form.', 'info');
    createAuditLog('kyc.submitted', 'customer', req.customer.id, { documentType, referenceLastFour });
  });
  persistDatabase();
  res.status(201).json({ ok: true, message: 'Your manual identity review request is pending.' });
});

app.get('/api/customer/mt5/accounts', requireCustomer, (req, res) => {
  const accounts = dbAll(`SELECT id, metaapi_account_id, broker_name, login, server, expected_mode,
      region, connection_status, account_state, auto_trading_enabled, max_volume,
      daily_loss_limit, max_open_positions, created_at, updated_at
    FROM mt5_accounts WHERE customer_id = ? ORDER BY created_at DESC`, [req.customer.id]);
  res.json({ accounts });
});

app.post('/api/customer/mt5/accounts', requireCustomer, async (req, res) => {
  const brokerName = String(req.body?.brokerName || '').trim().slice(0, 100);
  const login = String(req.body?.login || '').trim();
  const password = String(req.body?.password || '');
  const server = String(req.body?.server || '').trim().slice(0, 150);
  const mode = String(req.body?.mode || '').toUpperCase();
  if (!brokerName || !/^\d+$/.test(login) || password.length < 1 || !server) {
    return res.status(400).json({ error: 'Enter the broker name, MT5 login number, server, and account password.' });
  }
  if (!['REAL', 'DEMO'].includes(mode)) return res.status(400).json({ error: 'Choose a REAL or DEMO MT5 account.' });
  if (!process.env.METAAPI_TRADING_TOKEN) {
    return res.status(503).json({ error: 'MetaApi trading is not configured by the Apex administrator.' });
  }

  const transactionId = crypto.randomBytes(16).toString('hex');
  const id = crypto.randomUUID();
  let key;
  try {
    key = getLoanEncryptionKey();
  } catch (error) {
    return res.status(503).json({ error: 'Secure credential storage is not configured.' });
  }
  dbRun(`INSERT INTO mt5_accounts
    (id, customer_id, provisioning_transaction_id, broker_name, login, server,
     expected_mode, region, connection_status, account_state, password_encrypted)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'provisioning', 'CREATED', ?)`,
  [id, req.customer.id, transactionId, brokerName, login, server, mode, 'new-york',
    encryptJson({ password }, key)]);
  persistDatabase();

  let result;
  try {
    result = await getMetaApiClient().createAccount({
      login,
      password,
      server,
      name: `Apex-${req.customer.full_name}-${login}`.slice(0, 100),
      brokerName,
      transactionId,
    });
  } catch (error) {
    if (error instanceof MetaApiRequestError && [400, 401, 403].includes(error.status)) {
      dbRun('DELETE FROM mt5_accounts WHERE id = ? AND customer_id = ?', [id, req.customer.id]);
      persistDatabase();
      return res.status(error.status).json({ error: error.message });
    }
    return res.status(202).json({
      ok: true,
      accountId: id,
      provisioning: true,
      message: 'MetaApi did not confirm the request yet. Refresh this account to safely retry provisioning.',
    });
  }
  if (result.status !== 201 || !result.data?.id) {
    return res.status(202).json({
      ok: true,
      accountId: id,
      provisioning: true,
      message: 'MetaApi is provisioning the MT5 account. Refresh this account after the indicated wait.',
      retryAfter: result.retryAfter,
    });
  }

  dbRun(`UPDATE mt5_accounts SET metaapi_account_id = ?, account_state = ?,
    region = ?, password_encrypted = NULL, updated_at = CURRENT_TIMESTAMP
    WHERE id = ? AND customer_id = ?`,
  [result.data.id, result.data.state || 'CREATED', result.data.region || 'new-york', id, req.customer.id]);
  persistDatabase();
  res.status(201).json({
    ok: true,
    accountId: id,
    message: 'MT5 account submitted to MetaApi. Broker-confirmed status will appear when connected.',
  });
});

app.get('/api/customer/mt5/accounts/:accountId/status', requireCustomer, async (req, res) => {
  let account = getOwnedMt5Account(req.customer.id, req.params.accountId);
  if (!account) return res.status(404).json({ error: 'MT5 account not found.' });
  try {
    if (!account.metaapi_account_id) {
      if (!account.password_encrypted) {
        return res.status(409).json({ error: 'MT5 account provisioning is incomplete. Disconnect it and connect again.' });
      }
      const { password } = decryptJson(account.password_encrypted, getLoanEncryptionKey());
      let result;
      try {
        result = await getMetaApiClient().createAccount({
          login: account.login,
          password,
          server: account.server,
          name: `Apex-${req.customer.full_name}-${account.login}`.slice(0, 100),
          brokerName: account.broker_name,
          transactionId: account.provisioning_transaction_id,
        });
      } catch (error) {
        if (error instanceof MetaApiRequestError && [400, 401, 403].includes(error.status)) {
          dbRun(`UPDATE mt5_accounts SET connection_status = 'failed',
            password_encrypted = NULL, updated_at = CURRENT_TIMESTAMP WHERE id = ?`,
          [account.id]);
          persistDatabase();
        }
        throw error;
      }
      if (result.status !== 201 || !result.data?.id) {
        return res.status(202).json({
          ok: true,
          provisioning: true,
          message: 'MetaApi is still provisioning this account. Refresh after the indicated wait.',
          retryAfter: result.retryAfter,
        });
      }
      dbRun(`UPDATE mt5_accounts SET metaapi_account_id = ?, account_state = ?,
        region = ?, password_encrypted = NULL, updated_at = CURRENT_TIMESTAMP
        WHERE id = ? AND customer_id = ?`,
      [result.data.id, result.data.state || 'CREATED', result.data.region || account.region || 'new-york',
        account.id, req.customer.id]);
      persistDatabase();
      account = getOwnedMt5Account(req.customer.id, account.id);
    }

    let provisioning = await getMetaApiClient().readAccount(account.metaapi_account_id);
    let region = provisioning.data?.region || account.region || 'new-york';
    let accountState = provisioning.data?.state || account.account_state || 'UNKNOWN';
    let connectionStatus = provisioning.data?.connectionStatus || 'UNKNOWN';
    if (['CREATED', 'UNDEPLOYED'].includes(String(accountState).toUpperCase())) {
      await getMetaApiClient().deployAccount(account.metaapi_account_id);
      accountState = 'DEPLOYING';
      connectionStatus = 'CONNECTING';
    }
    dbRun(`UPDATE mt5_accounts SET connection_status = ?, account_state = ?, region = ?, updated_at = CURRENT_TIMESTAMP
      WHERE id = ?`,
    [connectionStatus, accountState, region, account.id]);
    persistDatabase();

    if (String(connectionStatus).toUpperCase() !== 'CONNECTED') {
      return res.status(202).json({
        ok: true,
        provisioning: true,
        message: 'MetaApi is connecting to the broker. Refresh this account to check its status.',
        account: {
          id: account.id,
          brokerName: account.broker_name,
          login: account.login,
          server: account.server,
          mode: account.expected_mode,
          connectionStatus,
          state: accountState,
        },
      });
    }

    const accountInfo = await getMetaApiClient().readAccountInformation(account.metaapi_account_id, region);
    const positions = await getMetaApiClient().readPositions(account.metaapi_account_id, region);
    const now = new Date();
    const start = new Date(now.getTime() - 30 * 86400000).toISOString();
    const history = (await getMetaApiClient().readDeals(
      account.metaapi_account_id,
      region,
      start,
      now.toISOString(),
      100,
    )).data || [];
    return res.json({
      account: {
        id: account.id,
        brokerName: account.broker_name,
        login: account.login,
        server: account.server,
        mode: account.expected_mode,
        connectionStatus,
        state: accountState,
      },
      information: accountInfo.data,
      positions: positions.data || [],
      history,
    });
  } catch (error) {
    if (error instanceof MetaApiRequestError) return res.status(error.status).json({ error: error.message });
    return res.status(502).json({ error: 'Broker-confirmed MT5 status could not be retrieved.' });
  }
});

app.delete('/api/customer/mt5/accounts/:accountId', requireCustomer, async (req, res) => {
  const account = getOwnedMt5Account(req.customer.id, req.params.accountId);
  if (!account) return res.status(404).json({ error: 'MT5 account not found.' });
  if (account.metaapi_account_id) {
    try {
      await getMetaApiClient().undeployAccount(account.metaapi_account_id);
    } catch (error) {
      if (error instanceof MetaApiRequestError) return res.status(error.status).json({ error: error.message });
    }
  }
  dbRun('DELETE FROM mt5_accounts WHERE id = ? AND customer_id = ?', [account.id, req.customer.id]);
  persistDatabase();
  res.json({ ok: true, message: 'MT5 account disconnected and removed from Apex.' });
});

app.put('/api/customer/mt5/accounts/:accountId/risk-controls', requireCustomer, (req, res) => {
  const account = getOwnedMt5Account(req.customer.id, req.params.accountId);
  if (!account) return res.status(404).json({ error: 'MT5 account not found.' });
  const maxVolume = Number(req.body?.maxVolume);
  const dailyLossLimit = Number(req.body?.dailyLossLimit);
  const maxOpenPositions = Number(req.body?.maxOpenPositions);
  if (!Number.isFinite(maxVolume) || maxVolume <= 0 || maxVolume > 100
    || !Number.isFinite(dailyLossLimit) || dailyLossLimit <= 0
    || !Number.isInteger(maxOpenPositions) || maxOpenPositions < 1 || maxOpenPositions > 50) {
    return res.status(400).json({ error: 'Set a valid maximum volume, daily loss limit, and open-position limit.' });
  }
  dbRun(`UPDATE mt5_accounts SET max_volume = ?, daily_loss_limit = ?, max_open_positions = ?,
      auto_trading_enabled = 0, updated_at = CURRENT_TIMESTAMP WHERE id = ?`,
    [maxVolume, dailyLossLimit, maxOpenPositions, account.id]);
  persistDatabase();
  res.json({ ok: true, message: 'Risk controls saved. Automated trading remains disabled.' });
});

app.get('/api/customer/ai-trading/subscriptions', requireCustomer, (req, res) => {
  const active = getActiveTradingSubscription(req.customer.id);
  const subscription = active ? {
    id: active.id,
    planId: active.plan_id,
    name: AI_TRADING_PLANS[active.plan_id]?.name,
    startedAt: active.started_at,
    expiresAt: active.expires_at,
  } : null;
  res.json({
    plans: Object.entries(AI_TRADING_PLANS).map(([id, plan]) => ({
      id,
      name: plan.name,
      price: plan.price,
      durationDays: plan.durationDays || null,
      durationMonths: plan.durationMonths || null,
      dailyLimit: plan.dailyLimit,
      symbols: plan.symbols,
    })),
    subscription,
  });
});

app.post('/api/customer/ai-trading/subscriptions/purchase', requireCustomer, (req, res) => {
  const planId = String(req.body?.planId || '');
  const plan = AI_TRADING_PLANS[planId];
  if (!plan) return res.status(400).json({ error: 'Choose a valid AI trading package.' });
  const active = getActiveTradingSubscription(req.customer.id);
  if (active) return res.status(409).json({ error: 'A trading subscription is already active. Renew manually after expiry.' });
  const account = dbGet('SELECT * FROM accounts WHERE customer_id = ?', [req.customer.id]);
  if (!account || account.status !== 'active') return res.status(403).json({ error: 'Your wallet is not active.' });
  if (Number(account.balance) < plan.price) {
    return res.status(400).json({ error: `Your wallet balance is too low for ${plan.name}.` });
  }
  if (!process.env.METAAPI_TRADING_TOKEN) {
    return res.status(503).json({ error: 'Real broker trading is not configured, so this package cannot be activated.' });
  }

  const startedAt = new Date().toISOString();
  const expiresAt = getSubscriptionExpiry(plan, startedAt);
  const updatedBalance = Number(account.balance) - plan.price;
  const id = crypto.randomUUID();
  const reference = generateReference('AIT');
  dbTx(() => {
    dbRun('UPDATE accounts SET balance = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?', [updatedBalance, account.id]);
    dbRun(`INSERT INTO ai_trading_subscriptions
      (id, customer_id, plan_id, price, started_at, expires_at)
      VALUES (?, ?, ?, ?, ?, ?)`,
      [id, req.customer.id, planId, plan.price, startedAt, expiresAt]);
    dbRun(`INSERT INTO ledger_entries
      (id, customer_id, account_id, entry_type, direction, amount, balance_after,
       transaction_reference, reference, metadata)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      [crypto.randomUUID(), req.customer.id, account.id, 'ai_trading_subscription', 'out',
        plan.price, updatedBalance, reference, planId.toUpperCase(),
        JSON.stringify({ planId, startedAt, expiresAt })]);
    createNotification(req.customer.id, `${plan.name} activated`, `₦${plan.price.toLocaleString()} was deducted. Active until ${new Date(expiresAt).toLocaleString()}.`, 'success');
    createAuditLog('ai_trading_subscription.purchased', 'customer', req.customer.id, { planId, price: plan.price, expiresAt });
  });
  persistDatabase();
  res.status(201).json({
    ok: true,
    balance: updatedBalance,
    subscription: { id, planId, name: plan.name, startedAt, expiresAt },
  });
});

app.post('/api/customer/ai-trading/accounts/:accountId/manual-trade', requireCustomer, async (req, res) => {
  const account = getOwnedMt5Account(req.customer.id, req.params.accountId);
  if (!account) return res.status(404).json({ error: 'MT5 account not found.' });
  if (req.body?.approved !== true) {
    return res.status(400).json({ error: 'Explicit manual approval is required before submitting a broker trade.' });
  }
  if (account.auto_trading_enabled !== 0) return res.status(403).json({ error: 'Automated trading is separate and must be explicitly authorized.' });
  const subscription = getActiveTradingSubscription(req.customer.id);
  if (!subscription) return res.status(403).json({ error: 'Purchase an active AI trading package before trading.' });
  const plan = AI_TRADING_PLANS[subscription.plan_id];
  const order = validateTradeOrder(req.body || {}, plan);
  if (order.error) return res.status(400).json({ error: order.error });
  if (!account.max_volume || !account.daily_loss_limit || !account.max_open_positions) {
    return res.status(400).json({ error: 'Configure MT5 risk controls before placing a trade.' });
  }
  if (order.volume > Number(account.max_volume)) {
    return res.status(400).json({ error: 'The requested volume exceeds your configured maximum volume.' });
  }

  const today = new Date();
  today.setHours(0, 0, 0, 0);
  const executedToday = Number(dbGet(`SELECT COUNT(*) AS count FROM trading_execution_requests
    WHERE customer_id = ? AND state = 'broker_confirmed'
      AND created_at >= ?`, [req.customer.id, today.toISOString()]).count);
  if (executedToday >= plan.dailyLimit) {
    return res.status(429).json({ error: `Your ${plan.name} package has reached its ${plan.dailyLimit}-trade daily limit.` });
  }

  const clientId = `APEX-${crypto.randomUUID()}`;
  const actionType = order.action === 'BUY' ? 'ORDER_TYPE_BUY' : 'ORDER_TYPE_SELL';
  let brokerResult;
  try {
    brokerResult = await getMetaApiClient().placeMarketOrder(
      account.metaapi_account_id,
      account.region || 'new-york',
      {
        actionType,
        symbol: order.symbol,
        volume: order.volume,
        stopLoss: order.stopLoss,
        takeProfit: order.takeProfit,
        stopLossUnits: 'ABSOLUTE_PRICE',
        takeProfitUnits: 'ABSOLUTE_PRICE',
        clientId,
      },
    );
  } catch (error) {
    dbRun(`INSERT INTO trading_execution_requests
      (id, customer_id, mt5_account_id, subscription_id, client_id, symbol, action, volume,
       stop_loss, take_profit, state, broker_message)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'broker_error', ?)`,
      [crypto.randomUUID(), req.customer.id, account.id, subscription.id, clientId, order.symbol,
        order.action, order.volume, order.stopLoss, order.takeProfit,
        error instanceof MetaApiRequestError ? error.message : 'Broker request failed']);
    persistDatabase();
    if (error instanceof MetaApiRequestError) return res.status(error.status).json({ error: error.message });
    return res.status(502).json({ error: 'Broker trade execution could not be completed.' });
  }

  const success = brokerResult.data?.numericCode === 10009 || brokerResult.data?.stringCode === 'TRADE_RETCODE_DONE';
  dbRun(`INSERT INTO trading_execution_requests
    (id, customer_id, mt5_account_id, subscription_id, client_id, symbol, action, volume,
     stop_loss, take_profit, state, broker_order_id, broker_message)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    [crypto.randomUUID(), req.customer.id, account.id, subscription.id, clientId, order.symbol,
      order.action, order.volume, order.stopLoss, order.takeProfit,
      success ? 'broker_confirmed' : 'broker_rejected',
      brokerResult.data?.orderId || brokerResult.data?.positionId || null,
      brokerResult.data?.message || null]);
  persistDatabase();
  if (!success) return res.status(409).json({ error: 'The broker rejected the trade.', broker: brokerResult.data });
  res.status(201).json({ ok: true, clientId, broker: brokerResult.data });
});

app.get('/api/customer/community-program', requireCustomer, (req, res) => {
  const overview = getCommunityCustomerOverview(req.customer.id);
  const application = dbGet(`SELECT * FROM community_admin_applications
    WHERE customer_id = ? ORDER BY created_at DESC LIMIT 1`, [req.customer.id]);
  const submissions = application ? dbAll(`SELECT id, task_date, task_slot, note, status,
      admin_reason, created_at FROM community_work_submissions
    WHERE application_id = ? ORDER BY task_date DESC, task_slot DESC LIMIT 100`,
  [application.id]) : [];
  res.json({ ...overview, submissions });
});

app.post('/api/customer/community-program/applications', requireCustomer, (req, res) => {
  const body = req.body || {};
  const fullName = String(body.fullName || '').trim();
  const phoneNumber = String(body.phoneNumber || '').trim();
  const whatsappNumber = String(body.whatsappNumber || '').trim();
  const whatsappGroup = String(body.whatsappGroup || '').trim();
  const experience = String(body.experience || '').trim();
  if (!fullName || !phoneNumber || !whatsappNumber || !experience || experience.length > 1200) {
    return res.status(400).json({ error: 'Complete your name, phone numbers, work group, and experience.' });
  }
  if (!APPROVED_WHATSAPP_GROUPS.includes(whatsappGroup)) {
    return res.status(400).json({ error: 'Choose Forexwizard, Unknown, or Joker.' });
  }
  if (body.communityDataConsent !== true) return res.status(400).json({ error: 'Confirm consent to process your application.' });
  const lastApplication = dbGet(`SELECT * FROM community_admin_applications
    WHERE customer_id = ? ORDER BY created_at DESC LIMIT 1`, [req.customer.id]);
  if (lastApplication && lastApplication.status === 'active'
    && Date.parse(lastApplication.term_expires_at || '') <= Date.now()) {
    dbRun(`UPDATE community_admin_applications SET status = 'expired', updated_at = CURRENT_TIMESTAMP
      WHERE id = ?`, [lastApplication.id]);
    persistDatabase();
  }
  if (dbGet(`SELECT id FROM community_admin_applications
    WHERE customer_id = ? AND status IN ('pending_review', 'shortlisted', 'active') LIMIT 1`,
  [req.customer.id])) {
    return res.status(409).json({ error: 'You already have an application or active three-month term.' });
  }

  const id = crypto.randomUUID();
  const payload = {
    fullName,
    phoneNumber,
    whatsappNumber,
    whatsappGroup,
    experience,
  };
  dbRun(`INSERT INTO community_admin_applications
    (id, customer_id, encrypted_payload, status)
    VALUES (?, ?, ?, 'pending_review')`,
  [id, req.customer.id, encryptJson(payload, getLoanEncryptionKey())]);
  createNotification(req.customer.id, 'Community admin application received', 'Your application is awaiting Apex admin review. No earnings are promised before approval.', 'info');
  createAuditLog('community_admin.application.submitted', 'customer', req.customer.id, { applicationId: id });
  persistDatabase();
  res.status(201).json({ ok: true, applicationId: id, status: 'pending_review' });
});

app.post('/api/customer/community-program/work', requireCustomer, (req, res) => {
  const application = getActiveCommunityApplication(req.customer.id);
  if (!application) return res.status(403).json({ error: 'An active, admin-approved community admin term is required.' });
  const taskSlot = String(req.body?.taskSlot || '');
  const note = String(req.body?.note || '').trim().slice(0, 500);
  if (!DAILY_WORK_SLOTS.includes(taskSlot)) return res.status(400).json({ error: 'Choose an assigned work time.' });
  const taskDate = getLagosDate();
  const receipt = decodeDepositReceipt(req.body?.chartEvidence);
  if (!receipt) return res.status(400).json({ error: 'Attach a valid PNG or JPEG chart screenshot no larger than 1.5 MB.' });
  fs.mkdirSync(communityWorkDir, { recursive: true });
  const id = crypto.randomUUID();
  const fileName = `${id}.enc`;
  try {
    fs.writeFileSync(path.join(communityWorkDir, fileName), encryptBytes(receipt.bytes, getLoanEncryptionKey()), { flag: 'wx', mode: 0o600 });
  } catch (error) {
    return res.status(500).json({ error: 'Work evidence could not be stored securely.' });
  }
  try {
    dbRun(`INSERT INTO community_work_submissions
      (id, application_id, customer_id, task_date, task_slot, encrypted_file_name, note, rank_at_submission)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
    [id, application.id, req.customer.id, taskDate, taskSlot, fileName, note, Number(application.current_rank)]);
  } catch (error) {
    try { fs.unlinkSync(path.join(communityWorkDir, fileName)); } catch (cleanupError) { /* preserve original failure */ }
    return res.status(409).json({ error: 'Work evidence for this time slot has already been submitted today.' });
  }
  createAuditLog('community_admin.work_submitted', 'customer', req.customer.id, { applicationId: application.id, taskDate, taskSlot });
  persistDatabase();
  res.status(201).json({ ok: true, submissionId: id, status: 'pending_review' });
});

app.put('/api/customer/loans/applications/:applicationId/accept-terms', requireCustomer, (req, res) => {
  const application = dbGet('SELECT * FROM loan_applications WHERE id = ? AND customer_id = ?', [req.params.applicationId, req.customer.id]);
  if (!application) return res.status(404).json({ error: 'Loan application not found.' });
  if (application.status !== 'approved' || application.admin_decision !== 'approved') {
    return res.status(409).json({ error: 'The application must be approved by an administrator before terms can be accepted.' });
  }
  if (application.customer_terms_accepted_at) return res.status(409).json({ error: 'Loan terms have already been accepted.' });
  if (req.body?.confirmTerms !== true) return res.status(400).json({ error: 'Confirm the exact disclosed loan terms.' });
  dbRun(`UPDATE loan_applications SET customer_terms_accepted_at = CURRENT_TIMESTAMP,
    status = 'accepted', updated_at = CURRENT_TIMESTAMP WHERE id = ?`,
  [application.id]);
  persistDatabase();
  res.json({ ok: true, terms: JSON.parse(application.terms_json), message: 'Terms accepted. Final disbursement still requires Apex admin authorization.' });
});

app.get('/api/customer/aid', requireCustomer, (req, res) => {
  res.json(getAidCustomerOverview(req.customer.id));
});

app.post('/api/customer/aid/applications', requireCustomer, (req, res) => {
  const body = req.body || {};
  const aidType = String(body.aidType || '');
  if (!['school_fee', 'allowance'].includes(aidType)) return res.status(400).json({ error: 'Choose school_fee or allowance.' });
  if (body.aidDataConsent !== true || body.parentConsent !== true) {
    return res.status(400).json({ error: 'Confirm personal-data consent and parent/guardian contact consent.' });
  }
  const requiredFields = aidType === 'school_fee'
    ? ['institution', 'programme', 'studentId', 'jambRegistrationNumber', 'semester', 'schoolFeeAmount', 'parentFullName', 'parentPhone', 'whatsappGroupAdmin']
    : ['fullName', 'phoneNumber', 'institution', 'parentFullName', 'parentPhone', 'brotherPhone', 'nextOfKinName', 'nextOfKinPhone', 'whatsappGroupAdmin'];
  const missing = requiredFields.filter((field) => body[field] === undefined || String(body[field]).trim() === '');
  if (missing.length) return res.status(400).json({ error: 'Complete all required application fields.', missing });
  const amount = aidType === 'school_fee' ? Number(body.schoolFeeAmount) : 1200;
  if (!Number.isSafeInteger(amount) || amount <= 0 || amount > 5000000) {
    return res.status(400).json({ error: 'Enter a valid whole-naira amount no greater than ₦5,000,000.' });
  }
  const activeRequest = dbGet(`SELECT id FROM aid_applications WHERE customer_id = ?
    AND status IN ('pending_review', 'shortlisted', 'approved', 'accepted') LIMIT 1`, [req.customer.id]);
  if (activeRequest) return res.status(409).json({ error: 'You already have an open school or allowance application.' });
  const previousAwards = dbAll(`SELECT * FROM aid_awards WHERE customer_id = ? AND aid_type = ?
    ORDER BY disbursed_at DESC`, [req.customer.id, aidType]);
  if (previousAwards.some((award) => award.status !== 'paid')) {
    return res.status(409).json({ error: 'Repay your previous assistance before applying again.' });
  }
  if (aidType === 'allowance' && previousAwards.length) {
    const availableAt = addCalendarMonths(previousAwards[0].disbursed_at, 2);
    if (Date.parse(availableAt) > Date.now()) {
      return res.status(409).json({ error: `You can reapply for the allowance after ${new Date(availableAt).toLocaleDateString()}.` });
    }
  }
  if (!Array.isArray(body.documents) || body.documents.length !== (aidType === 'school_fee' ? 4 : 3)) {
    return res.status(400).json({ error: 'Attach all required supporting documents for the selected assistance type.' });
  }
  const requiredDocumentTypes = aidType === 'school_fee'
    ? ['admission_letter', 'school_invoice', 'parent_consent', 'group_admin_reference']
    : ['parent_letter', 'school_letter', 'group_admin_reference'];
  const key = getLoanEncryptionKey();
  fs.mkdirSync(loanDocumentDir, { recursive: true });
  const storedDocuments = [];
  for (const [index, document] of body.documents.entries()) {
    if (document.type !== requiredDocumentTypes[index]) {
      return res.status(400).json({ error: 'Supporting documents do not match the requested assistance type.' });
    }
    const decoded = decodeLoanDocument(document);
    if (!decoded) return res.status(400).json({ error: 'Documents must be PNG, JPEG, or PDF and no larger than 1.5 MB each.' });
    const id = crypto.randomUUID();
    const fileName = `${id}.enc`;
    fs.writeFileSync(path.join(loanDocumentDir, fileName), encryptBytes(decoded.bytes, key), { flag: 'wx', mode: 0o600 });
    storedDocuments.push({
      id,
      type: document.type,
      fileName,
      mimeType: decoded.mimeType,
      verificationStatus: 'pending',
    });
  }
  const answers = { ...body };
  delete answers.documents;
  const applicationId = crypto.randomUUID();
  dbRun(`INSERT INTO aid_applications (id, customer_id, aid_type, encrypted_payload,
      documents_json, status, requested_amount)
    VALUES (?, ?, ?, ?, ?, 'pending_review', ?)`,
  [applicationId, req.customer.id, aidType, encryptJson(answers, key), JSON.stringify(storedDocuments), amount]);
  createNotification(req.customer.id, 'Assistance application received', 'Your application is under admin review. Shortlisting is not final approval or a promise of funding.', 'info');
  createAuditLog('aid.application.submitted', 'customer', req.customer.id, { applicationId, aidType });
  persistDatabase();
  res.status(201).json({ ok: true, applicationId, status: 'pending_review' });
});

app.post('/api/customer/aid/applications/:applicationId/accept-terms', requireCustomer, (req, res) => {
  const application = dbGet('SELECT * FROM aid_applications WHERE id = ? AND customer_id = ?', [req.params.applicationId, req.customer.id]);
  if (!application) return res.status(404).json({ error: 'Assistance application not found.' });
  if (application.status !== 'approved') return res.status(409).json({ error: 'Admin approval is required before accepting repayment terms.' });
  if (application.customer_terms_accepted_at) return res.status(409).json({ error: 'The assistance terms have already been accepted.' });
  if (req.body?.confirmTerms !== true) return res.status(400).json({ error: 'Confirm the disclosed amount, installments, and due dates.' });
  dbRun(`UPDATE aid_applications SET customer_terms_accepted_at = CURRENT_TIMESTAMP,
    status = 'accepted', updated_at = CURRENT_TIMESTAMP WHERE id = ?`, [application.id]);
  persistDatabase();
  res.json({ ok: true, message: 'Terms accepted. Admin must still confirm funded disbursement.' });
});

app.post('/api/customer/aid/awards/:awardId/repay', requireCustomer, (req, res) => {
  const award = dbGet('SELECT * FROM aid_awards WHERE id = ? AND customer_id = ?', [req.params.awardId, req.customer.id]);
  if (!award) return res.status(404).json({ error: 'Assistance award not found.' });
  if (award.status !== 'active') return res.status(409).json({ error: 'This assistance is already repaid or closed.' });
  const amount = Number(req.body?.amount);
  const idempotencyKey = String(req.body?.idempotencyKey || '').trim();
  if (!Number.isSafeInteger(amount) || amount <= 0 || !idempotencyKey || idempotencyKey.length > 100) {
    return res.status(400).json({ error: 'Enter a whole-naira repayment and idempotency key.' });
  }
  if (dbGet('SELECT id FROM aid_repayments WHERE idempotency_key = ?', [idempotencyKey])) {
    return res.status(200).json({ ok: true, message: 'This repayment was already recorded.' });
  }
  const outstanding = Number(award.repayment_total) - Number(award.amount_repaid);
  if (amount > outstanding) return res.status(400).json({ error: 'Repayment cannot exceed the remaining amount due.' });
  const account = dbGet('SELECT * FROM accounts WHERE customer_id = ?', [req.customer.id]);
  if (!account || Number(account.balance) < amount) return res.status(400).json({ error: 'Your wallet balance is too low.' });
  const newBalance = Number(account.balance) - amount;
  const newRepaid = Number(award.amount_repaid) + amount;
  const isPaid = newRepaid >= Number(award.repayment_total);
  const schedule = JSON.parse(award.installment_schedule_json);
  let remainder = amount;
  for (const installment of schedule) {
    const owed = Number(installment.amount) - Number(installment.amountPaid || 0);
    const applied = Math.min(owed, remainder);
    installment.amountPaid = Number(installment.amountPaid || 0) + applied;
    remainder -= applied;
    if (remainder <= 0) break;
  }
  const reference = generateReference('AID');
  dbTx(() => {
    dbRun('UPDATE accounts SET balance = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?', [newBalance, account.id]);
    dbRun(`INSERT INTO aid_repayments (id, customer_id, award_id, amount, idempotency_key)
      VALUES (?, ?, ?, ?, ?)`, [crypto.randomUUID(), req.customer.id, award.id, amount, idempotencyKey]);
    dbRun(`UPDATE aid_awards SET amount_repaid = ?, status = ?, installment_schedule_json = ?,
      updated_at = CURRENT_TIMESTAMP WHERE id = ?`,
    [newRepaid, isPaid ? 'paid' : 'active', JSON.stringify(schedule), award.id]);
    dbRun(`INSERT INTO ledger_entries
      (id, customer_id, account_id, entry_type, direction, amount, balance_after,
       transaction_reference, reference, metadata)
      VALUES (?, ?, ?, 'aid_repayment', 'out', ?, ?, ?, 'AID_REPAYMENT', ?)`,
    [crypto.randomUUID(), req.customer.id, account.id, amount, newBalance, reference, JSON.stringify({ awardId: award.id })]);
    createNotification(req.customer.id, isPaid ? 'Assistance repaid' : 'Assistance repayment received',
      isPaid ? 'Your assistance repayment is complete. There are no late charges or transfer restrictions.'
        : `₦${amount.toLocaleString()} was applied to your assistance repayment.`,
      isPaid ? 'success' : 'info');
  });
  persistDatabase();
  res.status(201).json({ ok: true, balance: newBalance, amountRepaid: newRepaid, status: isPaid ? 'paid' : 'active' });
});

app.get('/api/customer/loans', requireCustomer, (req, res) => {
  res.json(getCustomerLoanOverview(req.customer.id));
});

app.post('/api/customer/loans/applications', requireCustomer, async (req, res) => {
  const body = req.body || {};
  const requiredAnswers = [
    'fullName', 'dateOfBirth', 'phoneNumber', 'residentialAddress', 'occupation', 'employer',
    'monthlyIncome', 'monthlyExpenses', 'existingDebts', 'monthlyDebtPayments',
    'loanPurpose', 'loanPurposeCategory', 'requestedAmount',
    'expectedRepaymentDate', 'bankName', 'bankAccountNumber', 'previousBorrowing',
    'previousRepaymentHistory', 'emergencyContactName', 'emergencyContactPhone',
    'nextOfKinFullName', 'nextOfKinRelationship', 'nextOfKinPhone', 'nextOfKinContact',
  ];
  const missingAnswers = requiredAnswers.filter((key) => {
    const value = body[key];
    return value === undefined || value === null || String(value).trim() === '';
  });
  if (missingAnswers.length) {
    return res.status(400).json({ error: 'Complete all required personal, employment, repayment, and next-of-kin fields.', missingAnswers });
  }
  if (body.personalDataConsent !== true || body.nextOfKinConsent !== true || body.declaration !== true) {
    return res.status(400).json({ error: 'Confirm personal-data consent, next-of-kin consent, and the application declaration.' });
  }
  const dateOfBirth = String(body.dateOfBirth);
  const expectedRepaymentDate = String(body.expectedRepaymentDate);
  const isValidDate = (value) => {
    if (!/^\d{4}-\d{2}-\d{2}$/.test(value)) return false;
    const parsed = new Date(`${value}T00:00:00.000Z`);
    return Number.isFinite(parsed.getTime()) && parsed.toISOString().slice(0, 10) === value;
  };
  if (!isValidDate(dateOfBirth) || !isValidDate(expectedRepaymentDate)) {
    return res.status(400).json({ error: 'Enter valid dates of birth and expected repayment.' });
  }
  for (const field of ['monthlyIncome', 'monthlyExpenses', 'monthlyDebtPayments']) {
    const amount = Number(body[field]);
    if (!Number.isSafeInteger(amount) || amount < 0) {
      return res.status(400).json({ error: 'Income, expenses, and monthly debt repayments must be non-negative whole-naira amounts.' });
    }
  }
  const terms = getLoanTermsForCustomer(req.customer.id);
  if (Number(body.requestedAmount) !== terms.principal) {
    return res.status(400).json({ error: `Your current loan amount is ₦${terms.principal.toLocaleString()}.` });
  }
  if (!['education', 'medical', 'business', 'emergency', 'household', 'other'].includes(String(body.loanPurposeCategory).toLowerCase())) {
    return res.status(400).json({ error: 'Choose a valid loan purpose category.' });
  }
  const activeLoan = dbGet("SELECT id FROM loans WHERE customer_id = ? AND status = 'active' LIMIT 1", [req.customer.id]);
  if (activeLoan) return res.status(409).json({ error: 'Repay your current loan before applying for another.' });
  const openApplication = dbGet(`SELECT id FROM loan_applications WHERE customer_id = ?
    AND status IN ('pending_assessment', 'pending_admin_review', 'approved', 'accepted', 'more_information_required') LIMIT 1`,
  [req.customer.id]);
  if (openApplication) return res.status(409).json({ error: 'You already have an open loan application.' });
  const documents = body.documents;
  if (!Array.isArray(documents) || documents.length < 3 || documents.length > MAX_LOAN_DOCUMENTS) {
    return res.status(400).json({ error: 'Attach identity, proof of address, and income evidence documents.' });
  }
  const documentTypes = new Set();
  const verifiedDocuments = [];
  fs.mkdirSync(loanDocumentDir, { recursive: true });
  let key;
  try {
    key = getLoanEncryptionKey();
  } catch (error) {
    return res.status(503).json({ error: 'Encrypted loan document storage is not configured.' });
  }
  for (const document of documents) {
    const type = String(document.type || '');
    if (!['identity', 'proof_of_address', 'income_evidence', 'other'].includes(type) || documentTypes.has(type)) {
      return res.status(400).json({ error: 'Use unique supported loan document types.' });
    }
    documentTypes.add(type);
    const decoded = decodeLoanDocument(document);
    if (!decoded) return res.status(400).json({ error: 'Loan documents must be PNG, JPEG, or PDF and no larger than 1.5 MB each.' });
    const id = crypto.randomUUID();
    const fileName = `${id}.enc`;
    fs.writeFileSync(path.join(loanDocumentDir, fileName), encryptBytes(decoded.bytes, key), { mode: 0o600 });
    verifiedDocuments.push({ id, type, verificationStatus: 'pending', fileName, originalMimeType: decoded.mimeType });
  }

  const eligibility = getLoanEligibilityForCustomer(
    req.customer.id,
    req.customer,
    verifiedDocuments.map((document) => ({ type: document.type, status: document.verificationStatus })),
  );
  const applicationId = crypto.randomUUID();
  const applicationAnswers = { ...body };
  delete applicationAnswers.documents;
  const encryptedPayload = encryptJson(applicationAnswers, key);
  const missing = [];
  if (!eligibility.minimumPeriodMet) missing.push('Minimum 60 banking days');
  if (!eligibility.accountActive) missing.push('Active Apex account');
  if (eligibility.missingDocuments.length) missing.push(...eligibility.missingDocuments);
  if (eligibility.unverifiedDocuments.length) {
    missing.push(...eligibility.unverifiedDocuments.map((type) => `${type} verification`));
  }
  const aiRecommendation = 'MORE INFORMATION REQUIRED';
  const aiReason = 'Apex administrators must verify the supporting documents and eligibility before AI assessment.';
  const aiMissing = missing;

  dbRun(`INSERT INTO loan_applications
    (id, customer_id, encrypted_payload, documents_json, eligibility_json, terms_json,
     status, ai_recommendation, ai_reason, ai_missing_information, assessment_source)
    VALUES (?, ?, ?, ?, ?, ?, 'pending_admin_review', ?, ?, ?, 'groq_deidentified')`,
    [applicationId, req.customer.id, encryptedPayload, JSON.stringify(verifiedDocuments),
      JSON.stringify(eligibility), JSON.stringify(terms),
      aiRecommendation, aiReason, JSON.stringify(aiMissing)]);
  createNotification(req.customer.id, 'Loan application submitted', 'Your application is under Apex Bank review. No funds have been disbursed.', 'info');
  createAuditLog('loan.application.submitted', 'customer', req.customer.id, {
    applicationId,
    aiRecommendation,
    documentCount: verifiedDocuments.length,
  });
  persistDatabase();
  res.status(201).json({
    ok: true,
    application: getPublicLoanApplication(dbGet('SELECT * FROM loan_applications WHERE id = ?', [applicationId]))
  });
});

app.post('/api/customer/loans/applications/:applicationId/accept-terms', requireCustomer, (req, res) => {
  const application = dbGet('SELECT * FROM loan_applications WHERE id = ? AND customer_id = ?', [req.params.applicationId, req.customer.id]);
  if (!application) return res.status(404).json({ error: 'Loan application not found.' });
  if (application.status !== 'approved') return res.status(409).json({ error: 'The administrator must approve the application before terms can be accepted.' });
  if (application.admin_decision !== 'approved') return res.status(409).json({ error: 'The loan is not approved for disbursement.' });
  if (application.customer_terms_accepted_at) return res.status(409).json({ error: 'Loan terms have already been accepted.' });
  const terms = JSON.parse(application.terms_json);
  if (req.body?.confirmTerms !== true) return res.status(400).json({ error: 'Confirm the exact borrowing and repayment terms before accepting.' });
  dbRun(`UPDATE loan_applications SET customer_terms_accepted_at = CURRENT_TIMESTAMP, status = 'accepted',
    updated_at = CURRENT_TIMESTAMP WHERE id = ?`,
    [application.id]);
  persistDatabase();
  res.json({ ok: true, terms, message: 'Terms accepted. Final disbursement still requires Apex Bank authorization.' });
});

app.post('/api/customer/loans/:loanId/repay', requireCustomer, (req, res) => {
  const loan = dbGet('SELECT * FROM loans WHERE id = ? AND customer_id = ?', [req.params.loanId, req.customer.id]);
  if (!loan) return res.status(404).json({ error: 'Loan not found.' });
  if (loan.status !== 'active') return res.status(409).json({ error: 'This loan is already settled or closed.' });
  const amount = Number(req.body?.amount);
  const idempotencyKey = String(req.body?.idempotencyKey || '').trim();
  if (!Number.isSafeInteger(amount) || amount <= 0) return res.status(400).json({ error: 'Enter a valid repayment amount.' });
  if (!idempotencyKey || idempotencyKey.length > 100) return res.status(400).json({ error: 'Provide a repayment idempotency key.' });
  const existing = dbGet('SELECT id FROM loan_repayments WHERE idempotency_key = ?', [idempotencyKey]);
  if (existing) return res.status(200).json({ ok: true, message: 'This repayment was already recorded.' });
  const account = dbGet('SELECT * FROM accounts WHERE customer_id = ?', [req.customer.id]);
  if (!account || Number(account.balance) < amount) return res.status(400).json({ error: 'Your wallet balance is too low for this repayment.' });
  const outstanding = Number(loan.repayment_amount) - Number(loan.amount_repaid);
  if (amount > outstanding) return res.status(400).json({ error: 'The repayment amount exceeds the outstanding balance.' });
  const newRepaid = Number(loan.amount_repaid) + amount;
  const newBalance = Number(account.balance) - amount;
  const paid = newRepaid >= Number(loan.repayment_amount);
  const reference = generateReference('LOAN');
  dbTx(() => {
    dbRun('UPDATE accounts SET balance = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?', [newBalance, account.id]);
    dbRun(`INSERT INTO loan_repayments (id, customer_id, loan_id, amount, idempotency_key)
      VALUES (?, ?, ?, ?, ?)`,
      [crypto.randomUUID(), req.customer.id, loan.id, amount, idempotencyKey]);
    dbRun(`UPDATE loans SET amount_repaid = ?, status = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?`,
      [newRepaid, paid ? 'paid' : 'active', loan.id]);
    dbRun(`INSERT INTO ledger_entries
      (id, customer_id, account_id, entry_type, direction, amount, balance_after,
       transaction_reference, reference, metadata)
      VALUES (?, ?, ?, 'loan_repayment', 'out', ?, ?, ?, 'LOAN_REPAYMENT', ?)`,
      [crypto.randomUUID(), req.customer.id, account.id, amount, newBalance,
        reference, JSON.stringify({ loanId: loan.id })]);
    createNotification(req.customer.id, paid ? 'Loan repaid' : 'Loan repayment received',
      paid ? 'Your Apex loan has been fully repaid.' : `₦${amount.toLocaleString()} was applied to your loan.`,
      paid ? 'success' : 'info');
  });
  persistDatabase();
  res.status(201).json({ ok: true, balance: newBalance, amountRepaid: newRepaid, status: paid ? 'paid' : 'active' });
});

app.get('/api/admin/community-program', requireAdmin, (req, res) => {
  const settings = getCommunityProgramSettings();
  const applications = dbAll(`SELECT * FROM community_admin_applications
    ORDER BY created_at DESC LIMIT 200`).map((application) => ({
    id: application.id,
    customerId: application.customer_id,
    answers: decryptJson(application.encrypted_payload, getLoanEncryptionKey()),
    status: application.status,
    currentRank: application.current_rank,
    approvedTasksAtCurrentRank: application.current_rank === null ? 0
      : Number(dbGet(`SELECT COUNT(*) AS count FROM community_work_submissions
        WHERE application_id = ? AND status = 'approved' AND rank_at_submission = ?`,
      [application.id, application.current_rank]).count),
    termExpiresAt: application.term_expires_at,
    reason: application.admin_reason,
    createdAt: application.created_at,
  }));
  const tasks = dbAll(`SELECT t.*, a.encrypted_payload, a.current_rank
    FROM community_work_submissions t
    JOIN community_admin_applications a ON a.id = t.application_id
    WHERE t.status = 'pending_review'
    ORDER BY t.task_date DESC, t.task_slot DESC LIMIT 200`).map((task) => ({
    id: task.id,
    applicationId: task.application_id,
    customerId: task.customer_id,
    answers: decryptJson(task.encrypted_payload, getLoanEncryptionKey()),
    date: task.task_date,
    slot: task.task_slot,
    note: task.note,
    status: task.status,
    rankAtSubmission: task.rank_at_submission,
    createdAt: task.created_at,
  }));
  res.json({
    settings,
    applications,
    tasks,
    rankPayments: settings.rankPayments,
    additionalEarningsPublic: Boolean(settings.bonusPerApprovedTask && settings.bonusRuleDescription),
  });
});

app.put('/api/admin/community-program/settings', requireAdmin, (req, res) => {
  const input = {
    rankPayments: Array.from({ length: 7 }, (_, index) => req.body?.rankPayments?.[index]),
    promotionTaskThreshold: req.body?.promotionTaskThreshold,
    bonusPerApprovedTask: req.body?.bonusPerApprovedTask,
    maximumTotalMonthly: req.body?.maximumTotalMonthly,
    bonusRuleDescription: req.body?.bonusRuleDescription,
  };
  const validation = validateCommunitySettings(input);
  if (validation.error) return res.status(400).json({ error: validation.error });
  dbRun(`UPDATE community_program_settings SET settings_json = ?, updated_by = ?,
    updated_at = CURRENT_TIMESTAMP WHERE id = 1`,
  [JSON.stringify(validation.value), req.admin.id]);
  createAuditLog('community_program.settings.updated', 'admin', req.admin.id, {
    rankPayments: validation.value.rankPayments,
    promotionTaskThreshold: validation.value.promotionTaskThreshold,
    additionalEarningsEnabled: validation.value.bonusPerApprovedTask > 0,
    maximumTotalMonthly: validation.value.maximumTotalMonthly,
  });
  persistDatabase();
  res.json({ ok: true, settings: validation.value });
});

app.post('/api/admin/community-program/applications/:applicationId/decision', requireAdmin, (req, res) => {
  const application = dbGet('SELECT * FROM community_admin_applications WHERE id = ?', [req.params.applicationId]);
  if (!application) return res.status(404).json({ error: 'Community admin application not found.' });
  const decision = String(req.body?.decision || '');
  const reason = String(req.body?.reason || '').trim().slice(0, 1000);
  if (!['shortlisted', 'approved', 'rejected'].includes(decision)) {
    return res.status(400).json({ error: 'Choose shortlisted, approved, or rejected.' });
  }
  if (decision === 'rejected' && !reason) return res.status(400).json({ error: 'Provide a reason for rejecting the application.' });
  if (application.status === 'active' || application.status === 'expired') {
    return res.status(409).json({ error: 'This community application has already been approved or expired.' });
  }
  if (decision === 'approved' && application.status !== 'shortlisted') {
    return res.status(409).json({ error: 'Shortlist the application before final approval.' });
  }
  if (decision === 'shortlisted') {
    dbRun(`UPDATE community_admin_applications SET status = 'shortlisted', admin_reason = ?,
      admin_decided_by = ?, admin_decided_at = CURRENT_TIMESTAMP, updated_at = CURRENT_TIMESTAMP
      WHERE id = ?`, [reason || 'Selected for the next review stage.', req.admin.id, application.id]);
    createNotification(application.customer_id, 'Community application shortlisted', 'Your application was shortlisted for further review. This is not final approval or a promise of earnings.', 'info');
  } else if (decision === 'rejected') {
    dbRun(`UPDATE community_admin_applications SET status = 'rejected', admin_reason = ?,
      admin_decided_by = ?, admin_decided_at = CURRENT_TIMESTAMP, updated_at = CURRENT_TIMESTAMP
      WHERE id = ?`, [reason, req.admin.id, application.id]);
    createNotification(application.customer_id, 'Community application update', `Your application was not approved: ${reason}`, 'warning');
  } else {
    const approvedAt = new Date().toISOString();
    const expiresAt = addCalendarMonths(approvedAt, 3);
    dbTx(() => {
      dbRun(`UPDATE community_admin_applications SET status = 'active', current_rank = 0,
        rank_started_at = ?, approved_at = ?, term_expires_at = ?, admin_reason = ?,
        admin_decided_by = ?, admin_decided_at = CURRENT_TIMESTAMP, updated_at = CURRENT_TIMESTAMP
        WHERE id = ?`,
      [approvedAt, approvedAt, expiresAt, reason || 'Approved for a three-month term.', req.admin.id, application.id]);
      dbRun(`INSERT INTO community_rank_history (id, application_id, customer_id, rank, effective_at, approved_by)
        VALUES (?, ?, ?, 0, ?, ?)`,
      [crypto.randomUUID(), application.id, application.customer_id, approvedAt, req.admin.id]);
    });
    createNotification(application.customer_id, 'Community admin application approved', `Your three-month term is active through ${new Date(expiresAt).toLocaleDateString()}. Rank 0 monthly pay is conditional on eligible, admin-approved work and funded payroll approval.`, 'success');
  }
  createAuditLog('community_admin.application.decided', 'admin', req.admin.id, { applicationId: application.id, decision, reason });
  persistDatabase();
  res.json({ ok: true, status: decision === 'approved' ? 'active' : decision });
});

app.get('/api/admin/community-program/work/:submissionId/evidence', requireAdmin, (req, res) => {
  const task = dbGet('SELECT encrypted_file_name FROM community_work_submissions WHERE id = ?', [req.params.submissionId]);
  if (!task) return res.status(404).json({ error: 'Work submission not found.' });
  const filePath = path.join(communityWorkDir, task.encrypted_file_name);
  if (!fs.existsSync(filePath)) return res.status(404).json({ error: 'Work evidence file not found.' });
  try {
    const bytes = decryptBytes(fs.readFileSync(filePath), getLoanEncryptionKey());
    const mimeType = bytes.subarray(0, 8).equals(Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]))
      ? 'image/png'
      : 'image/jpeg';
    res.set({ 'Content-Type': mimeType, 'Cache-Control': 'no-store, max-age=0', 'X-Content-Type-Options': 'nosniff' });
    res.send(bytes);
  } catch (error) {
    res.status(500).json({ error: 'Work evidence could not be decrypted.' });
  }
});

app.post('/api/admin/community-program/work/:submissionId/review', requireAdmin, (req, res) => {
  const task = dbGet('SELECT * FROM community_work_submissions WHERE id = ?', [req.params.submissionId]);
  if (!task) return res.status(404).json({ error: 'Work submission not found.' });
  if (task.status !== 'pending_review') return res.status(409).json({ error: 'This work submission has already been reviewed.' });
  const decision = String(req.body?.decision || '');
  const reason = String(req.body?.reason || '').trim().slice(0, 1000);
  if (!['approved', 'rejected'].includes(decision)) return res.status(400).json({ error: 'Choose approved or rejected.' });
  if (decision === 'rejected' && !reason) return res.status(400).json({ error: 'Provide a reason for rejecting work evidence.' });
  dbRun(`UPDATE community_work_submissions SET status = ?, admin_reason = ?,
    reviewed_by = ?, reviewed_at = CURRENT_TIMESTAMP, updated_at = CURRENT_TIMESTAMP WHERE id = ?`,
  [decision, decision === 'rejected' ? reason : '', req.admin.id, task.id]);
  createNotification(task.customer_id, decision === 'approved' ? 'Work evidence approved' : 'Work evidence needs attention',
    decision === 'approved' ? `Your ${task.task_slot} work evidence was approved.`
      : `Your ${task.task_slot} work evidence was not approved: ${reason}`,
    decision === 'approved' ? 'success' : 'warning');
  createAuditLog('community_admin.work.reviewed', 'admin', req.admin.id, { submissionId: task.id, decision, reason });
  persistDatabase();
  res.json({ ok: true, status: decision });
});

app.post('/api/admin/community-program/applications/:applicationId/promote', requireAdmin, (req, res) => {
  const application = dbGet(`SELECT * FROM community_admin_applications
    WHERE id = ? AND status = 'active' AND term_expires_at > ?`,
  [req.params.applicationId, new Date().toISOString()]);
  if (!application) return res.status(404).json({ error: 'Active community admin application not found.' });
  const currentRank = Number(application.current_rank);
  if (currentRank >= 6) return res.status(409).json({ error: 'Rank 6 is the highest rank.' });
  const settings = getCommunityProgramSettings();
  const approvedTasks = Number(dbGet(`SELECT COUNT(*) AS count FROM community_work_submissions
    WHERE application_id = ? AND status = 'approved' AND rank_at_submission = ?`,
  [application.id, currentRank]).count);
  if (approvedTasks < settings.promotionTaskThreshold) {
    return res.status(409).json({ error: `At least ${settings.promotionTaskThreshold} approved tasks at Rank ${currentRank} are required.` });
  }
  const nextRank = currentRank + 1;
  const effectiveAt = new Date().toISOString();
  dbTx(() => {
    dbRun(`UPDATE community_admin_applications SET current_rank = ?, rank_started_at = ?,
      updated_at = CURRENT_TIMESTAMP WHERE id = ?`,
    [nextRank, effectiveAt, application.id]);
    dbRun(`INSERT INTO community_rank_history (id, application_id, customer_id, rank, effective_at, approved_by)
      VALUES (?, ?, ?, ?, ?, ?)`,
    [crypto.randomUUID(), application.id, application.customer_id, nextRank, effectiveAt, req.admin.id]);
    createAuditLog('community_admin.rank_promoted', 'admin', req.admin.id, {
      applicationId: application.id,
      fromRank: currentRank,
      toRank: nextRank,
      approvedTasks,
    });
  });
  createNotification(application.customer_id, `Promoted to Rank ${nextRank}`, `Your Rank ${nextRank} promotion was approved. The new rank payment applies to eligible future payroll periods.`, 'success');
  persistDatabase();
  res.json({ ok: true, rank: nextRank, payment: settings.rankPayments[nextRank] });
});

app.get('/api/admin/community-program/payroll', requireAdmin, (req, res) => {
  const payrollMonth = String(req.query.month || '');
  if (!/^\d{4}-\d{2}$/.test(payrollMonth)) return res.status(400).json({ error: 'Choose a payroll month in YYYY-MM format.' });
  let monthRange;
  try {
    monthRange = getLagosMonthRange(payrollMonth);
  } catch (error) {
    return res.status(400).json({ error: 'Choose a valid payroll month.' });
  }
  if (payrollMonth >= getLagosDate().slice(0, 7)) return res.status(400).json({ error: 'Payroll can be processed after the month has ended.' });
  const apps = dbAll(`SELECT * FROM community_admin_applications
    WHERE approved_at IS NOT NULL AND approved_at < ? AND term_expires_at > ?
      AND status IN ('active', 'expired')`,
  [monthRange.nextMonthStart, monthRange.monthStart]);
  const settings = getCommunityProgramSettings();
  const results = apps.map((application) => {
    const history = dbGet(`SELECT rank FROM community_rank_history
      WHERE application_id = ? AND effective_at < ? ORDER BY effective_at DESC LIMIT 1`,
    [application.id, monthRange.nextMonthStart]);
    if (!history) return null;
    const rank = Number(history.rank);
    const approvedTaskCount = Number(dbGet(`SELECT COUNT(*) AS count FROM community_work_submissions
      WHERE application_id = ? AND status = 'approved'
        AND task_date >= ? AND task_date < ?`,
    [application.id, monthRange.startDate, monthRange.nextDate]).count);
    const payment = getMonthlyCommunityPayment({ settings, rank, approvedTaskCount });
    const answers = decryptJson(application.encrypted_payload, getLoanEncryptionKey());
    const existing = dbGet('SELECT id, total_payment FROM community_salary_payments WHERE customer_id = ? AND payroll_month = ?', [application.customer_id, payrollMonth]);
    return {
      applicationId: application.id,
      customerId: application.customer_id,
      fullName: answers.fullName,
      whatsappGroup: answers.whatsappGroup,
      rank,
      payrollMonth,
      ...payment,
      paid: Boolean(existing),
      alreadyPaidAmount: existing ? Number(existing.total_payment) : null,
    };
  }).filter(Boolean);
  res.json({
    month: payrollMonth,
    rankPayments: settings.rankPayments,
    additionalEarningsEnabled: Boolean(settings.bonusPerApprovedTask),
    bonusRuleDescription: settings.bonusRuleDescription,
    maximumTotalMonthly: settings.maximumTotalMonthly,
    members: results,
  });
});

app.post('/api/admin/community-program/payroll/:applicationId/process', requireAdmin, (req, res) => {
  const payrollMonth = String(req.body?.month || '');
  if (!/^\d{4}-\d{2}$/.test(payrollMonth)) return res.status(400).json({ error: 'Choose a payroll month in YYYY-MM format.' });
  let monthRange;
  try {
    monthRange = getLagosMonthRange(payrollMonth);
  } catch (error) {
    return res.status(400).json({ error: 'Choose a valid payroll month.' });
  }
  if (payrollMonth >= getLagosDate().slice(0, 7)) return res.status(400).json({ error: 'Payroll can be processed after the month has ended.' });
  if (req.body?.confirmWorkVerified !== true || req.body?.confirmFundsAvailable !== true) {
    return res.status(400).json({ error: 'Confirm that the work was reviewed and payroll funds are available.' });
  }
  const application = dbGet(`SELECT * FROM community_admin_applications
    WHERE id = ? AND approved_at IS NOT NULL AND approved_at < ? AND term_expires_at > ?
      AND status IN ('active', 'expired')`,
  [req.params.applicationId, monthRange.nextMonthStart, monthRange.monthStart]);
  if (!application) return res.status(404).json({ error: 'No eligible community member was active during this payroll month.' });
  if (dbGet('SELECT id FROM community_salary_payments WHERE customer_id = ? AND payroll_month = ?', [application.customer_id, payrollMonth])) {
    return res.status(409).json({ error: 'This member has already been paid for this month.' });
  }
  const history = dbGet(`SELECT rank FROM community_rank_history
    WHERE application_id = ? AND effective_at < ? ORDER BY effective_at DESC LIMIT 1`,
  [application.id, monthRange.nextMonthStart]);
  if (!history) return res.status(409).json({ error: 'No approved rank was active for this month.' });
  const settings = getCommunityProgramSettings();
  const approvedTaskCount = Number(dbGet(`SELECT COUNT(*) AS count FROM community_work_submissions
    WHERE application_id = ? AND status = 'approved'
      AND task_date >= ? AND task_date < ?`,
  [application.id, monthRange.startDate, monthRange.nextDate]).count);
  if (approvedTaskCount < 1) return res.status(409).json({ error: 'At least one admin-approved work task is required before payroll approval.' });
  const rank = Number(history.rank);
  const payment = getMonthlyCommunityPayment({ settings, rank, approvedTaskCount });
  const account = dbGet('SELECT * FROM accounts WHERE customer_id = ?', [application.customer_id]);
  if (!account || account.status !== 'active') return res.status(409).json({ error: 'The member Apex wallet is not active.' });
  const answers = decryptJson(application.encrypted_payload, getLoanEncryptionKey());
  const updatedBalance = Number(account.balance) + payment.totalPayment;
  const reference = generateReference('SAL');
  const paymentId = crypto.randomUUID();
  dbTx(() => {
    dbRun(`INSERT INTO community_salary_payments
      (id, application_id, customer_id, payroll_month, rank, rank_payment,
       approved_task_count, additional_payment, total_payment, transaction_reference, approved_by)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    [paymentId, application.id, application.customer_id, payrollMonth, rank,
      payment.rankPayment, payment.approvedTaskCount, payment.additionalPayment,
      payment.totalPayment, reference, req.admin.id]);
    dbRun('UPDATE accounts SET balance = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?', [updatedBalance, account.id]);
    dbRun(`INSERT INTO ledger_entries
      (id, customer_id, account_id, entry_type, direction, amount, balance_after,
       transaction_reference, reference, metadata)
      VALUES (?, ?, ?, 'community_salary', 'in', ?, ?, ?, ?, ?)`,
    [crypto.randomUUID(), application.customer_id, account.id, payment.totalPayment,
      updatedBalance, reference, payrollMonth, JSON.stringify({
        applicationId: application.id,
        payrollMonth,
        rank,
        rankPayment: payment.rankPayment,
        approvedTaskCount,
        additionalPayment: payment.additionalPayment,
      })]);
    createNotification(application.customer_id, 'Community monthly pay credited',
      `₦${payment.totalPayment.toLocaleString()} for ${payrollMonth} was credited to your Apex wallet. Rank pay: ₦${payment.rankPayment.toLocaleString()}${payment.additionalPayment ? `; approved-task earnings: ₦${payment.additionalPayment.toLocaleString()}` : ''}.`,
      'success');
    createAuditLog('community_admin.payroll.credited', 'admin', req.admin.id, {
      applicationId: application.id,
      payrollMonth,
      rank,
      amount: payment.totalPayment,
      approvedTaskCount,
      group: answers.whatsappGroup,
    });
  });
  persistDatabase();
  res.status(201).json({ ok: true, payment: { ...payment, payrollMonth, balance: updatedBalance } });
});

app.get('/api/admin/aid', requireAdmin, (req, res) => {
  const applications = dbAll(`SELECT * FROM aid_applications ORDER BY created_at DESC LIMIT 200`)
    .map((application) => ({
      id: application.id,
      customerId: application.customer_id,
      aidType: application.aid_type,
      status: application.status,
      requestedAmount: application.requested_amount,
      approvedInvoiceAmount: application.approved_invoice_amount,
      awardAmount: application.award_amount,
      repaymentTotal: application.repayment_total,
      schedule: JSON.parse(application.repayment_schedule_json || '[]'),
      adminReason: application.admin_reason,
      answers: decryptJson(application.encrypted_payload, getLoanEncryptionKey()),
      documents: JSON.parse(application.documents_json || '[]').map(({ id, type, verificationStatus }) => ({ id, type, verificationStatus })),
      createdAt: application.created_at,
    }));
  res.json({ applications });
});

app.get('/api/admin/aid/applications/:applicationId/document/:documentId', requireAdmin, (req, res) => {
  const application = dbGet('SELECT * FROM aid_applications WHERE id = ?', [req.params.applicationId]);
  if (!application) return res.status(404).json({ error: 'Assistance application not found.' });
  const documents = JSON.parse(application.documents_json || '[]');
  const document = documents.find((item) => item.id === req.params.documentId);
  if (!document) return res.status(404).json({ error: 'Assistance document not found.' });
  const filePath = path.join(loanDocumentDir, document.fileName);
  if (!fs.existsSync(filePath)) return res.status(404).json({ error: 'Assistance document file not found.' });
  try {
    const bytes = decryptBytes(fs.readFileSync(filePath), getLoanEncryptionKey());
    res.set({
      'Content-Type': document.mimeType,
      'Content-Disposition': 'inline',
      'Cache-Control': 'no-store, max-age=0',
      'X-Content-Type-Options': 'nosniff',
    });
    res.send(bytes);
  } catch (error) {
    res.status(500).json({ error: 'Assistance document could not be decrypted.' });
  }
});

app.post('/api/admin/aid/applications/:applicationId/documents/:documentId/verification', requireAdmin, (req, res) => {
  const application = dbGet('SELECT * FROM aid_applications WHERE id = ?', [req.params.applicationId]);
  if (!application) return res.status(404).json({ error: 'Assistance application not found.' });
  const decision = String(req.body?.decision || '');
  const reason = String(req.body?.reason || '').trim().slice(0, 500);
  if (!['verified', 'rejected'].includes(decision)) return res.status(400).json({ error: 'Choose verified or rejected.' });
  if (decision === 'rejected' && !reason) return res.status(400).json({ error: 'Provide a reason for rejecting the document.' });
  const documents = JSON.parse(application.documents_json || '[]');
  const document = documents.find((item) => item.id === req.params.documentId);
  if (!document) return res.status(404).json({ error: 'Assistance document not found.' });
  document.verificationStatus = decision;
  document.verificationReason = decision === 'rejected' ? reason : '';
  dbRun(`UPDATE aid_applications SET documents_json = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?`,
    [JSON.stringify(documents), application.id]);
  createAuditLog('aid.document.verified', 'admin', req.admin.id, { applicationId: application.id, documentType: document.type, decision });
  persistDatabase();
  res.json({ ok: true, document: { id: document.id, type: document.type, verificationStatus: decision } });
});

app.post('/api/admin/aid/applications/:applicationId/decision', requireAdmin, (req, res) => {
  const application = dbGet('SELECT * FROM aid_applications WHERE id = ?', [req.params.applicationId]);
  if (!application) return res.status(404).json({ error: 'Assistance application not found.' });
  const decision = String(req.body?.decision || '');
  const reason = String(req.body?.reason || '').trim().slice(0, 1000);
  if (!['shortlisted', 'more_information_required', 'rejected', 'approved'].includes(decision)) {
    return res.status(400).json({ error: 'Choose shortlisted, more_information_required, rejected, or approved.' });
  }
  if (['rejected', 'more_information_required'].includes(decision) && !reason) {
    return res.status(400).json({ error: 'Provide a reason for this decision.' });
  }
  if (application.status === 'accepted' || application.status === 'disbursed') {
    return res.status(409).json({ error: 'An accepted or disbursed assistance application cannot be changed.' });
  }
  if (decision !== 'approved') {
    dbRun(`UPDATE aid_applications SET status = ?, admin_reason = ?, admin_decided_by = ?,
      admin_decided_at = CURRENT_TIMESTAMP, updated_at = CURRENT_TIMESTAMP WHERE id = ?`,
    [decision, reason || (decision === 'shortlisted' ? 'Shortlisted for review; not a funding approval.' : ''), req.admin.id, application.id]);
    createNotification(application.customer_id, decision === 'shortlisted' ? 'Assistance application shortlisted' : 'Assistance application update',
      decision === 'shortlisted'
        ? 'Your application was shortlisted for further review. This is not a funding approval.'
        : decision === 'rejected' ? `Your application was not approved: ${reason}` : `More information is required: ${reason}`,
      decision === 'shortlisted' ? 'info' : 'warning');
    createAuditLog('aid.application.decided', 'admin', req.admin.id, { applicationId: application.id, decision, reason });
    persistDatabase();
    return res.json({ ok: true, status: decision });
  }

  const documents = JSON.parse(application.documents_json || '[]');
  if (documents.some((document) => document.verificationStatus !== 'verified')) {
    return res.status(409).json({ error: 'Every required supporting document must be verified before approval.' });
  }
  const disbursementDate = String(req.body?.plannedDisbursementDate || '');
  if (!/^\d{4}-\d{2}-\d{2}$/.test(disbursementDate)) {
    return res.status(400).json({ error: 'Choose a planned disbursement date so the exact repayment schedule can be shown before acceptance.' });
  }
  const plannedDate = new Date(`${disbursementDate}T00:00:00.000Z`);
  if (!Number.isFinite(plannedDate.getTime()) || plannedDate.toISOString().slice(0, 10) !== disbursementDate
    || plannedDate.getTime() < Date.now() - 86400000) {
    return res.status(400).json({ error: 'Choose a valid current or future disbursement date.' });
  }
  let awardAmount;
  let repaymentTotal;
  let schedule;
  let dueAt;
  if (application.aid_type === 'school_fee') {
    const invoiceAmount = Number(req.body?.approvedInvoiceAmount);
    if (!Number.isSafeInteger(invoiceAmount) || invoiceAmount <= 0 || invoiceAmount > Number(application.requested_amount)) {
      return res.status(400).json({ error: 'Enter a verified invoice amount not exceeding the requested amount.' });
    }
    const terms = getSchoolFeeAdvanceTerms(invoiceAmount);
    awardAmount = terms.apexAdvance;
    repaymentTotal = terms.repaymentTotal;
    schedule = createMonthlyInstallments(repaymentTotal, 5, plannedDate.toISOString());
    dueAt = schedule[schedule.length - 1].dueAt;
    dbRun(`UPDATE aid_applications SET status = 'approved', approved_invoice_amount = ?,
      award_amount = ?, repayment_total = ?, repayment_schedule_json = ?, planned_disbursement_at = ?,
      admin_reason = ?, admin_decided_by = ?, admin_decided_at = CURRENT_TIMESTAMP,
      updated_at = CURRENT_TIMESTAMP WHERE id = ?`,
    [invoiceAmount, awardAmount, repaymentTotal, JSON.stringify(schedule), plannedDate.toISOString(),
      reason || 'Approved for a 30% direct-to-school advance; the student repays that advance in five installments.', req.admin.id, application.id]);
  } else {
    awardAmount = 1200;
    repaymentTotal = 1200;
    schedule = [{
      installment: 1,
      amount: 1200,
      dueAt: addCalendarMonths(plannedDate.toISOString(), 2),
      amountPaid: 0,
    }];
    dueAt = schedule[0].dueAt;
    dbRun(`UPDATE aid_applications SET status = 'approved', approved_invoice_amount = ?,
      award_amount = ?, repayment_total = ?, repayment_schedule_json = ?, planned_disbursement_at = ?,
      admin_reason = ?, admin_decided_by = ?, admin_decided_at = CURRENT_TIMESTAMP,
      updated_at = CURRENT_TIMESTAMP WHERE id = ?`,
    [1200, awardAmount, repaymentTotal, JSON.stringify(schedule), plannedDate.toISOString(),
      reason || 'Approved as a repayable ₦1,200 advance due within two months.', req.admin.id, application.id]);
  }
  createNotification(application.customer_id, 'Assistance selected for approval', `Your application has been approved subject to your acceptance of the disclosed repayment schedule. Planned disbursement: ${disbursementDate}.`, 'info');
  createAuditLog('aid.application.approved', 'admin', req.admin.id, { applicationId: application.id, aidType: application.aid_type, awardAmount, repaymentTotal, dueAt });
  persistDatabase();
  res.json({ ok: true, status: 'approved', awardAmount, repaymentTotal, schedule, dueAt, plannedDisbursementDate: disbursementDate });
});

app.post('/api/admin/aid/applications/:applicationId/reschedule', requireAdmin, (req, res) => {
  const application = dbGet('SELECT * FROM aid_applications WHERE id = ?', [req.params.applicationId]);
  if (!application) return res.status(404).json({ error: 'Assistance application not found.' });
  if (application.status !== 'accepted') return res.status(409).json({ error: 'Only accepted terms may be rescheduled.' });
  const disbursementDate = String(req.body?.plannedDisbursementDate || '');
  if (!/^\d{4}-\d{2}-\d{2}$/.test(disbursementDate)) return res.status(400).json({ error: 'Choose a planned disbursement date.' });
  const plannedDate = new Date(`${disbursementDate}T00:00:00.000Z`);
  if (!Number.isFinite(plannedDate.getTime()) || plannedDate.toISOString().slice(0, 10) !== disbursementDate
    || plannedDate.getTime() < Date.now() - 86400000) {
    return res.status(400).json({ error: 'Choose a valid current or future disbursement date.' });
  }
  const total = Number(application.repayment_total);
  const schedule = application.aid_type === 'school_fee'
    ? createMonthlyInstallments(total, 5, plannedDate.toISOString())
    : [{ installment: 1, amount: total, dueAt: addCalendarMonths(plannedDate.toISOString(), 2), amountPaid: 0 }];
  const dueAt = schedule[schedule.length - 1].dueAt;
  dbRun(`UPDATE aid_applications SET status = 'approved', customer_terms_accepted_at = NULL,
    planned_disbursement_at = ?, repayment_schedule_json = ?, updated_at = CURRENT_TIMESTAMP
    WHERE id = ?`,
  [plannedDate.toISOString(), JSON.stringify(schedule), application.id]);
  createNotification(application.customer_id, 'Assistance date updated',
    `The planned payment date changed to ${disbursementDate}. Review and accept the updated repayment schedule again.`,
    'warning');
  createAuditLog('aid.application.rescheduled', 'admin', req.admin.id, { applicationId: application.id, plannedDisbursementDate: disbursementDate });
  persistDatabase();
  res.json({ ok: true, schedule, dueAt, plannedDisbursementDate: disbursementDate });
});

app.post('/api/admin/aid/applications/:applicationId/disburse', requireAdmin, (req, res) => {
  const application = dbGet('SELECT * FROM aid_applications WHERE id = ?', [req.params.applicationId]);
  if (!application) return res.status(404).json({ error: 'Assistance application not found.' });
  if (application.status !== 'accepted' || !application.customer_terms_accepted_at) {
    return res.status(409).json({ error: 'The customer must accept the exact repayment terms before disbursement.' });
  }
  if (dbGet('SELECT id FROM aid_awards WHERE application_id = ?', [application.id])) {
    return res.status(409).json({ error: 'This assistance has already been disbursed.' });
  }
  if (String(application.planned_disbursement_at || '').slice(0, 10) !== getLagosDate()) {
    return res.status(409).json({ error: 'Today is not the agreed disbursement date. Reschedule to update the installment due dates and obtain customer acceptance again.' });
  }
  const paymentReference = String(req.body?.paymentReference || '').trim().slice(0, 100);
  if (paymentReference.length < 3) return res.status(400).json({ error: 'Enter the completed payment reference.' });
  if (req.body?.confirmPaid !== true) return res.status(400).json({ error: 'Confirm that the school or customer was paid from available funds.' });
  const principal = Number(application.award_amount);
  const repaymentTotal = Number(application.repayment_total);
  const schedule = JSON.parse(application.repayment_schedule_json || '[]');
  const dueAt = schedule.length ? schedule[schedule.length - 1].dueAt : addCalendarMonths(application.planned_disbursement_at, 2);
  const actualDisbursementDate = new Date().toISOString();
  const awardId = crypto.randomUUID();
  let account = null;
  let updatedBalance = null;
  if (application.aid_type === 'allowance') {
    account = dbGet('SELECT * FROM accounts WHERE customer_id = ?', [application.customer_id]);
    if (!account || account.status !== 'active') return res.status(409).json({ error: 'Customer wallet is not active.' });
    updatedBalance = Number(account.balance) + principal;
  }
  dbTx(() => {
    dbRun(`INSERT INTO aid_awards
      (id, application_id, customer_id, aid_type, principal, repayment_total, due_at,
       installment_schedule_json, status, disbursed_at, authorized_by)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'active', ?, ?)`,
    [awardId, application.id, application.customer_id, application.aid_type, principal,
      repaymentTotal, dueAt, JSON.stringify(schedule), actualDisbursementDate, req.admin.id]);
    if (account) {
      dbRun('UPDATE accounts SET balance = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?', [updatedBalance, account.id]);
      dbRun(`INSERT INTO ledger_entries
        (id, customer_id, account_id, entry_type, direction, amount, balance_after,
         transaction_reference, reference, metadata)
        VALUES (?, ?, ?, 'student_allowance_advance', 'in', ?, ?, ?, ?, ?)`,
      [crypto.randomUUID(), application.customer_id, account.id, principal,
        updatedBalance, generateReference('ALLOW'), paymentReference,
        JSON.stringify({ awardId, repaymentTotal, dueAt })]);
    }
    dbRun(`UPDATE aid_applications SET status = 'disbursed', disbursement_reference = ?,
      updated_at = CURRENT_TIMESTAMP WHERE id = ?`, [paymentReference, application.id]);
    createNotification(application.customer_id, 'Education assistance disbursed',
      application.aid_type === 'school_fee'
        ? `Apex recorded a direct school payment reference. The ₦${repaymentTotal.toLocaleString()} advance is repayable in five no-fee installments; see your schedule.`
        : `₦1,200 was credited to your wallet as a repayable advance due by ${new Date(dueAt).toLocaleDateString()}.`,
      'success');
    createAuditLog('aid.application.disbursed', 'admin', req.admin.id, {
      applicationId: application.id,
      awardId,
      aidType: application.aid_type,
      principal,
      paymentReference,
    });
  });
  persistDatabase();
  res.status(201).json({ ok: true, awardId, balance: updatedBalance, principal, repaymentTotal, dueAt, paymentReference });
});

app.get('/api/admin/loans', requireAdmin, (req, res) => {
  const applications = dbAll(`SELECT l.*, c.full_name, c.phone, c.email, c.created_at AS registered_at,
      a.account_number
    FROM loan_applications l
    JOIN customers c ON c.id = l.customer_id
    LEFT JOIN accounts a ON a.customer_id = c.id
    ORDER BY l.created_at DESC`);
  res.json({ applications: applications.map((application) => ({
    ...getPublicLoanApplication(application),
    fullName: application.full_name,
    phone: application.phone,
    email: application.email,
    accountNumber: application.account_number,
    registeredAt: application.registered_at,
  })) });
});

app.get('/api/admin/loans/applications/:applicationId/full', requireAdmin, (req, res) => {
  const application = dbGet(`SELECT l.*, c.full_name, c.phone, c.email, c.created_at AS registered_at,
      a.account_number
    FROM loan_applications l
    JOIN customers c ON c.id = l.customer_id
    LEFT JOIN accounts a ON a.customer_id = c.id
    WHERE l.id = ?`, [req.params.applicationId]);
  if (!application) return res.status(404).json({ error: 'Loan application not found.' });
  try {
    const payload = decryptJson(application.encrypted_payload, getLoanEncryptionKey());
    res.json({
      application: getPublicLoanApplication(application),
      customer: {
        fullName: application.full_name,
        phone: application.phone,
        email: application.email,
        accountNumber: application.account_number,
        registeredAt: application.registered_at,
      },
      answers: payload,
    });
  } catch (error) {
    res.status(500).json({ error: 'The protected loan application could not be decrypted.' });
  }
});

app.get('/api/admin/loans/applications/:applicationId/document/:documentId', requireAdmin, (req, res) => {
  const application = dbGet('SELECT * FROM loan_applications WHERE id = ?', [req.params.applicationId]);
  if (!application) return res.status(404).json({ error: 'Loan application not found.' });
  const documents = getApplicationDocuments(application);
  const document = documents.find((item) => item.id === req.params.documentId);
  if (!document) return res.status(404).json({ error: 'Loan document not found.' });
  const filePath = path.join(loanDocumentDir, document.fileName);
  if (!fs.existsSync(filePath)) return res.status(404).json({ error: 'Loan document file not found.' });
  try {
    const key = getLoanEncryptionKey();
    const encrypted = fs.readFileSync(filePath);
    const bytes = decryptBytes(encrypted, key);
    res.set({
      'Content-Type': document.originalMimeType,
      'Content-Disposition': 'inline',
      'Cache-Control': 'no-store, max-age=0',
      'X-Content-Type-Options': 'nosniff',
    });
    res.send(bytes);
  } catch (error) {
    res.status(500).json({ error: 'Loan document could not be decrypted.' });
  }
});

app.post('/api/admin/loans/applications/:applicationId/documents/:documentId/verification', requireAdmin, (req, res) => {
  const application = dbGet('SELECT * FROM loan_applications WHERE id = ?', [req.params.applicationId]);
  if (!application) return res.status(404).json({ error: 'Loan application not found.' });
  const decision = String(req.body?.decision || '');
  const reason = String(req.body?.reason || '').trim().slice(0, 500);
  if (!['verified', 'rejected'].includes(decision)) {
    return res.status(400).json({ error: 'Choose verified or rejected.' });
  }
  if (decision === 'rejected' && !reason) return res.status(400).json({ error: 'Provide a reason for rejecting the document.' });
  const documents = getApplicationDocuments(application);
  const document = documents.find((item) => item.id === req.params.documentId);
  if (!document) return res.status(404).json({ error: 'Loan document not found.' });
  document.verificationStatus = decision;
  document.verificationReason = decision === 'rejected' ? reason : '';
  dbRun(`UPDATE loan_applications SET documents_json = ?, updated_at = CURRENT_TIMESTAMP
    WHERE id = ?`, [JSON.stringify(documents), application.id]);
  createAuditLog('loan.document.verified', 'admin', req.admin.id, {
    applicationId: application.id,
    documentType: document.type,
    decision,
  });
  persistDatabase();
  res.json({ ok: true, document: { id: document.id, type: document.type, verificationStatus: decision } });
});

app.post('/api/admin/loans/applications/:applicationId/assess', requireAdmin, async (req, res) => {
  const application = dbGet('SELECT * FROM loan_applications WHERE id = ?', [req.params.applicationId]);
  if (!application) return res.status(404).json({ error: 'Loan application not found.' });
  let assessment;
  try {
    assessment = await assessLoanApplication(application);
  } catch (error) {
    console.error('Loan application assessment failed:', error.message);
    return res.status(500).json({ error: 'The application could not be assessed. Verify the encrypted record and try again.' });
  }
  createAuditLog('loan.application.ai_assessed', 'admin', req.admin.id, {
    applicationId: application.id,
    recommendation: assessment.recommendation,
  });
  persistDatabase();
  res.json({ ok: true, ...assessment });
});

app.post('/api/admin/loans/applications/:applicationId/decision', requireAdmin, (req, res) => {
  const application = dbGet('SELECT * FROM loan_applications WHERE id = ?', [req.params.applicationId]);
  if (!application) return res.status(404).json({ error: 'Loan application not found.' });
  const decision = String(req.body?.decision || '').toLowerCase();
  const reason = String(req.body?.reason || '').trim().slice(0, 1000);
  if (!['approved', 'rejected', 'more_information_required'].includes(decision)) {
    return res.status(400).json({ error: 'Choose approved, rejected, or more_information_required.' });
  }
  if (!reason) return res.status(400).json({ error: 'Provide an authorized lending decision reason.' });
  const eligibility = JSON.parse(application.eligibility_json || '{}');
  if (decision === 'approved' && (!eligibility.eligible
    || eligibility.requiredDocumentsVerified !== true
    || application.ai_recommendation === 'REJECTED')) {
    return res.status(409).json({ error: 'This application cannot be approved because mandatory eligibility or documents are not satisfied.' });
  }
  dbRun(`UPDATE loan_applications SET status = ?, admin_decision = ?, admin_reason = ?,
      admin_decided_by = ?, admin_decided_at = CURRENT_TIMESTAMP, updated_at = CURRENT_TIMESTAMP
      WHERE id = ?`,
    [decision === 'approved' ? 'approved' : decision === 'rejected' ? 'rejected' : 'more_information_required',
      decision, reason, req.admin.id, application.id]);
  const customerId = application.customer_id;
  createNotification(customerId, 'Loan application decision',
    decision === 'approved'
      ? 'Your loan application was approved. Review and accept the disclosed terms before disbursement.'
      : decision === 'rejected'
        ? `Your loan application was rejected: ${reason}`
        : `More information is required: ${reason}`,
    decision === 'approved' ? 'success' : 'warning');
  createAuditLog('loan.application.admin_decided', 'admin', req.admin.id, { applicationId: application.id, decision, reason });
  persistDatabase();
  res.json({ ok: true, status: decision });
});

app.post('/api/admin/loans/applications/:applicationId/disburse', requireAdmin, (req, res) => {
  const application = dbGet('SELECT * FROM loan_applications WHERE id = ?', [req.params.applicationId]);
  if (!application) return res.status(404).json({ error: 'Loan application not found.' });
  if (application.admin_decision !== 'approved' || application.status !== 'accepted'
    || !application.customer_terms_accepted_at) {
    return res.status(409).json({ error: 'The approved application must have accepted terms before disbursement.' });
  }
  const existing = dbGet('SELECT id FROM loans WHERE application_id = ?', [application.id]);
  if (existing) return res.status(409).json({ error: 'This loan has already been disbursed.' });
  const terms = JSON.parse(application.terms_json || '{}');
  const account = dbGet('SELECT * FROM accounts WHERE customer_id = ?', [application.customer_id]);
  if (!account || account.status !== 'active') return res.status(409).json({ error: 'Customer wallet is not active.' });
  if (req.body?.confirmDisbursement !== true) return res.status(400).json({ error: 'Confirm the authorized disbursement.' });
  const dueAt = new Date(Date.now() + Number(terms.repaymentDays) * 86400000).toISOString();
  const loanId = crypto.randomUUID();
  const newBalance = Number(account.balance) + Number(terms.principal);
  const reference = generateReference('LOAN');
  dbTx(() => {
    dbRun(`INSERT INTO loans
      (id, customer_id, application_id, principal, repayment_amount, due_at, status, authorized_by, disbursed_at)
      VALUES (?, ?, ?, ?, ?, ?, 'active', ?, CURRENT_TIMESTAMP)`,
      [loanId, application.customer_id, application.id, terms.principal, terms.repaymentAmount, dueAt, req.admin.id]);
    dbRun('UPDATE accounts SET balance = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?', [newBalance, account.id]);
    dbRun(`INSERT INTO ledger_entries
      (id, customer_id, account_id, entry_type, direction, amount, balance_after,
       transaction_reference, reference, metadata)
      VALUES (?, ?, ?, 'loan_disbursement', 'in', ?, ?, ?, 'LOAN_DISBURSEMENT', ?)`,
      [crypto.randomUUID(), application.customer_id, account.id, terms.principal, newBalance,
        reference, JSON.stringify({ loanId, applicationId: application.id, dueAt })]);
    dbRun(`UPDATE loan_applications SET status = 'disbursed', updated_at = CURRENT_TIMESTAMP WHERE id = ?`,
      [application.id]);
    createNotification(application.customer_id, 'Apex loan disbursed',
      `₦${terms.principal.toLocaleString()} was added to your wallet. Repay ₦${terms.repaymentAmount.toLocaleString()} by ${new Date(dueAt).toLocaleString()}.`,
      'success');
    createAuditLog('loan.disbursed', 'admin', req.admin.id, { applicationId: application.id, loanId, principal: terms.principal, dueAt });
  });
  persistDatabase();
  res.status(201).json({ ok: true, loanId, balance: newBalance, principal: terms.principal, repaymentAmount: terms.repaymentAmount, dueAt });
});
app.get('/customer', (req, res) => {
  const filePath = path.join(publicDir, 'customer.html');
  res.type('html').send(fs.readFileSync(filePath, 'utf8'));
});

app.get('/admin', (req, res) => {
  const filePath = path.join(publicDir, 'admin.html');
  res.type('html').send(fs.readFileSync(filePath, 'utf8'));
});

app.get('/', (req, res) => {
  res.redirect('/customer');
});

app.use((err, req, res, next) => {
  console.error(err);
  res.status(500).json({ error: 'Unexpected server error.' });
});

initSqlJs().then((SQL) => {
  SQLDatabase = new SQL.Database(fs.existsSync(dbPath) ? fs.readFileSync(dbPath) : undefined);
  ensureSeedData();
  try {
    ensureLoanEncryptionKey();
  } catch (error) {
    console.error(error.message);
    process.exit(1);
  }

  try {
    processLoanReminders();
  } catch (error) {
    console.error('Loan reminders could not be processed:', error.message);
  }
  const loanReminderInterval = setInterval(() => {
    try {
      processLoanReminders();
    } catch (error) {
      console.error('Loan reminders could not be processed:', error.message);
    }
  }, 60 * 60 * 1000);
  loanReminderInterval.unref();

  app.listen(PORT, () => {
    console.log(`Apex Bank backend running on http://localhost:${PORT}`);
  });
}).catch((error) => {
  console.error('SQL.js failed to initialize:', error);
  process.exit(1);
});

