const INITIAL_LOAN = Object.freeze({ principal: 300, repaymentAmount: 600, repaymentDays: 7 });
const LOYAL_CUSTOMER_LOAN = Object.freeze({ principal: 500, repaymentAmount: 1000, repaymentDays: 7 });
const LOYALTY_REPAYMENT_COUNT = 20;
const MIN_BANKING_DAYS = 60;

function getLoanTerms(successfulRepayments) {
  return Number(successfulRepayments) >= LOYALTY_REPAYMENT_COUNT
    ? { ...LOYAL_CUSTOMER_LOAN, successfulRepayments: Number(successfulRepayments) }
    : { ...INITIAL_LOAN, successfulRepayments: Number(successfulRepayments) };
}

function getLoanReminderType(dueAt, now = Date.now()) {
  const dueTimestamp = Date.parse(String(dueAt || ''));
  if (!Number.isFinite(dueTimestamp)) return null;
  if (now >= dueTimestamp) return 'overdue';
  return now >= dueTimestamp - 86400000 ? 'due_soon' : null;
}

function getBankingAgeDays(registeredAt, now = Date.now()) {
  const timestamp = Date.parse(String(registeredAt || '').replace(' ', 'T') + (String(registeredAt || '').includes('Z') ? '' : 'Z'));
  if (!Number.isFinite(timestamp)) return null;
  return Math.max(0, Math.floor((now - timestamp) / 86400000));
}

function getLoanEligibility({ registeredAt, accountStatus, documentStatuses = [], now = Date.now() }) {
  const bankingDays = getBankingAgeDays(registeredAt, now);
  const minimumPeriodMet = bankingDays !== null && bankingDays >= MIN_BANKING_DAYS;
  const accountActive = accountStatus === 'active';
  const requiredDocuments = ['identity', 'proof_of_address', 'income_evidence'];
  const documentsByType = new Map(documentStatuses.map((document) => [document.type, document.status]));
  const missingDocuments = requiredDocuments.filter((type) => !documentsByType.has(type));
  const unverifiedDocuments = requiredDocuments.filter((type) => (
    documentsByType.has(type) && documentsByType.get(type) !== 'verified'
  ));
  return {
    bankingDays,
    minimumPeriodMet,
    accountActive,
    requiredDocumentsComplete: missingDocuments.length === 0,
    requiredDocumentsVerified: missingDocuments.length === 0 && unverifiedDocuments.length === 0,
    missingDocuments,
    unverifiedDocuments,
    eligible: minimumPeriodMet && accountActive && missingDocuments.length === 0 && unverifiedDocuments.length === 0,
  };
}

function getDailyExecutionLimit(subscription, plans, startOfDay) {
  if (!subscription || !plans[subscription.plan_id]) return { active: false, used: 0, remaining: 0, limit: 0 };
  const plan = plans[subscription.plan_id];
  if (Date.parse(subscription.expires_at) <= Date.now()) return { active: false, used: 0, remaining: 0, limit: plan.dailyLimit };
  const used = Math.max(0, Number(startOfDay || 0));
  return { active: true, used, remaining: Math.max(0, plan.dailyLimit - used), limit: plan.dailyLimit };
}

function getSubscriptionExpiry(plan, purchasedAt) {
  const start = new Date(purchasedAt);
  if (!Number.isFinite(start.getTime())) throw new TypeError('Invalid purchase date.');
  if (plan.durationDays) return new Date(start.getTime() + plan.durationDays * 86400000).toISOString();
  const nextMonth = new Date(start);
  const originalDay = start.getUTCDate();
  nextMonth.setUTCDate(1);
  nextMonth.setUTCMonth(nextMonth.getUTCMonth() + 1);
  const lastDay = new Date(Date.UTC(nextMonth.getUTCFullYear(), nextMonth.getUTCMonth() + 1, 0)).getUTCDate();
  nextMonth.setUTCDate(Math.min(originalDay, lastDay));
  return nextMonth.toISOString();
}

module.exports = {
  INITIAL_LOAN,
  LOYAL_CUSTOMER_LOAN,
  LOYALTY_REPAYMENT_COUNT,
  MIN_BANKING_DAYS,
  getBankingAgeDays,
  getDailyExecutionLimit,
  getLoanEligibility,
  getLoanReminderType,
  getLoanTerms,
  getSubscriptionExpiry,
};
