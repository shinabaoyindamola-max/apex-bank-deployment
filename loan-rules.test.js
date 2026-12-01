const test = require('node:test');
const assert = require('node:assert/strict');
const {
  getBankingAgeDays,
  getLoanEligibility,
  getLoanReminderType,
  getLoanTerms,
  getSubscriptionExpiry,
} = require('../loan-rules');

test('loan amount increases only after 20 successfully repaid loans', () => {
  assert.deepEqual(getLoanTerms(19), { principal: 300, repaymentAmount: 600, repaymentDays: 7, successfulRepayments: 19 });
  assert.deepEqual(getLoanTerms(20), { principal: 500, repaymentAmount: 1000, repaymentDays: 7, successfulRepayments: 20 });
});

test('loan eligibility requires 60 banking days, an active account, and verified required documents', () => {
  const now = Date.parse('2026-03-02T00:00:00.000Z');
  const documents = [
    { type: 'identity', status: 'verified' },
    { type: 'proof_of_address', status: 'verified' },
    { type: 'income_evidence', status: 'verified' },
  ];
  assert.equal(getBankingAgeDays('2026-01-01 00:00:00', now), 60);
  assert.equal(getLoanEligibility({
    registeredAt: '2026-01-01 00:00:00',
    accountStatus: 'active',
    documentStatuses: documents,
    now,
  }).eligible, true);
  assert.equal(getLoanEligibility({
    registeredAt: '2026-01-02 00:00:00',
    accountStatus: 'active',
    documentStatuses: documents,
    now,
  }).minimumPeriodMet, false);
  assert.equal(getLoanEligibility({
    registeredAt: '2026-01-01 00:00:00',
    accountStatus: 'active',
    documentStatuses: documents.map((document) => ({ ...document, status: 'pending' })),
    now,
  }).eligible, false);
});

test('monthly subscription expiry clamps to the last day of the following month', () => {
  assert.equal(
    getSubscriptionExpiry({ durationMonths: 1 }, '2025-01-31T12:00:00.000Z'),
    '2025-02-28T12:00:00.000Z',
  );
  assert.equal(
    getSubscriptionExpiry({ durationDays: 7 }, '2025-01-31T12:00:00.000Z'),
    '2025-02-07T12:00:00.000Z',
  );
});

test('loan reminders trigger within 24 hours before due and after the deadline', () => {
  const dueAt = Date.parse('2026-03-10T12:00:00.000Z');
  assert.equal(getLoanReminderType('2026-03-10T12:00:00.000Z', dueAt - 86400001), null);
  assert.equal(getLoanReminderType('2026-03-10T12:00:00.000Z', dueAt - 86400000), 'due_soon');
  assert.equal(getLoanReminderType('2026-03-10T12:00:00.000Z', dueAt), 'overdue');
  assert.equal(getLoanReminderType('invalid-date', dueAt), null);
});
