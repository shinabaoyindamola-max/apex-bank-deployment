const test = require('node:test');
const assert = require('node:assert/strict');
const {
  DEFAULT_RANK_PAYMENTS,
  createMonthlyInstallments,
  getLagosDate,
  getLagosMonthRange,
  getMonthlyCommunityPayment,
  getSchoolFeeAdvanceTerms,
  validateCommunitySettings,
} = require('../community-program-rules');

test('default community rank payments use the disclosed amounts', () => {
  assert.deepEqual(DEFAULT_RANK_PAYMENTS, [1200, 1224, 1248, 1273, 1299, 1325, 1351]);
});

test('rank advancement settings are ordered and additional earnings need a reachable disclosed rule', () => {
  const base = { rankPayments: [...DEFAULT_RANK_PAYMENTS], promotionTaskThreshold: 3 };
  assert.equal(validateCommunitySettings(base).value.maximumTotalMonthly, 0);
  assert.match(validateCommunitySettings({
    ...base,
    rankPayments: [1200, 1000, 1248, 1273, 1299, 1325, 1351],
  }).error, /greater than the previous/);
  assert.match(validateCommunitySettings({
    ...base,
    bonusPerApprovedTask: 100,
    maximumTotalMonthly: 60000,
    bonusRuleDescription: 'Complete verified work',
  }).error, /cannot reach/);
  assert.equal(validateCommunitySettings({
    ...base,
    bonusPerApprovedTask: 700,
    maximumTotalMonthly: 60000,
    bonusRuleDescription: 'Each valid and admin-approved task earns a bonus.',
  }).value.maximumTotalMonthly, 60000);
});

test('monthly bonus uses approved tasks and never exceeds disclosed cap', () => {
  const settings = {
    rankPayments: [...DEFAULT_RANK_PAYMENTS],
    bonusPerApprovedTask: 1000,
    maximumTotalMonthly: 60000,
  };
  assert.deepEqual(getMonthlyCommunityPayment({ settings, rank: 0, approvedTaskCount: 2 }), {
    rankPayment: 1200,
    approvedTaskCount: 2,
    additionalPayment: 2000,
    totalPayment: 3200,
  });
  assert.equal(getMonthlyCommunityPayment({ settings, rank: 6, approvedTaskCount: 100 }).totalPayment, 60000);
});

test('school fee advance is 30% and repayments split into five whole-naira installments', () => {
  assert.deepEqual(getSchoolFeeAdvanceTerms(10001), {
    invoiceAmount: 10001,
    apexAdvance: 3000,
    customerPaysSchoolDirectly: 7001,
    repaymentTotal: 3000,
    installmentCount: 5,
    interest: 0,
    fees: 0,
  });
  const schedule = createMonthlyInstallments(3002, 5, '2026-01-31T12:00:00.000Z');
  assert.equal(schedule.reduce((total, item) => total + item.amount, 0), 3002);
  assert.equal(schedule[0].dueAt, '2026-02-28T12:00:00.000Z');
});

test('work reporting dates use the Lagos calendar day', () => {
  assert.equal(getLagosDate(new Date('2026-11-20T23:30:00.000Z')), '2026-11-21');
});

test('payroll month boundaries follow the Lagos calendar', () => {
  assert.deepEqual(getLagosMonthRange('2026-11'), {
    monthStart: '2026-10-31T23:00:00.000Z',
    nextMonthStart: '2026-11-30T23:00:00.000Z',
    startDate: '2026-11-01',
    nextDate: '2026-12-01',
  });
  assert.throws(() => getLagosMonthRange('2026-13'), /Invalid payroll month/);
});
