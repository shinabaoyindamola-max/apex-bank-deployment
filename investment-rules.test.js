const test = require('node:test');
const assert = require('node:assert/strict');
const { estimateInvestment } = require('../investment-rules');

test('each illustrative plan applies its configured rate and term', () => {
  assert.deepEqual(estimateInvestment(10000, 'apex_x'), {
    principal: 10000,
    ratePercent: 14,
    termDays: 30,
    estimatedProfit: 1400,
    estimatedMaturityAmount: 11400,
  });
  assert.equal(estimateInvestment(10000, 'dangote').estimatedProfit, 1300);
  assert.equal(estimateInvestment(10000, 'jokernexus').estimatedProfit, 1200);
  assert.equal(estimateInvestment(10000, 'apex_investment').estimatedProfit, 1100);
  assert.equal(estimateInvestment(10000, 'apex_investment').termDays, 120);
});

test('illustrative estimates round down to whole naira', () => {
  assert.equal(estimateInvestment(2001, 'apex_x').estimatedProfit, 280);
});

test('plans accept the inclusive requested principal range', () => {
  assert.equal(estimateInvestment(2000, 'apex_x').estimatedProfit, 280);
  assert.equal(estimateInvestment(5000000, 'apex_x').estimatedProfit, 700000);
});

test('estimates reject invalid amounts and unknown plans', () => {
  assert.equal(estimateInvestment(0, 'apex_x'), null);
  assert.equal(estimateInvestment(1999, 'apex_x'), null);
  assert.equal(estimateInvestment(5000001, 'apex_x'), null);
  assert.equal(estimateInvestment(1.5, 'apex_x'), null);
  assert.equal(estimateInvestment(Number.MAX_SAFE_INTEGER + 1, 'apex_x'), null);
  assert.equal(estimateInvestment(10000, 'unknown'), null);
});
