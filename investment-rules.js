const INVESTMENT_PLANS = Object.freeze({
  apex_x: Object.freeze({ name: 'Apex X', ratePercent: 14, termDays: 30 }),
  dangote: Object.freeze({ name: 'Dangote', ratePercent: 13, termDays: 60 }),
  jokernexus: Object.freeze({ name: 'JokerNexus', ratePercent: 12, termDays: 90 }),
  apex_investment: Object.freeze({ name: 'Apex Investment', ratePercent: 11, termDays: 120 }),
});

function estimateInvestment(principal, planId) {
  if (!Number.isSafeInteger(principal) || principal < 2000 || principal > 5000000) return null;
  if (!Object.prototype.hasOwnProperty.call(INVESTMENT_PLANS, planId)) return null;

  const plan = INVESTMENT_PLANS[planId];
  const estimatedProfit = Math.floor((principal * plan.ratePercent) / 100);
  return {
    principal,
    ratePercent: plan.ratePercent,
    termDays: plan.termDays,
    estimatedProfit,
    estimatedMaturityAmount: principal + estimatedProfit,
  };
}

module.exports = { estimateInvestment, INVESTMENT_PLANS };
