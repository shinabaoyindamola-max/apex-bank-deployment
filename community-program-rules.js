const DEFAULT_RANK_PAYMENTS = Object.freeze([1200, 1224, 1248, 1273, 1299, 1325, 1351]);
const DEFAULT_PROMOTION_TASK_THRESHOLD = 3;
const MAX_ADDITIONAL_MONTHLY_EARNINGS = 60000;
const DAILY_WORK_SLOTS = Object.freeze(['08:30', '14:00', '20:00']);
const APPROVED_WHATSAPP_GROUPS = Object.freeze(['Forexwizard', 'Unknown', 'Joker']);

function validateCommunitySettings(settings) {
  const rankPayments = settings?.rankPayments;
  const threshold = Number(settings?.promotionTaskThreshold);
  const bonusPerApprovedTask = Number(settings?.bonusPerApprovedTask || 0);
  const maximumTotalMonthly = Number(settings?.maximumTotalMonthly || 0);
  const bonusRuleDescription = String(settings?.bonusRuleDescription || '').trim();
  if (!Array.isArray(rankPayments) || rankPayments.length !== 7
    || rankPayments.some((amount) => !Number.isSafeInteger(Number(amount)) || Number(amount) < 0)) {
    return { error: 'Enter seven non-negative whole-naira rank amounts.' };
  }
  const normalizedRanks = rankPayments.map(Number);
  if (normalizedRanks.some((amount, index) => index > 0 && amount <= normalizedRanks[index - 1])) {
    return { error: 'Each rank payment must be greater than the previous rank.' };
  }
  if (!Number.isInteger(threshold) || threshold < 1 || threshold > 100) {
    return { error: 'The rank promotion task threshold must be from 1 to 100.' };
  }
  if (!Number.isSafeInteger(bonusPerApprovedTask) || bonusPerApprovedTask < 0) {
    return { error: 'Additional earnings per approved task must be a non-negative whole-naira amount.' };
  }
  if (bonusPerApprovedTask === 0) {
    return {
      value: {
        rankPayments: normalizedRanks,
        promotionTaskThreshold: threshold,
        bonusPerApprovedTask: 0,
        maximumTotalMonthly: 0,
        bonusRuleDescription: '',
      },
    };
  }
  if (!Number.isSafeInteger(maximumTotalMonthly)
    || maximumTotalMonthly <= normalizedRanks[6]
    || maximumTotalMonthly > MAX_ADDITIONAL_MONTHLY_EARNINGS) {
    return { error: 'The maximum total monthly earnings must exceed Rank 6 pay and cannot exceed ₦60,000.' };
  }
  if (!bonusRuleDescription || bonusRuleDescription.length > 1000) {
    return { error: 'Describe the measurable eligibility rule for additional earnings.' };
  }
  const maximumCalendarMonthSlots = 31 * DAILY_WORK_SLOTS.length;
  if (normalizedRanks[6] + maximumCalendarMonthSlots * bonusPerApprovedTask < maximumTotalMonthly) {
    return { error: 'The configured additional earnings rate cannot reach the stated maximum under the scheduled monthly task limit.' };
  }
  return {
    value: {
      rankPayments: normalizedRanks,
      promotionTaskThreshold: threshold,
      bonusPerApprovedTask,
      maximumTotalMonthly,
      bonusRuleDescription,
    },
  };
}

function getMonthlyCommunityPayment({ settings, rank, approvedTaskCount }) {
  const rankPayment = settings.rankPayments[rank];
  if (!Number.isSafeInteger(rankPayment)) throw new TypeError('Invalid community rank.');
  const taskCount = Math.max(0, Number(approvedTaskCount) || 0);
  const rawBonus = taskCount * settings.bonusPerApprovedTask;
  const availableBonusRoom = settings.maximumTotalMonthly
    ? Math.max(0, settings.maximumTotalMonthly - rankPayment)
    : 0;
  const additionalPayment = Math.min(rawBonus, availableBonusRoom);
  return {
    rankPayment,
    approvedTaskCount: taskCount,
    additionalPayment,
    totalPayment: rankPayment + additionalPayment,
  };
}

function getLagosDate(date = new Date()) {
  const parts = new Intl.DateTimeFormat('en-CA', {
    timeZone: 'Africa/Lagos',
    year: 'numeric',
    month: '2-digit',
    day: '2-digit',
  }).formatToParts(date);
  const fields = Object.fromEntries(parts.map(({ type, value }) => [type, value]));
  return `${fields.year}-${fields.month}-${fields.day}`;
}

function getLagosMonthRange(month) {
  if (!/^\d{4}-\d{2}$/.test(month)) throw new TypeError('Invalid payroll month.');
  const [year, monthNumber] = month.split('-').map(Number);
  const monthStart = new Date(Date.UTC(year, monthNumber - 1, 1));
  if (!Number.isFinite(monthStart.getTime()) || monthStart.toISOString().slice(0, 7) !== month) {
    throw new TypeError('Invalid payroll month.');
  }
  const nextMonthStart = new Date(Date.UTC(year, monthNumber, 1));
  const lagosOffsetMs = 60 * 60 * 1000;
  return {
    monthStart: new Date(monthStart.getTime() - lagosOffsetMs).toISOString(),
    nextMonthStart: new Date(nextMonthStart.getTime() - lagosOffsetMs).toISOString(),
    startDate: monthStart.toISOString().slice(0, 10),
    nextDate: nextMonthStart.toISOString().slice(0, 10),
  };
}

function addCalendarMonths(date, months) {
  const source = new Date(date);
  if (!Number.isFinite(source.getTime())) throw new TypeError('Invalid date.');
  const originalDay = source.getUTCDate();
  source.setUTCDate(1);
  source.setUTCMonth(source.getUTCMonth() + months);
  const lastDay = new Date(Date.UTC(source.getUTCFullYear(), source.getUTCMonth() + 1, 0)).getUTCDate();
  source.setUTCDate(Math.min(originalDay, lastDay));
  return source.toISOString();
}

function getSchoolFeeAdvanceTerms(invoiceAmount) {
  const invoice = Number(invoiceAmount);
  if (!Number.isSafeInteger(invoice) || invoice <= 0) throw new TypeError('Invalid school invoice amount.');
  const advance = Math.floor(invoice * 0.3);
  if (advance <= 0) throw new TypeError('School-fee advance must be at least one naira.');
  return {
    invoiceAmount: invoice,
    apexAdvance: advance,
    customerPaysSchoolDirectly: invoice - advance,
    repaymentTotal: advance,
    installmentCount: 5,
    interest: 0,
    fees: 0,
  };
}

function createMonthlyInstallments(total, count, disbursedAt) {
  if (!Number.isSafeInteger(total) || total <= 0 || !Number.isInteger(count) || count <= 0) {
    throw new TypeError('Invalid installment terms.');
  }
  const firstInstallment = Math.floor(total / count);
  let remainder = total - firstInstallment * count;
  return Array.from({ length: count }, (_, index) => {
    const amount = firstInstallment + (remainder > 0 ? 1 : 0);
    if (remainder > 0) remainder -= 1;
    return {
      installment: index + 1,
      amount,
      dueAt: addCalendarMonths(disbursedAt, index + 1),
      amountPaid: 0,
    };
  });
}

module.exports = {
  APPROVED_WHATSAPP_GROUPS,
  DAILY_WORK_SLOTS,
  DEFAULT_PROMOTION_TASK_THRESHOLD,
  DEFAULT_RANK_PAYMENTS,
  MAX_ADDITIONAL_MONTHLY_EARNINGS,
  addCalendarMonths,
  createMonthlyInstallments,
  getLagosDate,
  getLagosMonthRange,
  getMonthlyCommunityPayment,
  getSchoolFeeAdvanceTerms,
  validateCommunitySettings,
};
