function calculateExternalTransferFee(amount, eligibleTransfersUsed) {
  if (!Number.isSafeInteger(amount) || amount < 100) {
    throw new Error('External transfer amount must be at least ₦100.');
  }
  if (!Number.isInteger(eligibleTransfersUsed) || eligibleTransfersUsed < 0) {
    throw new Error('Eligible transfer count must be a non-negative integer.');
  }
  if (amount > 4000) return 20;
  return eligibleTransfersUsed < 3 ? 0 : 20;
}

function freeExternalTransfersLeft(eligibleTransfersUsed) {
  return Math.max(0, 3 - eligibleTransfersUsed);
}

function calculateExternalTransferBalance(balance, amount, fee) {
  if (!Number.isSafeInteger(balance) || balance < 0
    || !Number.isSafeInteger(amount) || amount < 100
    || !Number.isSafeInteger(fee) || fee < 0) {
    throw new Error('External transfer balance, amount and fee must be valid whole-naira amounts.');
  }
  if (balance < amount + fee) {
    throw new Error('The customer no longer has enough wallet balance to complete this transfer.');
  }
  return balance - amount - fee;
}

module.exports = {
  calculateExternalTransferFee,
  calculateExternalTransferBalance,
  freeExternalTransfersLeft,
};
