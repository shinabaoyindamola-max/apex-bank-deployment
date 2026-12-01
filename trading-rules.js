const AI_TRADING_PLANS = Object.freeze({
  ai_trade: Object.freeze({
    name: 'AI TRADE',
    price: 4500,
    durationDays: 7,
    dailyLimit: 5,
    symbols: Object.freeze(['EURUSD', 'GBPUSD']),
  }),
  smart_ai_pro: Object.freeze({
    name: 'SMART AI PRO',
    price: 50000,
    durationMonths: 1,
    dailyLimit: 7,
    symbols: Object.freeze(['XAUUSD', 'EURUSD']),
  }),
  apex_pro_ai: Object.freeze({
    name: 'APEX PRO AI',
    price: 90000,
    durationMonths: 1,
    dailyLimit: 9,
    symbols: Object.freeze(['XAUUSD']),
  }),
});

function isAllowedTradingSymbol(plan, symbol) {
  return Boolean(plan && plan.symbols.includes(String(symbol || '').trim().toUpperCase()));
}

function validateTradeOrder({ symbol, action, volume, stopLoss, takeProfit }, plan) {
  const normalizedSymbol = String(symbol || '').trim().toUpperCase();
  const normalizedAction = String(action || '').trim().toUpperCase();
  const numericVolume = Number(volume);
  const numericStopLoss = Number(stopLoss);
  const numericTakeProfit = Number(takeProfit);
  if (!isAllowedTradingSymbol(plan, normalizedSymbol)) return { error: 'This subscription does not allow the selected symbol.' };
  if (!['BUY', 'SELL'].includes(normalizedAction)) return { error: 'Choose BUY or SELL.' };
  if (!Number.isFinite(numericVolume) || numericVolume <= 0 || numericVolume > 100) return { error: 'Enter a valid MT5 trade volume.' };
  if (!Number.isFinite(numericStopLoss) || numericStopLoss <= 0
    || !Number.isFinite(numericTakeProfit) || numericTakeProfit <= 0) {
    return { error: 'A valid stop loss and take profit are required for every trade.' };
  }
  return {
    symbol: normalizedSymbol,
    action: normalizedAction,
    volume: numericVolume,
    stopLoss: numericStopLoss,
    takeProfit: numericTakeProfit,
  };
}

module.exports = { AI_TRADING_PLANS, isAllowedTradingSymbol, validateTradeOrder };
