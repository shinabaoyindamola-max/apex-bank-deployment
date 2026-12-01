const test = require('node:test');
const assert = require('node:assert/strict');
const { AI_TRADING_PLANS, validateTradeOrder } = require('../trading-rules');

test('AI trading plans enforce exact symbol allowlists and terms', () => {
  assert.equal(AI_TRADING_PLANS.ai_trade.price, 4500);
  assert.equal(AI_TRADING_PLANS.ai_trade.dailyLimit, 5);
  assert.deepEqual(AI_TRADING_PLANS.smart_ai_pro.symbols, ['XAUUSD', 'EURUSD']);
  assert.deepEqual(AI_TRADING_PLANS.apex_pro_ai.symbols, ['XAUUSD']);
});

test('trade validation requires an allowed symbol, valid size, stop loss, and take profit', () => {
  const valid = validateTradeOrder({
    symbol: 'eurusd',
    action: 'buy',
    volume: 0.1,
    stopLoss: 1.05,
    takeProfit: 1.1,
  }, AI_TRADING_PLANS.ai_trade);
  assert.equal(valid.symbol, 'EURUSD');
  assert.equal(valid.action, 'BUY');
  assert.equal(validateTradeOrder({
    symbol: 'XAUUSD',
    action: 'BUY',
    volume: 0.1,
    stopLoss: 1900,
    takeProfit: 2000,
  }, AI_TRADING_PLANS.ai_trade).error, 'This subscription does not allow the selected symbol.');
  assert.match(validateTradeOrder({
    symbol: 'EURUSD',
    action: 'BUY',
    volume: 0.1,
    stopLoss: 0,
    takeProfit: 1.1,
  }, AI_TRADING_PLANS.ai_trade).error, /stop loss/);
});
