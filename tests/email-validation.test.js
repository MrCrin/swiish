const test = require('node:test');
const assert = require('node:assert/strict');

const { isValidEmail } = require('../email-validation');

test('rejects email addresses without a TLD', () => {
  assert.equal(isValidEmail('something@something'), false);
  assert.equal(isValidEmail('admin@example'), false);
});

test('accepts email addresses with a TLD', () => {
  assert.equal(isValidEmail('user@example.com'), true);
  assert.equal(isValidEmail('first.last+tag@sub.example.co.uk'), true);
});

test('accepts localhost addresses used in development', () => {
  assert.equal(isValidEmail('admin@localhost'), true);
  assert.equal(isValidEmail('admin@localhost.localdomain'), true);
});

test('rejects empty and non-string values', () => {
  assert.equal(isValidEmail(''), false);
  assert.equal(isValidEmail(null), false);
  assert.equal(isValidEmail(undefined), false);
  assert.equal(isValidEmail(123), false);
});
