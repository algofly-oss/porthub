import test from 'node:test';
import assert from 'node:assert/strict';
import { expiryDeadline, remainingExpiry } from '../src/components/User/components/Terminals/share-expiry.mjs';
test('expiry accepts fractional units but rejects empty, past, unknown and overflowing durations', () => {
  const now = 1000000;
  assert.equal(expiryDeadline(1.5, 'hours', now), now + 5400000);
  for (const value of ['', 'NaN', Infinity, -1, 0, 0.00001, 1e200]) assert.equal(expiryDeadline(value, 'seconds', now), null);
  assert.equal(expiryDeadline(1, 'unknown', now), null);
  assert.equal(remainingExpiry(now - 1, now), 'Expired');
  assert.equal(remainingExpiry(now + 999, now), '1 second remaining');
});
