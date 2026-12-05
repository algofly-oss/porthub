import test from 'node:test';
import assert from 'node:assert/strict';
import { virtualHostHealth } from '../src/shared/utils/virtual-host-health.mjs';

test('virtual status requires a fresh target observation and a live provider', () => {
  const now = 200_000;
  const host = { via: { online: true, supports_virtual_hosts: true }, target_health: { state: 'reachable', checked_at: now } };
  assert.equal(virtualHostHealth(host, now).label, 'Target reachable');
  assert.equal(virtualHostHealth(host, now + 60_000).indicator, 'unknown');
  assert.equal(virtualHostHealth({via: host.via}, now).indicator, 'unknown');
  assert.equal(virtualHostHealth({...host, target_health: {...host.target_health, state:'unreachable'}}, now).label, 'Target unreachable');
  assert.equal(virtualHostHealth({...host, via:{...host.via, online:false}}, now).label, 'Serving agent offline');
  assert.equal(virtualHostHealth({...host, enabled:false}, now).label, 'Disabled');
});
