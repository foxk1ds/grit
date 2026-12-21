import { test } from 'node:test';
import assert from 'node:assert/strict';
import { isAllowedRequest } from '../lib/mentor/security.ts';

const ok = (o: Partial<Parameters<typeof isAllowedRequest>[0]> = {}) =>
  isAllowedRequest({ method: 'GET', host: '127.0.0.1:3100', origin: null, secFetchSite: null, ...o });

test('same-origin GET from the app is allowed', () => {
  assert.equal(ok(), true);
  assert.equal(ok({ origin: 'http://127.0.0.1:3100', secFetchSite: 'same-origin' }), true);
  assert.equal(ok({ host: 'localhost:3100', origin: 'http://localhost:3100' }), true);
});
test('POST needs an Origin equal to Host', () => {
  assert.equal(ok({ method: 'POST', origin: 'http://127.0.0.1:3100' }), true);
  assert.equal(ok({ method: 'POST', origin: null }), false);
  assert.equal(ok({ method: 'POST', origin: 'http://evil.example' }), false);
  assert.equal(ok({ method: 'POST', origin: 'http://127.0.0.1:9999' }), false);
  assert.equal(ok({ method: 'POST', origin: 'not a url' }), false);
});
test('cross-origin GET is refused', () => {
  assert.equal(ok({ origin: 'http://evil.example' }), false);
  assert.equal(ok({ secFetchSite: 'cross-site' }), false);
});
test('a non-local Host (DNS rebinding, LAN name) is refused', () => {
  assert.equal(ok({ host: 'evil.example' }), false);
  assert.equal(ok({ host: '192.168.1.5:3100' }), false);
  assert.equal(ok({ host: '127.0.0.1.evil.example' }), false);
  assert.equal(ok({ host: null }), false);
});
test('other state-changing methods are treated like POST', () => {
  for (const method of ['PUT', 'DELETE', 'PATCH']) assert.equal(ok({ method }), false);
});
