'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { redactSecrets } = require('../src/redact.js');

test('redactSecrets removes a Cookie header value', () => {
  const out = redactSecrets('Cookie: session=abc123; theme=dark');
  assert.equal(out.includes('abc123'), false);
  assert.match(out, /REDACTED/);
});
