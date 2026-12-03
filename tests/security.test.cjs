const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const vm = require('node:vm');

const root = path.resolve(__dirname, '..');
const elliptic = require('elliptic');
const sjcl = require('sjcl');
const alerts = [];
const context = { elliptic, sjcl, alert: message => alerts.push(message) };
vm.createContext(context);
vm.runInContext(fs.readFileSync(path.join(root, 'crypto.js'), 'utf8'), context);
const app = context.CRYPTO;

function key(priv) {
  const pair = new elliptic.ec('curve25519').keyFromPrivate(priv);
  return pair.getPublic('hex');
}

test('valid peers derive the same key and retain message compatibility', () => {
  const alice = key('123456789abcdef');
  const bob = key('fedcba987654321');
  app.KEX.restoreKey('123456789abcdef');
  const a = app.KEX.derive(bob);
  app.KEX.restoreKey('fedcba987654321');
  const b = app.KEX.derive(alice);
  assert.equal(a, b);
  assert.equal(a.length, 64);

  sjcl.random.addEntropy(Array.from(crypto.randomBytes(64)), 256, 'node test');
  const aes = app.AE.getAES(a);
  const encrypted = app.AE.encrypt(aes, 'test message');
  assert.equal(app.AE.decrypt(aes, encrypted), 'test message');
});

test('small-order and malformed public keys are rejected', () => {
  app.KEX.restoreKey('123456789abcdef');
  for (const publicKey of [
    '00', '00'.repeat(32), '01', '00'.repeat(31) + '01',
    '09', 'zz'.repeat(32), 'ff'.repeat(32),
  ]) {
    assert.throws(() => app.KEX.derive(publicKey), /Invalid key/, publicKey);
  }
  assert.equal(alerts.length, 7);
});

test('external assets are versioned, integrity checked, CORS enabled and allowed by CSP', () => {
  const html = fs.readFileSync(path.join(root, 'index.html'), 'utf8');
  const csp = html.match(/http-equiv="Content-Security-Policy" content="([^"]+)"/)[1];
  const tags = [...html.matchAll(/<(script|link)\b[^>]*>/g)].map(match => match[0]);
  const external = tags.filter(tag => /(?:src|href)="https:\/\//.test(tag));
  assert.equal(external.length, 5);
  for (const tag of external) {
    const url = tag.match(/(?:src|href)="(https:[^"]+)"/)[1];
    const integrity = tag.match(/integrity="sha384-([^"]+)"/);
    assert.ok(integrity, url);
    assert.equal(Buffer.from(integrity[1], 'base64').length, 48, url);
    assert.match(tag, /crossorigin="anonymous"/);
    assert.match(url, /(?:[\/@-])v?\d+\.\d+\.\d+(?:[\/.@-]|$)/, url);
    const directive = tag.startsWith('<script') ? 'script-src' : 'style-src';
    assert.ok(csp.split(';').find(part => part.trim().startsWith(directive))
      .includes(new URL(url).origin), url);
  }
  for (const tag of tags.filter(tag => tag.startsWith('<script') && !external.includes(tag))) {
    const src = tag.match(/src="([^"]+)"/);
    assert.ok(src && fs.statSync(path.join(root, src[1])).isFile());
  }
  assert.doesNotMatch(html, /script-src[^;]*unsafe-inline/);
});
