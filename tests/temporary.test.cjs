const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const vm = require('node:vm');

const source = fs.readFileSync(path.join(__dirname, '..', 'vault.js'), 'utf8');
function tab(initial = {}) {
    const storage = Object.assign(Object.create({
        getItem(name) { return Object.hasOwn(this, name) ? this[name] : null; },
        removeItem(name) { delete this[name]; },
        setItem() { throw new Error('Persistent write is forbidden'); }
    }), initial);
    const context = { localStorage: storage, CRYPTO: { KEX: { _key: { priv: { words: [1, 2, 3] } } } } };
    vm.createContext(context);
    vm.runInContext(source, context);
    return { vault: context.VAULT, storage, kex: context.CRYPTO.KEX };
}

test('sessions stay in one tab and are lost after reload', () => {
    const first = tab();
    first.vault.save('Alice', 'a'.repeat(64));
    assert.equal(first.vault.get('Alice'), 'a'.repeat(64));
    assert.equal(tab().vault.get('Alice'), null);
    assert.equal(Object.keys(first.storage).length, 0);
    const words = first.kex._key.priv.words;
    first.vault.dispose();
    assert.equal(first.vault.get('Alice'), null);
    assert.equal(first.kex._key, null);
    assert.deepEqual(words, [0, 0, 0]);
});

test('legacy cleanup removes only keys in the former app format', () => {
    const first = tab({
        pub: 'a'.repeat(64), priv: '1234',
        SAWxpY2U: 'b'.repeat(64),
        unrelated: 'keep', SOther: 'ordinary value'
    });
    first.vault.discardLegacy();
    assert.equal(first.storage.getItem('pub'), null);
    assert.equal(first.storage.getItem('priv'), null);
    assert.equal(first.storage.getItem('SAWxpY2U'), null);
    assert.equal(first.storage.getItem('unrelated'), 'keep');
    assert.equal(first.storage.getItem('SOther'), 'ordinary value');
    assert.equal(first.vault.getSecrets().length, 0);
});

test('no new persistent values are written', () => {
    const first = tab();
    first.vault.discardLegacy();
    first.vault.save('Bob', 'f'.repeat(64));
    first.vault.dispose();
    assert.equal(Object.keys(first.storage).length, 0);
});
