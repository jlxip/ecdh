"use strict";

// Session names and derived keys live only in this page's JavaScript memory.
var VAULT = {
    _secrets: new Map(),

    get: function(name) {
        return this._secrets.get(name) || null;
    },
    exists: function(name) {
        return this._secrets.has(name);
    },
    hasSecret: function(secret) {
        for (const value of this._secrets.values()) {
            if (value === secret)
                return true;
        }
        return false;
    },
    save: function(name, secret) {
        this._secrets.set(name, secret);
    },
    getSecrets: function() {
        return Array.from(this._secrets.entries()).sort((a, b) => a[0].localeCompare(b[0]));
    },

    // Earlier versions stored keys at this origin. Remove only entries matching
    // their format; do not clear storage shared with other pages on the origin.
    discardLegacy: function() {
        try {
            const oldPublic = localStorage.getItem('pub');
            const oldPrivate = localStorage.getItem('priv');
            if (oldPublic && /^[0-9a-f]{64}$/i.test(oldPublic))
                localStorage.removeItem('pub');
            if (oldPrivate && /^[0-9a-f]{1,64}$/i.test(oldPrivate))
                localStorage.removeItem('priv');
            for (const name of Object.keys(localStorage)) {
                if (/^S[A-Za-z0-9_-]+$/.test(name) &&
                    /^[0-9a-f]{64}$/i.test(localStorage.getItem(name)))
                    localStorage.removeItem(name);
            }
        } catch (e) {
            // Storage can be disabled. The in-memory session still works.
        }
    },
    dispose: function() {
        this._secrets.clear();
        const key = CRYPTO.KEX._key;
        if (key && key.priv && Array.isArray(key.priv.words))
            key.priv.words.fill(0);
        CRYPTO.KEX._key = null;
    }
};
