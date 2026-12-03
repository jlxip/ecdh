"use strict";

function updateSecrets() {
    const sel = $('select');
    sel.html('');
    const secrets = VAULT.getSecrets();
    for (const [name] of secrets)
        sel.append($('<option>').text(name));
    if (secrets.length === 0) {
        sel.append($('<option>No keys yet.</option>'));
        sel[0].disabled = true;
    } else {
        sel[0].disabled = false;
    }
}

function getAES() {
    const name = $('select')[0].value;
    const hex = VAULT.get(name);
    if (!hex)
        throw new Error('No session selected');
    return CRYPTO.AE.getAES(hex);
}

function encrypt() {
    const aes = getAES();
    const contents = $('#input')[0].value;
    $('#output').text(CRYPTO.AE.encrypt(aes, contents));
}

function decrypt() {
    const aes = getAES();
    const encoded = $('#input')[0].value;
    $('#output').text(CRYPTO.AE.decrypt(aes, encoded));
}

function selectSecret(secret) {
    const secrets = VAULT.getSecrets();
    const index = secrets.findIndex(entry => entry[1] === secret);
    if (index >= 0) {
        $('select').children()[index].selected = true;
        $('#encdec *').attr('disabled', false);
    }
}

$(document).ready(() => {
    $('.noob').each((_, element) => { element.style.display = 'none'; });
    $('#gonoob').click(() => {
        $('.noob').each((_, element) => { element.style.display = ''; });
        $('.pro').each((_, element) => { element.style.display = 'none'; });
    });

    VAULT.discardLegacy();
    const [publicKey] = CRYPTO.KEX.genKeyPair();
    const baseURL = new URL(window.location.href);
    baseURL.search = '';
    baseURL.hash = '';
    const baselink = baseURL.toString();
    const yourlink = baselink + '?key=' + publicKey;
    $('#mypubkey')[0].value = yourlink;
    $('#mypubkey')[0].size = yourlink.length;

    let pendingSecret = null;
    function receiveKey(key) {
        const secret = CRYPTO.KEX.derive(key);
        if (VAULT.hasSecret(secret)) {
            selectSecret(secret);
        } else {
            pendingSecret = secret;
            $('#fromlink').css('display', 'block');
            $('#alice').trigger('focus');
        }
    }

    $('select').on('change click', () => {
        $('#encdec *').attr('disabled', $('select')[0].value === '');
    });
    $('#encdec *').attr('disabled', true);
    $('#encrypt').click(encrypt);
    $('#decrypt').click(decrypt);
    $('#addalice').click(() => {
        const name = $('#alice')[0].value.trim();
        if (!pendingSecret || !name) {
            alert('Give this session a name');
            return;
        }
        if (VAULT.exists(name)) {
            alert('A session named "' + name + '" already exists');
            return;
        }
        VAULT.save(name, pendingSecret);
        const secret = pendingSecret;
        pendingSecret = null;
        $('#alice')[0].value = '';
        updateSecrets();
        $('#fromlink').css('display', 'none');
        selectSecret(secret);
    });
    $('#usepeer').click(() => {
        let peer;
        try {
            peer = new URL($('#peerlink')[0].value.trim());
            if (!['https:', 'http:'].includes(peer.protocol) || !peer.searchParams.has('key'))
                throw new Error('Not a key link');
        } catch (e) {
            alert('Paste a public-key link');
            return;
        }
        receiveKey(peer.searchParams.get('key'));
        $('#peerlink')[0].value = '';
    });

    window.addEventListener('pagehide', () => {
        pendingSecret = null;
        VAULT.dispose();
        for (const id of ['mypubkey', 'peerlink', 'alice', 'input', 'output'])
            document.getElementById(id).value = '';
        updateSecrets();
        $('#encdec *').attr('disabled', true);
    });
    window.addEventListener('pageshow', event => {
        if (event.persisted)
            window.location.reload();
    });

    updateSecrets();
    new ClipboardJS('#copypub');
    new ClipboardJS('#copyresult');

    const peerKey = new URLSearchParams(window.location.search).get('key');
    if (peerKey !== null) {
        window.history.replaceState(null, '', baselink);
        receiveKey(peerKey);
    }
});
