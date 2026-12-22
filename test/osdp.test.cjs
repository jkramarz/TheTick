// Tests for data/static/page-osdp.js pure helpers + command submission.
// Pattern follows test/clockanddata.test.cjs. Run: node --test test/osdp.test.cjs

const assert = require('node:assert/strict');
const { readFileSync } = require('node:fs');
const { resolve } = require('node:path');
const { test } = require('node:test');
const vm = require('node:vm');

const script = readFileSync(resolve(__dirname, '../data/static/page-osdp.js'), 'utf8');
const httpSource = readFileSync(resolve(__dirname, '../src/tick_http.cpp'), 'utf8');

function loadPage() {
    const elements = {};
    const requests = [];
    const alerts = [];
    function el(sel) {
        if (!elements[sel]) elements[sel] = { value: '', checked: false, html: () => {} };
        return elements[sel];
    }
    const $ = (selector) => {
        if (typeof selector === 'object') return { ready() {} };
        const e = el(selector);
        return [e];
    };
    $.get = (url, cb) => { requests.push(url); if (cb) cb({ result: 0 }); };
    $.post = (url, data, cb) => { requests.push({ url, data }); if (cb) cb({ result: 0 }); };
    $.getJSON = (url, cb) => { requests.push(url); };
    const page = vm.createContext({ $, document: {}, setTimeout: () => {}, alert: (m) => alerts.push(m) });
    vm.runInContext(script, page);
    return { page, elements, requests, alerts, el };
}

test('capability names cover the OSDP function codes', () => {
    const { page } = loadPage();
    assert.equal(page.capName(9), 'Communication security (1=AES-128)');
    assert.equal(page.capName(8), 'Check character support (1=CRC)');
    assert.equal(page.capName(99), 'Function 99');
});

test('decodeCaps formats buffer size and plain levels', () => {
    const { page } = loadPage();
    const rows = page.decodeCaps([
        { fc: 9, level: 1, num: 0 },
        { fc: 10, level: 0x00, num: 0x01 },  // 256-byte receive buffer
        { fc: 13, level: 0, num: 1 },
    ]);
    assert.equal(rows[0].detail, 'level=1, num=0');
    assert.equal(rows[1].detail, 'bytes=256');
    assert.equal(rows[2].name, 'Readers');
    assert.equal(page.decodeCaps(undefined).length, 0);
});

test('verdictRow marks levels', () => {
    const { page } = loadPage();
    const html = page.verdictRow({ level: 'FAIL', check: 'scbkd_accepted', detail: 'bad' });
    assert.match(html, /text-danger/);
    assert.match(html, /scbkd_accepted/);
});

test('LED form submits expected body', () => {
    const { page, el, requests } = loadPage();
    el('#led_reader').value = '0'; el('#led_no').value = '1';
    el('#led_on').value = '2'; el('#led_off').value = '0'; el('#led_timer').value = '15';
    let prevented = false;
    assert.equal(page.send_osdp_cmd({ preventDefault: () => { prevented = true; } }, 'led'), false);
    assert.ok(prevented);
    assert.equal(requests[0].url, '/osdp/cmd');
    assert.equal(requests[0].data.t, 'led');
    assert.equal(requests[0].data.timer, 15);
});

test('destructive forms refuse without confirmation', () => {
    const { page, el, requests, alerts } = loadPage();
    el('#comset_confirm').checked = false;
    assert.equal(page.send_osdp_cmd({ preventDefault: () => {} }, 'comset'), false);
    assert.equal(requests.length, 0);
    assert.match(alerts[0], /Confirm/);

    el('#comset_confirm').checked = true;
    el('#comset_addr').value = '7'; el('#comset_baud').value = '9600';
    page.send_osdp_cmd({ preventDefault: () => {} }, 'comset');
    assert.equal(requests[0].url, '/osdp/cmd');
    assert.equal(requests[0].data.addr, 7);
    assert.equal(requests[0].data.confirm, 1);
});

test('synthetic key and PIN are submitted in body, not URL', () => {
    const { page, el, requests } = loadPage();
    el('#keyset_confirm').checked = true;
    el('#keyset_key').value = '00112233445566778899aabbccddeeff';
    page.send_osdp_cmd({ preventDefault() {} }, 'keyset');
    el('#pin_digits').value = '739251';
    page.send_osdp_cmd({ preventDefault() {} }, 'keypress');
    assert.equal(requests[0].url, '/osdp/cmd');
    assert.equal(requests[0].data.key, '00112233445566778899aabbccddeeff');
    assert.equal(requests[2].url, '/osdp/cmd');
    assert.equal(requests[2].data.digits, '739251');
});

test('secret audit routes authenticate before filesystem access and disable caching', () => {
    assert.match(httpSource, /server\.on\("\/osdp\/audit", HTTP_GET, handleOsdpAuditDownload\)/);
    assert.match(httpSource, /server\.on\("\/osdp\/audit\/clear", HTTP_POST, handleOsdpAuditClear\)/);

    const download = httpSource.match(/static void handleOsdpAuditDownload\(\) \{([\s\S]*?)\n\}/)[1];
    assert.ok(download.indexOf('Cache-Control') < download.indexOf('basicAuthFailed()'));
    assert.ok(download.indexOf('basicAuthFailed()') < download.indexOf('SPIFFS.open'));
    assert.match(download, /osdp_secret_audit_path\(\)/);
    assert.match(download, /server\.streamFile\(file/);
    assert.match(download, /server\.send\(404/);
    assert.doesNotMatch(download, /DBG_OUTPUT_PORT|Serial\.|output_debug_string/);

    const clear = httpSource.match(/static void handleOsdpAuditClear\(\) \{([\s\S]*?)\n\}/)[1];
    assert.ok(clear.indexOf('Cache-Control') < clear.indexOf('basicAuthFailed()'));
    assert.ok(clear.indexOf('basicAuthFailed()') < clear.indexOf('SPIFFS.exists'));
    assert.ok(clear.indexOf('basicAuthFailed()') < clear.indexOf('osdp_clear_secret_audit()'));
    assert.match(clear, /server\.send\(500/);

    const fallback = httpSource.slice(httpSource.indexOf('server.onNotFound'));
    assert.doesNotMatch(fallback, /osdp-secret-audit|\/osdp\/audit/);
});

test('disabled multipart editor route has no registered upload callback or stale file handle', () => {
    assert.match(httpSource, /server\.on\(\s*"\/edit", HTTP_POST,[\s\S]*?File uploads are disabled/);
    assert.doesNotMatch(httpSource, /handleFileUpload|fsUploadFile|server\.upload\(\)/);
});
