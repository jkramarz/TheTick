const assert = require('node:assert/strict');
const { readFileSync } = require('node:fs');
const { resolve } = require('node:path');
const { test } = require('node:test');
const vm = require('node:vm');

const script = readFileSync(resolve(__dirname, '../data/static/page-clockanddata.js'), 'utf8');
const template = readFileSync(resolve(__dirname, '../src_data/clockanddata.html.j2'), 'utf8');
const format = 'Magstripe ABA track II';

function loadPage() {
  const elements = Object.fromEntries([...template.matchAll(/id="([^"]+)"/g)]
    .map((match) => ['#' + match[1], { value: '' }]));
  const requests = [];
  const alerts = [];
  const $ = (selector) => {
    if (typeof selector === 'object') return { ready() {} };
    assert.ok(elements[selector], `Missing element ${selector}`);
    return [elements[selector]];
  };
  $.get = (url) => requests.push(url);
  const page = vm.createContext({ $, document: {}, alert: (message) => alerts.push(message) });
  vm.runInContext(script, page);
  return { page, elements, requests, alerts };
}

function frameGroups(encoded) {
  const [bits, length] = encoded.split(':');
  assert.equal(bits.length, Number(length));
  assert.match(bits, /^[01]+$/);
  assert.equal(bits.slice(0, 10), '0000000000');
  assert.equal(bits.slice(-10), '0000000000');
  const groups = bits.slice(10, -10).match(/.{5}/g);
  assert.equal(groups.join('').length, bits.length - 20);
  assert.equal(groups[0], '11010');
  assert.equal(groups.at(-2), '11111');
  return groups;
}

test('known Track II vector: 123 has LRC 4, encoded as 00100', () => {
  // HID MaxiProx installation guide, section 4.2.4: B 1 2 3 F -> LRC 4.
  const { page } = loadPage();
  assert.equal(page.encodeClockAndData(format, '123'),
    '0000000000' + '11010' + '10000' + '01000' + '11001' + '11111' + '00100' + '0000000000:50');
});

test('LRC gets its own odd parity, rather than XORing character parity bits', () => {
  const { page } = loadPage();
  assert.deepEqual(frameGroups(page.encodeClockAndData(format, '12')),
    ['11010', '10000', '01000', '11111', '11100']);
});

test('all LRC values give even data columns and odd character parity', () => {
  const { page } = loadPage();
  const checksums = new Set();
  for (let value = 0; value < 100; value++) {
    const groups = frameGroups(page.encodeClockAndData(format, String(value).padStart(2, '0')));
    checksums.add(groups.at(-1));
    for (const group of groups) {
      assert.equal([...group].filter((bit) => bit === '1').length % 2, 1);
    }
    for (let column = 0; column < 4; column++) {
      assert.equal(groups.filter((group) => group[column] === '1').length % 2, 0);
    }
  }
  assert.equal(checksums.size, 16);
});

test('leading zeros, long card data and field separators survive encoding', () => {
  const { page } = loadPage();
  for (const data of ['0', '000123456789012345678901234567890123456', '00123=4567890']) {
    const groups = frameGroups(page.encodeClockAndData(format, data));
    const decoded = groups.slice(1, -2).map((group) =>
      String.fromCharCode(0x30 + parseInt([...group.slice(0, 4)].reverse().join(''), 2))).join('');
    assert.equal(decoded, data);
  }
});

test('invalid card data and unsupported formats return errors', () => {
  const { page } = loadPage();
  for (const data of ['', '12x', '12 3', ';123?', '123\n', '12:3', '-1', 123, null, undefined]) {
    assert.equal(typeof page.encodeClockAndData(format, data).error, 'string');
  }
  assert.equal(page.encodeClockAndData('unsupported', '123').error, 'Unsupported format');
});

test('formatted form sends the encoded bits and length to the transmission endpoint', () => {
  const { page, elements, requests, alerts } = loadPage();
  elements['#clockanddata_format'].value = format;
  elements['#clockanddata_cn'].value = '0012345678901234567890';
  const handler = template.match(/onsubmit="return (\w*formatted)\(event\)"/)[1];
  let prevented = false;
  assert.equal(page[handler]({ preventDefault() { prevented = true; } }), false);
  assert.equal(prevented, true);
  const expected = page.encodeClockAndData(format, elements['#clockanddata_cn'].value);
  assert.deepEqual(requests, ['/txid?v=' + expected]);
  assert.deepEqual(alerts, ['Data sent: ' + expected]);
});

test('formatted form reports invalid input without transmitting', () => {
  const { page, elements, requests, alerts } = loadPage();
  elements['#clockanddata_format'].value = format;
  elements['#clockanddata_cn'].value = 'invalid';
  assert.equal(page.send_clockanddata_formatted({ preventDefault() {} }), false);
  assert.equal(requests.length, 0);
  assert.equal(alerts.length, 1);
  assert.match(alerts[0], /Card data/);
});

test('raw form transmits supplied bits unchanged', () => {
  const { page, elements, requests } = loadPage();
  elements['#clockanddata_raw'].value = '000101:6';
  const handler = template.match(/onsubmit="return (\w*raw)\(event\)"/)[1];
  let prevented = false;
  assert.equal(page[handler]({ preventDefault() { prevented = true; } }), false);
  assert.equal(prevented, true);
  assert.deepEqual(requests, ['/txid?v=000101:6']);
});
