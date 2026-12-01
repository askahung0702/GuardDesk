// Exercise the console download button without a listening center or an installer.
'use strict';
const assert = require('node:assert/strict');
const {readFileSync} = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const vm = require('node:vm');
const app = readFileSync(path.join(__dirname, '../guarddesk/static/app.js'), 'utf8');

function consolePage(format, reply) {
  const nodes = new Map(), downloads = [], requests = [];
  let click;
  function node(selector) {
    if (!nodes.has(selector)) nodes.set(selector, {addEventListener() {}});
    return nodes.get(selector);
  }
  const context = vm.createContext({
    format, window: {addEventListener() {}},
    document: {
      querySelector: node,
      addEventListener(name, listener) { if (name === 'click') click = listener; },
      createElement() { return {click() { downloads.push(this.download); }}; }
    },
    URL: {createObjectURL() { return 'blob:fixture'; }, revokeObjectURL() {}},
    setTimeout() {}, clearTimeout() {}, setInterval() {},
    fetch(url, options) { requests.push({url, options}); return Promise.resolve(reply); }
  });
  vm.runInContext(app + "\nuser={role:'admin', csrf:'test-csrf'}; state={endpoint_package_format:format};", context);
  const button = {dataset: {action: 'endpoint-package'}, disabled: false};
  return {
    context, downloads, requests, button, toast: () => node('#toast').textContent,
    click: () => click({target: {closest: selector => selector === '[data-action]' ? button : null}})
  };
}
function attachment(name, type) {
  return new Response('inert fixture', {headers: {
    'Content-Disposition': 'attachment; filename="' + name + '"', 'Content-Type': type
  }});
}
const msi = 'GuardDesk-Agent-0.4.150-x64.msi', trialZip = 'GuardDesk-Endpoint-0.4.77.zip';

test('standard center downloads its advertised MSI using the authenticated manual endpoint', async () => {
  const page = consolePage('msi', attachment(msi, 'application/x-msi'));
  assert.match(page.context.enrollButton(), /下載 Agent 安裝檔（MSI）/);
  assert.doesNotMatch(page.context.deviceTable([]), /ZIP|cmd/);
  await page.click();
  assert.deepEqual(page.downloads, [msi]);
  assert.equal(page.requests.length, 1);
  const {url, options} = page.requests[0];
  assert.equal(url, '/api/endpoint-package');
  assert.equal(options.method, 'POST');
  assert.equal(options.headers['X-CSRF-Token'], 'test-csrf');
  assert.equal(options.body, '{}');
  assert.match(page.toast(), /MSI 已開始下載/);
  vm.runInContext("user.role='auditor';", page.context);
  assert.equal(page.context.enrollButton(), '');
});

test('remote trial keeps its versioned ZIP and extraction instructions', async () => {
  const page = consolePage('remote_trial_zip', attachment(trialZip, 'application/zip'));
  assert.match(page.context.enrollButton(), /遠端測試安裝包（ZIP）/);
  await page.click();
  assert.deepEqual(page.downloads, [trialZip]);
  assert.match(page.toast(), /Setup-Endpoint\.cmd/);
});

for (const [format, filename, type] of [
  ['msi', trialZip, 'application/zip'],
  ['msi', msi, 'application/zip'],
  ['msi', 'GuardDesk-Agent-Review-Only-x64.msi', 'application/x-msi'],
  ['msi', msi + '.exe', 'application/x-msi'],
  [undefined, trialZip, 'application/zip'],
  ['remote_trial_zip', msi, 'application/x-msi']
]) {
  test(`${format}: rejects mismatched ${filename} (${type})`, async () => {
    const page = consolePage(format, attachment(filename, type));
    await page.click();
    assert.deepEqual(page.downloads, []);
    assert.match(page.toast(), /格式不符/);
    assert.equal(page.button.disabled, false);
  });
}

test('unpublished release displays the server reason and leaves the action available', async () => {
  const reason = '尚未發布可安裝的 Agent MSI';
  const page = consolePage('msi', Response.json({error: reason}, {status: 409}));
  await page.click();
  assert.deepEqual(page.downloads, []);
  assert.equal(page.toast(), reason);
  assert.equal(page.button.disabled, false);
});

test('a gateway error without a JSON reason reports the HTTP status', async () => {
  const page = consolePage('msi', new Response('Service unavailable', {status: 503}));
  await page.click();
  assert.deepEqual(page.downloads, []);
  assert.match(page.toast(), /HTTP 503/);
});
