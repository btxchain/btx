import test from 'node:test';
import assert from 'node:assert/strict';
import {buttonNamed, fakeApp, findAll, fire, installDom, settle} from './dom-stub.mjs';
import {walletView} from '../web/views/wallet.js';

async function mount() {
  installDom();
  const create = document.createElement;
  document.createElement = tag => {
    const element = create(tag);
    element.querySelectorAll = selector => findAll(element, n => n.tagName === selector.toUpperCase());
    return element;
  };
  const app = fakeApp();
  app.preferences = {unit: 'BTX'};
  app.state.state.wallet = null;
  app.state.update = values => Object.assign(app.state.state, values);
  const pending = [];
  app.bridge.read = async (method, _params, wallet) => {
    if (method === 'listwallets') return {result: ['alpha', 'beta']};
    if (method === 'getwalletinfo') return {result: {private_keys_enabled: false}};
    if (method === 'listtransactions') return {result: []};
    assert.equal(method, 'getbalances');
    return new Promise((resolve, reject) => {
      pending.push({
        wallet,
        finish: trusted => resolve({result: {mine: {trusted, untrusted_pending: '0', immature: '0'}}}),
        reject,
      });
    });
  };
  app.bridge.execute = () => assert.fail('The read-only flow must not execute an operation');
  const root = walletView(app);
  await settle();
  const picker = findAll(root, n => n.getAttribute('aria-label') === 'Select wallet')[0];
  function select(name) {
    picker.value = name;
    fire(picker, 'change');
  }
  function click(name) {
    const button = findAll(root, n => n.dataset.walletTab === name)[0];
    assert.ok(button, name);
    fire(button, 'click');
  }
  const hasBalance = value =>
    findAll(root, n => n.tagName === 'STRONG' && n.textContent === `${value}.00000000 BTX`).length > 0;
  return {root, pending, select, click, hasBalance};
}

test('changing wallet clears the previous balance even while the new wallet read fails', async () => {
  const ui = await mount();
  ui.select('alpha');
  ui.pending[0].finish('17');
  await settle();
  assert.ok(ui.hasBalance(17));

  ui.select('beta');
  const pendingShowsAlpha = ui.hasBalance(17);
  ui.pending[1].reject(new Error('beta wallet unavailable'));
  await settle();
  const failureShowsAlpha = ui.hasBalance(17);
  assert.match(ui.root.textContent, /beta wallet unavailable/);

  ui.click('Overview');
  ui.pending[2].finish('29');
  await settle();
  assert.ok(ui.hasBalance(29));
  assert.deepEqual(ui.pending.map(row => row.wallet), ['alpha', 'beta', 'beta']);
  assert.deepEqual({pendingShowsAlpha, failureShowsAlpha}, {
    pendingShowsAlpha: false, failureShowsAlpha: false,
  });
});

test('a delayed Overview cannot replace a newer balance after switching away and back', async () => {
  const ui = await mount();
  ui.select('alpha');
  ui.select('beta');
  ui.select('alpha');
  ui.pending[2].finish('31');
  await settle();
  ui.pending[1].finish('22');
  ui.pending[0].finish('11');
  await settle();

  assert.deepEqual(ui.pending.map(row => row.wallet), ['alpha', 'beta', 'alpha']);
  assert.ok(ui.hasBalance(31), "the latest Overview balance stays visible");
  assert.ok(!ui.hasBalance(11), "the first alpha response stays hidden");
  assert.ok(!ui.hasBalance(22), "beta does not replace alpha");
  assert.equal(findAll(ui.root, n => n.tagName === 'H2' && n.textContent === 'alpha').length, 1);
});

test('an abandoned Overview success or error cannot add panels to Receive', async () => {
  const ui = await mount();
  ui.select('alpha');
  ui.click('Receive');
  ui.pending[0].finish('17');
  await settle();
  const receiveStillVisible = Boolean(buttonNamed(ui.root, 'Create receiving address — native review'));
  const lateBalanceRendered = ui.hasBalance(17);
  const lateOverviewRendered = ui.root.textContent.includes('Wallet and recovery functions');

  ui.click('Overview');
  ui.click('Receive');
  ui.pending[1].reject(new Error('abandoned Overview error'));
  await settle();
  const lateErrorRendered = ui.root.textContent.includes('abandoned Overview error');
  assert.deepEqual({receiveStillVisible, lateBalanceRendered, lateOverviewRendered, lateErrorRendered}, {
    receiveStillVisible: true, lateBalanceRendered: false, lateOverviewRendered: false, lateErrorRendered: false,
  });
});

test('a current balance remains visible when the same wallet changes tabs', async () => {
  const ui = await mount();
  ui.select('alpha');
  ui.pending[0].finish('17');
  await settle();
  ui.click('Receive');
  assert.ok(ui.hasBalance(17));
  assert.ok(buttonNamed(ui.root, 'Create receiving address — native review'));
});
