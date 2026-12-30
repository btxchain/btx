import test from 'node:test';
import assert from 'node:assert/strict';
import {buttonNamed, fakeApp, fieldInput, findAll, fire, installDom, settle} from './dom-stub.mjs';
import {walletView} from '../web/views/wallet.js';

const alphaCoin = {txid: 'a'.repeat(64), vout: 1};
const betaCoin = {txid: 'b'.repeat(64), vout: 2};

async function mount({delayAlpha = false, coinCount = 1} = {}) {
  installDom();
  const create = document.createElement;
  document.createElement = tag => {
    const element = create(tag);
    element.querySelectorAll = selector => findAll(element, n => selector === '[data-coin]' && n.dataset.coin !== undefined);
    return element;
  };
  const app = fakeApp();
  app.preferences = {unit: 'BTX'};
  app.state.state.wallet = null;
  app.state.update = values => Object.assign(app.state.state, values);
  app.bridge.epoch = 1;
  app.bridge.execute = () => assert.fail('wallet coin selection must not execute an operation');
  let releaseAlpha;
  app.bridge.read = async (method, params, wallet) => {
    if (method === 'listwallets') return {result: ['alpha', 'beta'], epoch: app.bridge.epoch};
    if (method === 'listunspent') {
      assert.ok(wallet === 'alpha' || wallet === 'beta');
      if (wallet === 'alpha' && delayAlpha) {
        await new Promise(resolve => { releaseAlpha = resolve; });
      }
      // The node returns at most maximumCount coins; one coin takes about 900 bytes, and a reply
      // over 4 MiB is refused by the desktop bridge.
      const count = Math.min(coinCount, params[4]?.maximumCount ?? coinCount);
      if (count * 900 > 4 * 1024 * 1024) throw new Error('RPC response exceeded the byte budget');
      const coin = wallet === 'alpha' ? alphaCoin : betaCoin;
      return {result: Array.from({length: count}, (_, i) => ({...coin, vout: coin.vout + i, amount: '2', confirmations: 1}))};
    }
    assert.fail(`Unexpected read ${method}`);
  };
  const drafts = [];
  app.bridge.money = async (action, params) => {
    assert.equal(action, 'prepare');
    drafts.push(params.draft);
    return {id: 'fixture', state: 'UNSIGNED'};
  };
  const root = walletView(app, {tab: 'Coins'});
  await settle();
  const picker = findAll(root, n => n.getAttribute('aria-label') === 'Select wallet')[0];
  async function select(name) {
    picker.value = name;
    fire(picker, 'change');
    await settle();
  }
  async function click(name) {
    const button = buttonNamed(root, name);
    assert.ok(button, `expected button ${name}`);
    fire(button, 'click');
    await settle();
  }
  async function prepare() {
    fieldInput(root, 'Recipient address').value = 'fixture-recipient';
    fieldInput(root, 'Amount (BTX)').value = '1';
    await click('Prepare unsigned transaction');
    assert.ok(drafts.length, 'the composer must reach the prepare boundary');
    return drafts.at(-1);
  }
  return {
    root, select, click, prepare,
    reconnect: () => { app.bridge.epoch++; },
    releaseAlpha: () => releaseAlpha(),
  };
}

test('an ordinary wallet switch does not reuse the first wallet’s selected coin', async () => {
  const ui = await mount();
  await ui.select('alpha');
  await ui.click('Select all');
  await ui.click('Use selected inputs');
  await ui.select('beta');
  const draft = await ui.prepare();
  assert.equal(draft.wallet, 'beta');
  assert.deepEqual(draft.inputs, []);
  assert.match(ui.root.textContent, /0 explicitly selected inputs/);
});

test('explicit coin selection reaches the same wallet’s composer', async () => {
  const ui = await mount();
  await ui.select('beta');
  await ui.click('Select all');
  await ui.click('Use selected inputs');
  const draft = await ui.prepare();
  assert.equal(draft.wallet, 'beta');
  assert.deepEqual(draft.inputs, [betaCoin]);
  assert.match(ui.root.textContent, /1 explicitly selected inputs/);
});

test('a fresh connection does not reuse selection from a different connection with the same wallet name', async () => {
  const ui = await mount();
  await ui.select('alpha');
  await ui.click('Select all');
  ui.reconnect();
  await ui.click('Send');
  const draft = await ui.prepare();
  assert.equal(draft.wallet, 'alpha');
  assert.deepEqual(draft.inputs, []);
});

test('a late coin list cannot add the previous wallet’s controls to the new wallet', async () => {
  const ui = await mount({delayAlpha: true});
  await ui.select('alpha');
  await ui.select('beta');
  ui.releaseAlpha();
  await settle();
  const selections = findAll(ui.root, n => n.tagName === 'BUTTON' && n.textContent === 'Select all');
  await ui.click('Select all');
  await ui.click('Use selected inputs');
  const draft = await ui.prepare();
  assert.equal(draft.wallet, 'beta');
  assert.deepEqual(draft.inputs, [betaCoin]);
  assert.equal(selections.length, 1);
});

test('a wallet with more coins than one reply holds still lists coins and says that some are missing', async () => {
  const ui = await mount({coinCount: 6000});
  await ui.select('alpha');
  assert.ok(ui.root.textContent.includes('This wallet has more than 4000 coins.'));
  await ui.click('Select all');
  assert.ok(ui.root.textContent.includes('4000 selected'));
  const small = await mount({coinCount: 4000});
  await small.select('alpha');
  assert.ok(!small.root.textContent.includes('This wallet has more than'));
});
