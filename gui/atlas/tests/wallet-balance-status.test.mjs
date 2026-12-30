import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {test} from 'node:test';
import {fakeApp, findAll, installDom, settle} from './dom-stub.mjs';
import {walletView} from '../web/views/wallet.js';

const standardInfo = {private_keys_enabled: true, external_signer: false, descriptors: true};
const watchInfo = {...standardInfo, private_keys_enabled: false};
const regularBalances = {mine: {trusted: '20.00000000', untrusted_pending: '0.00000000', immature: '2000.00000000'}};
const watchBalances = {mine: {...regularBalances.mine}};
const observed = process.env.ATLAS_BALANCE_OBSERVATION
  ? JSON.parse(readFileSync(process.env.ATLAS_BALANCE_OBSERVATION, 'utf8')).wallets
  : {standard: {info: standardInfo, balances: regularBalances}, observer: {info: watchInfo, balances: watchBalances}};

async function overview({info, balances}, privacy = false) {
  const doc = installDom();
  const create = doc.createElement;
  doc.createElement = tag => {
    const node = create(tag);
    node.querySelectorAll = selector => findAll(node, child => child.tagName === selector.toUpperCase());
    return node;
  };
  const app = fakeApp();
  app.preferences = {unit: 'BTX'};
  app.state.state.wallet = null;
  app.state.state.privacy = privacy;
  app.state.update = values => Object.assign(app.state.state, values);
  app.bridge.read = async method => {
    const responses = {listwallets: ['demo-wallet'], getwalletinfo: info, getbalances: balances, listtransactions: []};
    assert.ok(Object.hasOwn(responses, method), method);
    return {result: responses[method]};
  };
  const view = walletView(app);
  await settle();
  const rows = findAll(view, element => element.className === 'metric');
  return rows.map(row => row.children.map(child => child.textContent));
}

test('a funded watch-only descriptor wallet presents its observed trusted amount', async () => {
  const {info, balances} = observed.observer;
  assert.equal(info.private_keys_enabled, false);
  assert.ok(Number(balances.mine.trusted) > 0);
  const metrics = await overview({info, balances});
  assert.deepEqual(metrics[0], ['Trusted balance', `${balances.mine.trusted} BTX`, 'Watch-only wallet']);
});

test('an external signer is identified independently of a watch-only wallet', async () => {
  const {balances, info} = observed.observer;
  const metrics = await overview({balances, info: {...info, external_signer: true}});
  assert.deepEqual(metrics[0], ['Trusted balance', `${balances.mine.trusted} BTX`, 'External signer required']);
});

test('a standard wallet retains the trusted, pending and immature amounts, and privacy hides all three', async () => {
  const expected = Object.values(observed.standard.balances.mine).map(amount => `${amount} BTX`);
  const visible = await overview(observed.standard);
  assert.deepEqual(visible.map(row => row[1]), expected);
  assert.deepEqual(visible.slice(1).map(row => row[0]), ['Pending', 'Immature']);
  const masked = await overview(observed.standard, true);
  assert.deepEqual(masked.map(row => row[1]), ['••••', '••••', '••••']);
});

test('coins on reused addresses are shown next to the trusted balance that leaves them out', async () => {
  const {info} = observed.standard;
  const mine = {trusted: '14.99992166', untrusted_pending: '0.00000000', immature: '2000.00000000', used: '240.00000000'};
  const metrics = await overview({info, balances: {mine}});
  assert.equal(metrics.length, 4);
  assert.deepEqual(metrics[0].slice(0, 2), ['Trusted balance', '14.99992166 BTX']);
  assert.deepEqual(metrics[3].slice(0, 2), ['On reused addresses', '240.00000000 BTX']);
  assert.equal((await overview({info, balances: {mine}}, true))[3][1], '••••');
  assert.equal((await overview({info, balances: {mine: {...mine, used: '0.00000000'}}})).length, 3);
});
