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
  return {metrics: rows.map(row => row.children.map(child => child.textContent)), text: view.textContent};
}

test('a funded watch-only descriptor wallet presents its observed trusted amount', async () => {
  const {info, balances} = observed.observer;
  assert.equal(info.private_keys_enabled, false);
  assert.ok(Number(balances.mine.trusted) > 0);
  const {metrics} = await overview({info, balances});
  assert.deepEqual(metrics[0], ['Trusted balance', `${balances.mine.trusted} BTX`, 'Watch-only wallet']);
});

test('an external signer is identified independently of a watch-only wallet', async () => {
  const {balances, info} = observed.observer;
  const {metrics} = await overview({balances, info: {...info, external_signer: true}});
  assert.deepEqual(metrics[0], ['Trusted balance', `${balances.mine.trusted} BTX`, 'External signer required']);
});

test('a standard wallet retains the trusted, pending and immature amounts, and privacy hides all three', async () => {
  const expected = Object.values(observed.standard.balances.mine).map(amount => `${amount} BTX`);
  const {metrics: visible} = await overview(observed.standard);
  assert.deepEqual(visible.map(row => row[1]), expected);
  assert.deepEqual(visible.slice(1).map(row => row[0]), ['Pending', 'Immature']);
  const {metrics: masked} = await overview(observed.standard, true);
  assert.deepEqual(masked.map(row => row[1]), ['••••', '••••', '••••']);
});

test('an incomplete wallet balance stays marked even when no lag is reported', async () => {
  const {info, balances} = observed.observer;
  const {metrics, text} = await overview({info, balances: {...balances, watch_ready: false, blocks_behind: 0}});
  assert.match(text, /Balances not ready\./);
  assert.deepEqual(metrics[0], ['Trusted balance', `${balances.mine.trusted} BTX`, 'Watch-only wallet']);
});

test('a reported lag and stale chain keep their distinct meaning with privacy on', async () => {
  const {info, balances} = observed.observer;
  const {metrics, text} = await overview({info, balances: {...balances, watch_ready: false, blocks_behind: '17', chain_stale: true}}, true);
  assert.match(text, /Balances not ready, 17 blocks behind/);
  assert.match(text, /Node chain is stale/);
  assert.deepEqual(metrics[0], ['Trusted balance', '••••', 'Watch-only wallet']);
});
