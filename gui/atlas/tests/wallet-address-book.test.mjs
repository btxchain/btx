import test from 'node:test';
import assert from 'node:assert/strict';
import {fakeApp, findAll, installDom, settle} from './dom-stub.mjs';
import {walletView} from '../web/views/wallet.js';

async function mountAddressBook({sendingLabel = 'shared', entries = {}, labelError} = {}) {
  installDom();
  const createElement = document.createElement;
  document.createElement = tag => {
    const node = createElement(tag);
    node.querySelectorAll = selector => findAll(node, child => child.tagName === selector.toUpperCase());
    return node;
  };

  const app = fakeApp();
  app.preferences = {unit: 'BTX'};
  app.state.state.wallet = null;
  app.state.update = value => Object.assign(app.state.state, value);
  const reads = [];
  app.bridge.execute = () => assert.fail('Opening the address book should only read the wallet');
  app.bridge.read = async (method, params, wallet) => {
    if (method === 'listwallets') return {result: ['test']};
    assert.equal(wallet, 'test');
    reads.push(method);
    switch (method) {
      case 'listreceivedbyaddress':
        assert.deepEqual(params, [0, true, true]);
        return {result: [{address: 'fixture-receiving', label: 'shared', amount: '0', confirmations: 0}]};
      case 'listlabels':
        assert.deepEqual(params, ['send']);
        if (labelError) throw labelError;
        return {result: [sendingLabel]};
      case 'getaddressesbylabel':
        assert.deepEqual(params, [sendingLabel]);
        return {result: entries};
      case 'listaddressgroupings':
        return {result: [[['fixture-wallet-group', '0', 'owned']]]};
      default:
        assert.fail(`Unexpected wallet read: ${method}`);
    }
  };

  const view = walletView(app, {tab: 'Address book'});
  await settle();
  assert.deepEqual(app.prepared, []);
  return {view, reads, tables: findAll(view, node => node.tagName === 'TABLE')};
}

function listedAddresses(table) {
  const [body] = findAll(table, node => node.tagName === 'TBODY');
  return body.children.map(row => row.children[1]?.textContent);
}

test('Sending shows only send-purpose addresses that share a receiving label', async () => {
  const {tables, reads} = await mountAddressBook({entries: {
    'fixture-recipient': {purpose: 'send'},
    'fixture-receiving': {purpose: 'receive'},
    'fixture-unknown-purpose': {purpose: 'unknown'},
    'fixture-missing-purpose': {},
  }});
  assert.deepEqual(reads, ['listreceivedbyaddress', 'listlabels', 'getaddressesbylabel']);
  assert.equal(tables.length, 2);
  assert.deepEqual(listedAddresses(tables[0]), ['fixture-receiving']);
  assert.deepEqual(listedAddresses(tables[1]), ['fixture-recipient']);
});

test('a normal saved recipient and a receiving address stay in their respective lists', async () => {
  const {tables} = await mountAddressBook({
    sendingLabel: 'vendor',
    entries: {'fixture-vendor': {purpose: 'send'}},
  });
  assert.equal(tables.length, 2);
  assert.deepEqual(listedAddresses(tables[0]), ['fixture-receiving']);
  assert.deepEqual(listedAddresses(tables[1]), ['fixture-vendor']);
});

test('a failed sending-label read does not substitute wallet-owned addresses', async () => {
  const {view, reads, tables} = await mountAddressBook({labelError: Error('sending labels unavailable')});
  const alerts = findAll(view, node => node.getAttribute('role') === 'alert');
  assert.ok(alerts.some(node => node.textContent.includes('sending labels unavailable')));
  assert.deepEqual(listedAddresses(tables[0]), ['fixture-receiving']);
  assert.doesNotMatch(view.textContent, /fixture-wallet-group/);
  assert.deepEqual(reads, ['listreceivedbyaddress', 'listlabels']);
});
