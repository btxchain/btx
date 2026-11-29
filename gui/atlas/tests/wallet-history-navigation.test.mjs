import test from 'node:test';
import assert from 'node:assert/strict';
import {buttonNamed, fakeApp, findAll, fire, installDom, settle} from './dom-stub.mjs';
import {walletView} from '../web/views/wallet.js';

test('wallet history displays and exports the most recently selected page', async () => {
  installDom();
  const create = document.createElement;
  document.createElement = tag => {
    const element = create(tag);
    element.querySelectorAll = selector => findAll(element, n => n.tagName === selector.toUpperCase());
    return element;
  };
  const app = fakeApp();
  app.preferences = {unit: 'BTX'};
  app.state.state.wallet = '';
  app.state.update = value => Object.assign(app.state.state, value);
  const reads = [], files = [];
  app.bridge.read = async (method, args) => {
    if (method === 'listwallets') return {result: ['test']};
    assert.equal(method, 'listtransactions');
    return new Promise((resolve, reject) => {
      reads.push({
        offset: args[2], reject,
        finish: txid => resolve({result: [{txid, category: 'receive', amount: '1', time: 1}]})
      });
    });
  };
  app.bridge.export = async (text, name) => files.push({text, name});
  const page = walletView(app, {tab: 'History'});
  await settle();
  reads[0].finish('initial-record');
  await settle();
  assert.ok(page.textContent.includes('initial-record'));
  fire(buttonNamed(page, 'Older'), 'click');
  fire(buttonNamed(page, 'Newer'), 'click');
  assert.deepEqual(reads.map(read => read.offset), [0, 100, 0]);
  reads[2].finish('newest-record');
  await settle();
  reads[1].finish('older-record');
  await settle();
  fire(buttonNamed(page, 'Export this page'), 'click');
  await settle();
  assert.equal(files.length, 1);
  assert.equal(files[0].name, 'wallet-history.csv');
  assert.ok(files[0].text.includes('newest-record'), 'CSV must match the latest selected page');
  assert.ok(!files[0].text.includes('older-record'));
  assert.ok(page.textContent.includes('newest-record'));
  assert.ok(!page.textContent.includes('older-record'));
  fire(buttonNamed(page, 'Older'), 'click');
  reads[3].finish('older-record');
  await settle();
  assert.ok(page.textContent.includes('older-record'), 'a normal older-page request still works');
  assert.ok(page.textContent.includes('Native page starts at transaction 100'));
  fire(buttonNamed(page, 'Older'), 'click');
  fire(findAll(page, n => n.getAttribute('aria-label') === 'Filter transactions')[0], 'input');
  assert.ok(page.textContent.includes('Native page starts at transaction 100'), 'filter keeps the loaded page label while the next page is pending');
  assert.equal(reads[4].offset, 200);
  reads[4].reject(new Error('history unavailable'));
  await settle();
  fire(buttonNamed(page, 'Older'), 'click');
  assert.equal(reads[5].offset, 200, 'retry requests the first unread page');
  reads[5].finish('retried-record');
  await settle();
  assert.ok(page.textContent.includes('retried-record'));
});
