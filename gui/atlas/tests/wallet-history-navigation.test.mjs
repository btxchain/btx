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
  app.state.state.wallet = null;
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

function historyRow(txid) {
  return {txid, category: 'receive', amount: '1', time: 1};
}

async function mountHistoryExport() {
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
  app.state.update = value => Object.assign(app.state.state, value);
  app.bridge.epoch = 1;
  const reads = [], files = [];
  app.bridge.read = async (method, args, wallet) => {
    if (method === 'listwallets') return {result: ['alpha', 'beta'], epoch: app.bridge.epoch};
    assert.equal(method, 'listtransactions');
    return new Promise(resolve => reads.push({
      scope: `${wallet}:${args[2]}`,
      finish: (result, epoch = app.bridge.epoch) => resolve({result, epoch}),
    }));
  };
  app.bridge.export = async (text, name) => files.push({text, name});
  app.bridge.execute = () => assert.fail('History export must only use reads');
  const page = walletView(app, {tab: 'History'});
  await settle();
  const picker = findAll(page, node => node.getAttribute('aria-label') === 'Select wallet')[0];
  const select = wallet => {
    picker.value = wallet;
    fire(picker, 'change');
  };
  select('alpha');
  reads[0].finish([historyRow('alpha-initial')]);
  await settle();
  return {app, page, select, reads, files};
}

function fullHistoryPage() {
  return Array.from({length: 100}, (_, i) => historyRow(`alpha-export-${i}`));
}

test('switching wallets stops an unfinished full-history export', async () => {
  const {page, select, reads, files} = await mountHistoryExport();
  fire(buttonNamed(page, 'Export loaded history'), 'click');
  select('beta');
  reads[2].finish([historyRow('beta-initial')]);
  reads[1].finish(fullHistoryPage());
  await settle();
  // Answer any unexpected follow-up to observe its actual CSV, if one is produced.
  for (const read of reads.slice(3)) read.finish([historyRow('beta-export')]);
  await settle();

  assert.ok(page.textContent.includes('beta-initial'));
  assert.deepEqual({
    reads: reads.map(read => read.scope),
    files: files.map(({name, text}) => ({
      name,
      alpha: text.includes('"alpha-export-0"'),
      beta: text.includes('"beta-export"'),
    })),
  }, {reads: ['alpha:0', 'alpha:0', 'beta:0'], files: []});
});

test('a full-history export stops on a connection change', async () => {
  const {app, page, reads, files} = await mountHistoryExport();
  fire(buttonNamed(page, 'Export loaded history'), 'click');
  const startingEpoch = app.bridge.epoch;
  app.bridge.epoch++;
  reads[1].finish(fullHistoryPage(), startingEpoch);
  await settle();
  for (const read of reads.slice(2)) read.finish([historyRow('another-connection')]);
  await settle();

  assert.deepEqual({
    reads: reads.map(read => read.scope),
    files: files.map(({name}) => name),
  }, {reads: ['alpha:0', 'alpha:0'], files: []});
});

test('a new native response epoch stops an export before the bridge reports the change', async () => {
  const {app, page, reads, files} = await mountHistoryExport();
  const startingEpoch = app.bridge.epoch;
  fire(buttonNamed(page, 'Export loaded history'), 'click');
  reads[1].finish(fullHistoryPage(), startingEpoch);
  await settle();
  assert.deepEqual(reads.map(read => read.scope), ['alpha:0', 'alpha:0', 'alpha:100']);

  reads[2].finish([historyRow('another-connection')], startingEpoch + 1);
  await settle();

  assert.equal(app.bridge.epoch, startingEpoch, 'the frontend connection status has not updated yet');
  assert.deepEqual(files.map(({name}) => name), []);
});

test('an uninterrupted full-history export includes both pages from the selected wallet', async () => {
  const {page, reads, files} = await mountHistoryExport();
  fire(buttonNamed(page, 'Export loaded history'), 'click');
  reads[1].finish(fullHistoryPage());
  await settle();
  assert.deepEqual(reads.map(read => read.scope), ['alpha:0', 'alpha:0', 'alpha:100']);
  assert.equal(files.length, 0, 'the first full page is not yet an export');
  reads[2].finish([historyRow('alpha-export-final')]);
  await settle();

  assert.equal(files.length, 1);
  assert.equal(files[0].name, 'wallet-history.csv');
  const lines = files[0].text.split('\r\n');
  assert.equal(lines.length, 102, 'header and all 101 records');
  assert.ok(lines[1].endsWith('"alpha-export-0"'));
  assert.ok(lines[100].endsWith('"alpha-export-99"'));
  assert.ok(lines[101].endsWith('"alpha-export-final"'));
  assert.ok(page.textContent.includes('Exported 101 transactions.'));
});

test('the history export keeps a sent amount as a number and still guards formula text', async () => {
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
  app.state.update = value => Object.assign(app.state.state, value);
  const files = [];
  app.bridge.read = async method => {
    if (method === 'listwallets') return {result: ['test']};
    assert.equal(method, 'listtransactions');
    return {result: [
      {txid: 'sent', category: 'send', amount: '-1.50000000', address: '=1+1', confirmations: '3', time: '1'},
      {txid: 'received', category: 'receive', amount: '2.00000000', address: '-1+1', confirmations: '3', time: '2'},
    ]};
  };
  app.bridge.export = async (text, name) => files.push({text, name});
  const page = walletView(app, {tab: 'History'});
  await settle();
  fire(buttonNamed(page, 'Export this page'), 'click');
  await settle();
  assert.equal(files.length, 1);
  const rows = files[0].text.split('\r\n').map(line => line.slice(1, -1).split('","'));
  const amount = rows[0].indexOf('amount');
  const address = rows[0].indexOf('address');
  assert.deepEqual(rows.slice(1).map(row => row[amount]), ['-1.50000000', '2.00000000']);
  assert.equal(rows.slice(1).reduce((sum, row) => sum + Number(row[amount]), 0), 0.5);
  assert.deepEqual(rows.slice(1).map(row => row[address]), ["'=1+1", "'-1+1"]);
});
