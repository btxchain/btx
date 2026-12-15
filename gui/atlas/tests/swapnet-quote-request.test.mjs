import assert from 'node:assert/strict';
import {test} from 'node:test';

import {swapnetWorkspace} from '../web/views/swapnet-workspace.js';
import {buttonNamed, findAll, fire, installDom, settle} from './dom-stub.mjs';

const REQUEST_A = 'a'.repeat(64);
const REQUEST_B = 'b'.repeat(64);

function quotes(id, provider, minimum_receive_atoms) {
  return {quotes: [{id, provider, minimum_receive_atoms}]};
}

const replyA = quotes('1'.repeat(64), 'First fixture maker', '100');
const replyB = quotes('2'.repeat(64), 'Second fixture maker', '200');

async function openQuotes(t) {
  installDom();
  const requests = [];
  const replies = new Map([[REQUEST_A, replyA], [REQUEST_B, replyB]]);
  const status = {
    listwallets: [], getswapnetworkinfo: {}, getswapreadiness: {},
    getswapmode: {mode: 'observe', discovery_enabled: false}, getswapauthinfo: {},
    listswappublicoffers: {offers: []},
  };
  const operations = [];
  const bridge = {
    epoch: 1,
    async read(method, params) {
      if (method === 'getswapquotes') {
        const [request] = params;
        requests.push(request);
        assert.ok(replies.has(request.request_id), 'unexpected request');
        return {result: await replies.get(request.request_id)};
      }
      assert.ok(Object.hasOwn(status, method), method);
      return {result: status[method]};
    },
    prepare() { operations.push('prepare'); throw Error('Quote reads must not prepare an operation'); },
    execute() { operations.push('execute'); throw Error('Quote reads must not execute an operation'); },
  };
  const root = swapnetWorkspace({bridge});
  t.after(() => {
    root.dispose();
    assert.deepEqual(operations, []);
  });
  await settle();
  fire(buttonNamed(root, 'Quotes'), 'click');
  await settle();

  const input = findAll(root, node => node.getAttribute('aria-label') === 'Request identifier')[0];
  assert.ok(input, 'quote request field');
  return {
    root, replies, requests,
    enter(id) {
      input.value = id;
      fire(input, 'input');
    },
    async refresh() {
      fire(buttonNamed(root, 'Refresh quotes'), 'click');
      await settle();
    },
  };
}

test('editing the request ID clears the prior visible quotes before a second read', async t => {
  const ui = await openQuotes(t);
  ui.enter(REQUEST_A);
  await ui.refresh();
  assert.match(ui.root.textContent, /First fixture maker/);

  ui.enter(REQUEST_B);
  assert.doesNotMatch(ui.root.textContent, /First fixture maker/);
  assert.equal(buttonNamed(ui.root, 'Preview this exact trade'), undefined);
  assert.deepEqual(ui.requests, [{request_id: REQUEST_A}]);

  await ui.refresh();
  assert.match(ui.root.textContent, /Second fixture maker/);
  assert.match(ui.root.textContent, /Net floor: 200 output atoms/);
  assert.deepEqual(ui.requests, [{request_id: REQUEST_A}, {request_id: REQUEST_B}]);
});

test('a late quote reply cannot populate the panel after an edit without a second read', async t => {
  const ui = await openQuotes(t);
  let release;
  ui.replies.set(REQUEST_A, new Promise(resolve => { release = resolve; }));
  ui.enter(REQUEST_A);
  await ui.refresh();
  ui.enter(REQUEST_B);
  release(replyA);
  await settle();

  assert.doesNotMatch(ui.root.textContent, /First fixture maker/);
  assert.deepEqual(ui.requests, [{request_id: REQUEST_A}]);
  await ui.refresh();
  assert.match(ui.root.textContent, /Second fixture maker/);
});

test('whitespace edits and a refresh keep working for the same request ID', async t => {
  const ui = await openQuotes(t);
  ui.enter(REQUEST_A);
  await ui.refresh();
  ui.enter(` ${REQUEST_A} `);
  assert.match(ui.root.textContent, /First fixture maker/);
  assert.deepEqual(ui.requests, [{request_id: REQUEST_A}]);

  ui.replies.set(REQUEST_A, quotes('3'.repeat(64), 'Refreshed fixture maker', '110'));
  await ui.refresh();
  assert.doesNotMatch(ui.root.textContent, /First fixture maker/);
  assert.match(ui.root.textContent, /Refreshed fixture maker/);
  assert.match(ui.root.textContent, /Net floor: 110 output atoms/);
  assert.deepEqual(ui.requests, [{request_id: REQUEST_A}, {request_id: REQUEST_A}]);
});
