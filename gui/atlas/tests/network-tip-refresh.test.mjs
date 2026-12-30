import assert from 'node:assert/strict';
import {test} from 'node:test';
import {findAll, installDom, settle} from './dom-stub.mjs';
import {Store} from '../web/core/store.js';
import {networkView} from '../web/views/network.js';

const GENESIS = '0'.repeat(64);
const FIRST_TIP = '1'.repeat(64);
const REPLACEMENT = '2'.repeat(64);
const NEXT_TIP = '3'.repeat(64);

function networkFixture({rejectOnce, headerOnly} = {}) {
  const doc = installDom();
  const create = doc.createElement;
  doc.createElement = tag => {
    const node = create(tag);
    node.querySelectorAll = selector => findAll(node, child => child.tagName === selector.toUpperCase());
    return node;
  };
  const hashes = [GENESIS, FIRST_TIP];
  const calls = [];
  const chain = (blocks, hash) => ({getblockchaininfo: {result: {chain: 'regtest', blocks, bestblockhash: hash}}});
  const app = {
    state: new Store({sources: chain('1', FIRST_TIP)}),
    mempoolSamples: [],
    bridge: {
      async read(method, [argument]) {
        calls.push(method);
        if (method === rejectOnce) {
          rejectOnce = null;
          throw new Error('Temporary block lookup failure');
        }
        if (method === 'getblockhash') return {result: hashes[Number(String(argument))]};
        assert.equal(method, 'getblockheader');
        if (argument === headerOnly) return {result: {hash: argument, time: '7'}};
        return {result: {hash: argument, time: '1', nTx: '2'}};
      },
    },
  };
  const view = networkView(app);
  const [blocks] = findAll(view, node => node.tagName === 'SECTION' &&
    node.children[0]?.textContent === 'Recent blocks');
  assert.ok(blocks);
  return {
    calls, blocks,
    redraw() { app.state.update({privacy: false}); },
    observe(height, hash) {
      hashes[height] = hash;
      app.state.update({sources: chain(String(height), hash)});
    },
  };
}

test('Recent blocks updates after a same-height tip replacement', async () => {
  const {blocks, observe} = networkFixture();
  await settle();
  assert.ok(blocks.textContent.includes(FIRST_TIP));

  observe(1, REPLACEMENT);
  await settle();

  assert.ok(blocks.textContent.includes(REPLACEMENT), 'replacement tip must be rendered');
  assert.ok(!blocks.textContent.includes(FIRST_TIP), 'old tip must be removed');
});

test('Recent blocks does not reread an unchanged tip', async () => {
  const {calls, observe} = networkFixture();
  await settle();
  assert.equal(calls.length, 4);

  observe(1, FIRST_TIP);
  await settle();

  assert.equal(calls.length, 4);
});

test('Recent blocks still updates when the height advances', async () => {
  const {blocks, observe} = networkFixture();
  await settle();
  observe(2, NEXT_TIP);
  await settle();

  assert.ok(blocks.textContent.includes(NEXT_TIP));
  assert.ok(blocks.textContent.includes(FIRST_TIP));
});


test('an available header without its body shows hash and time and keeps its count unknown', async () => {
  const {blocks, calls, observe} = networkFixture({headerOnly: FIRST_TIP});
  await settle();
  const [tip] = findAll(blocks, node => node.tagName === 'TR' && node.textContent.includes(FIRST_TIP));
  assert.ok(tip);
  assert.equal(tip.children[1].textContent, '7');
  assert.equal(tip.children[2].textContent.trim(), '');
  const count = calls.length;
  observe(1, FIRST_TIP);
  await settle();
  assert.equal(calls.length, count);
});

for (const method of ['getblockhash', 'getblockheader']) {
  test(`Recent blocks recovers a temporary ${method} failure on the next unchanged tip observation`, async () => {
    const {blocks, calls, observe, redraw} = networkFixture({rejectOnce: method});
    await settle();
    assert.match(blocks.textContent, /Temporary block lookup failure/);
    assert.ok(blocks.textContent.includes(GENESIS), 'healthy rows stay visible');
    const failedReads = calls.length;

    redraw();
    await settle();
    assert.equal(calls.length, failedReads, 'a non-poll redraw does not retry');

    observe(1, FIRST_TIP);
    await settle();
    assert.ok(blocks.textContent.includes(FIRST_TIP), 'the unchanged tip row recovers');
    assert.doesNotMatch(blocks.textContent, /Temporary block lookup failure/);

    const recoveredReads = calls.length;
    observe(1, FIRST_TIP);
    await settle();
    assert.equal(calls.length, recoveredReads, 'successful recovery is cached');
  });
}
