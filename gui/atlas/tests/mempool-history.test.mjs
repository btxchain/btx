import assert from 'node:assert/strict';
import {test} from 'node:test';
import {findAll, installDom} from './dom-stub.mjs';
import {Store} from '../web/core/store.js';
import {networkView} from '../web/views/network.js';

function openNetwork() {
  installDom();
  const create = document.createElement;
  document.createElement = tag => {
    const node = create(tag);
    node.querySelectorAll = selector => findAll(node, child => child.tagName === selector.toUpperCase());
    return node;
  };
  const app = {state: new Store({sources: {}}), mempoolSamples: []};
  let view = networkView(app);
  const observe = size => app.state.update({sources: {getmempoolinfo: {result: {size, bytes: size * 100}}}});
  const count = () => findAll(view, n => n.getAttribute('role') === 'img' &&
    n.getAttribute('aria-label')?.includes('mempool samples'))[0]?.children.length ?? 0;
  const reopen = () => { app.cleanup(); view = networkView(app); };
  return {app, count, observe, reopen};
}

test('one rendered mempool point per delivered observation, including equal readings', () => {
  const {app, count, observe, reopen} = openNetwork();
  assert.equal(count(), 0);
  observe(0);
  assert.equal(count(), 1);
  assert.equal(app.mempoolSamples[0].size, 0);
  app.state.update({privacy: false});
  assert.equal(count(), 1, 'unrelated redraw');
  reopen();
  assert.equal(count(), 1, 'returning to this view');
  observe(0);
  assert.equal(count(), 2, 'a second completed read with unchanged counts');
});

test('the last sixty genuine observations survive unrelated redraws', () => {
  const {app, count, observe} = openNetwork();
  for (let size = 0; size <= 62; size++) observe(size);
  for (let i = 0; i < 61; i++) app.state.update({privacy: Boolean(i % 2)});
  assert.equal(count(), 60);
  assert.deepEqual(app.mempoolSamples.map(row => row.size), Array.from({length: 60}, (_, i) => i + 3));
});
