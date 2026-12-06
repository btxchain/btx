import assert from 'node:assert/strict';
import {test} from 'node:test';
import {buttonNamed, findAll, fire, installDom, settle} from './dom-stub.mjs';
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

test('native connection changes reset Network observations, while polls and navigation preserve them', async t => {
  t.mock.timers.enable({apis: ['setTimeout']});
  const doc = installDom();
  const matches = (node, selector) => selector === '[data-view]' ? node.dataset.view !== undefined
    : selector === '[data-stripe]' ? node.dataset.stripe !== undefined
    : selector === '.nav-text' ? node.classList.contains('nav-text')
    : node.tagName === selector.toUpperCase();
  const create = doc.createElement;
  doc.createElement = tag => {
    const node = create(tag);
    node.querySelectorAll = selector => findAll(node, child => matches(child, selector));
    node.querySelector = selector => node.querySelectorAll(selector)[0] ?? null;
    return node;
  };
  const root = doc.createElement('div');
  doc.body.append(root);
  doc.documentElement = doc.createElement('html');
  doc.documentElement.style = {removeProperty() {}, setProperty() {}};
  doc.addEventListener = () => {};
  doc.querySelector = selector => selector === '#app' ? root : null;
  doc.querySelectorAll = selector => findAll(root, child => matches(child, selector));
  globalThis.window = new EventTarget();
  let epoch = 0, received = 0, pool = 0;
  let nodeAvailable = true;
  globalThis.__TAURI__ = {core: {invoke: async (command, args) => {
    if (command === 'atlas_status') return {connected: false};
    if (command === 'atlas_connect') {
      epoch++;
      received = epoch === 1 ? 100 : 10;
      pool = epoch === 1 ? 12 : 2;
      return {connected: true, epoch};
    }
    if (command === 'atlas_pending_links') return [];
    assert.equal(command, 'atlas_read');
    if (args.request.method === 'getblockchaininfo' && !nodeAvailable) {
      throw {code: 'NODE_UNAVAILABLE', message: 'Cannot connect to local BTX RPC'};
    }
    const result = {
      help: '',
      getblockchaininfo: {chain: 'regtest', blocks: 101},
      getmempoolinfo: {size: pool, bytes: pool * 100},
      getnettotals: {totalbytesrecv: received, totalbytessent: received},
    }[args.request.method] ?? {};
    return {ok: true, result, epoch};
  }}};
  t.after(() => {
    window.dispatchEvent(new Event('pagehide'));
    delete globalThis.__TAURI__;
    delete globalThis.window;
  });
  await import('../web/app.js');
  await settle();
  const connect = async endpoint => {
    fire(buttonNamed(root, 'Connect'), 'click');
    const dialog = findAll(doc.body, node => node.tagName === 'DIALOG').at(-1);
    findAll(dialog, node => node.tagName === 'INPUT')[0].value = endpoint;
    fire(buttonNamed(dialog, 'Choose cookie and connect'), 'click');
    await settle();
    assert.equal(window.atlasDiagnostics.mode, 'native');
  };
  const metric = label => findAll(root, node => node.classList.contains('metric') &&
    node.children[0].textContent === label)[0]?.children[1].textContent;
  const samples = () => findAll(root, node => node.getAttribute('role') === 'img' &&
    node.getAttribute('aria-label')?.includes('mempool samples'))[0]?.children.map(node => node.getAttribute('title')) ?? [];
  assert.match(root.textContent, /NOT CONNECTED/);
  await connect('127.0.0.1:18001');
  assert.match(root.textContent, /LIVE LOCAL/);
  assert.equal(metric('Session received'), '0 B');
  assert.ok(samples().includes('12 transactions'));
  await connect('127.0.0.1:18002');
  assert.deepEqual({traffic: metric('Session received'), sampleSizes: [...new Set(samples())]},
    {traffic: '0 B', sampleSizes: ['2 transactions']});

  received = 25;
  pool = 3;
  t.mock.timers.tick(10_000);
  await settle();
  assert.equal(metric('Session received'), '15 B');
  const currentSamples = samples();
  assert.deepEqual([...new Set(currentSamples)], ['2 transactions', '3 transactions']);
  fire(findAll(root, node => node.dataset.view === 'activity')[0], 'click');
  fire(findAll(root, node => node.dataset.view === 'network')[0], 'click');
  assert.equal(metric('Session received'), '15 B');
  assert.deepEqual(samples(), currentSamples);

  nodeAvailable = false;
  t.mock.timers.tick(10_000);
  await settle();
  const badge = () => findAll(root, node => node.classList.contains('badge')).find(node =>
    ['LIVE LOCAL', 'NOT CONNECTED', 'WAITING FOR NODE', 'NODE UNAVAILABLE'].includes(node.textContent));
  const unavailable = {text: badge().textContent, warning: badge().classList.contains('warning')};
  nodeAvailable = true;
  t.mock.timers.tick(10_000);
  await settle();
  assert.equal(badge().textContent, 'LIVE LOCAL');
  assert.equal(badge().classList.contains('cyan'), true);
  assert.deepEqual(unavailable, {text: 'NODE UNAVAILABLE', warning: true});
});
