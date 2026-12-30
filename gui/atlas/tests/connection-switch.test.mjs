import assert from 'node:assert/strict';
import {test} from 'node:test';
import {buttonNamed, fieldInput, findAll, fire, installDom, settle} from './dom-stub.mjs';

async function mount(t) {
  t.mock.timers.enable({apis: ['setTimeout']});
  const doc = installDom();
  const events = new EventTarget();
  doc.addEventListener = events.addEventListener.bind(events);
  const create = doc.createElement;
  const match = (node, selector) => selector === '[data-view]' ? node.dataset.view !== undefined
    : selector === '.nav-text' ? node.classList.contains('nav-text') : node.tagName === selector.toUpperCase();
  doc.createElement = tag => {
    const node = create(tag);
    node.querySelectorAll = selector => findAll(node, item => match(item, selector));
    node.querySelector = selector => node.querySelectorAll(selector)[0] ?? null;
    return node;
  };
  const root = doc.createElement('div');
  doc.body.append(root);
  doc.documentElement = doc.createElement('html');
  doc.documentElement.style = {removeProperty() {}, setProperty() {}};
  doc.querySelector = selector => selector === '#app' ? root : null;
  doc.querySelectorAll = selector => findAll(root, item => match(item, selector));
  globalThis.window = new EventTarget();
  let epoch = 0;
  let height = 101;
  let rejection;
  let pending;
  let chainReads = 0;
  globalThis.__TAURI__ = {core: {invoke: async (command, args) => {
    if (command === 'atlas_status') return {connected: false};
    if (command === 'atlas_connect') {
      if (pending) await pending;
      if (rejection) throw rejection;
      return {connected: true, epoch: ++epoch};
    }
    if (command === 'atlas_pending_links') return [];
    assert.equal(command, 'atlas_read');
    const method = args.request.method;
    if (method === 'getblockchaininfo') chainReads++;
    const result = method === 'getblockchaininfo' ? {chain: 'regtest', blocks: height}
      : method === 'help' ? '' : {};
    return {ok: true, result, epoch};
  }}};
  t.after(() => {
    window.dispatchEvent(new Event('pagehide'));
    delete globalThis.__TAURI__;
    delete globalThis.window;
  });
  await import(`../web/app.js?case=${encodeURIComponent(t.name)}`);
  await settle();
  return {
    root,
    get chainReads() { return chainReads; },
    set height(value) { height = value; },
    get nodeStatus() {
      return findAll(root, node => node.classList.contains('node-status'))[0].textContent;
    },
    async connect(endpoint, error, until) {
      rejection = error;
      pending = until;
      fire(buttonNamed(root, 'Connect'), 'click');
      const dialog = findAll(doc.body, node => node.tagName === 'DIALOG').at(-1);
      fieldInput(dialog, 'Loopback endpoint').value = endpoint;
      fire(buttonNamed(dialog, 'Choose cookie and connect'), 'click');
      await settle();
      return dialog;
    },
    async tick() {
      t.mock.timers.tick(10_000);
      await settle();
    },
    async show(visible) {
      doc.hidden = !visible;
      events.dispatchEvent(new Event('visibilitychange'));
      await settle();
    },
  };
}

for (const [code, message] of [
  ['CANCELLED', 'No file selected'],
  ['NODE_UNAVAILABLE', 'Cannot connect to local BTX RPC'],
]) {
  test(`an existing connection keeps polling after ${code}`, async t => {
    const app = await mount(t);
    await app.connect('127.0.0.1:18001');
    assert.equal(app.nodeStatus, 'regtest · 101 blocks');
    const held = Promise.withResolvers();
    const dialog = await app.connect('127.0.0.1:18002', {code, message}, held.promise);
    const reads = app.chainReads;
    await app.tick();
    assert.equal(app.chainReads, reads, 'the new endpoint is still under review');
    held.resolve();
    await settle();
    assert.ok(dialog.textContent.includes(message));
    dialog.close();
    app.height = 102;
    await app.tick();
    assert.equal(app.nodeStatus, 'regtest · 102 blocks');
  });
}

test('a successful replacement switches nodes and hidden or disconnected workspaces do not poll', async t => {
  const app = await mount(t);
  const initial = await app.connect('127.0.0.1:18002', {code: 'CANCELLED', message: 'No file selected'});
  initial.close();
  await app.tick();
  assert.equal(app.chainReads, 0);
  await app.connect('127.0.0.1:18001');
  app.height = 201;
  await app.connect('127.0.0.1:18002');
  assert.match(app.root.textContent, /regtest · 201 blocks/);
  await app.show(false);
  const reads = app.chainReads;
  const canceled = await app.connect('127.0.0.1:18001', {code: 'CANCELLED', message: 'No file selected'});
  canceled.close();
  await app.tick();
  assert.equal(app.chainReads, reads);
  app.height = 202;
  await app.show(true);
  assert.match(app.root.textContent, /regtest · 202 blocks/);
});
