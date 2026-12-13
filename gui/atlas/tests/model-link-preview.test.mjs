import assert from 'node:assert/strict';
import {test} from 'node:test';
import {buttonNamed, fieldInput, findAll, fire, installDom, settle} from './dom-stub.mjs';

test('Atlas validates the model link shown in the local preview', async t => {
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
  const calls = [];
  const reviewId = 'review-model-link-001';
  globalThis.__TAURI__ = {core: {invoke: async (command, args) => {
    if (command === 'atlas_status') return {connected: false};
    if (command === 'atlas_connect') return {connected: true, epoch: 1};
    if (command === 'atlas_pending_links') return [];
    if (command === 'atlas_execute') {
      calls.push({command, id: args.id});
      throw {code: 'CANCELLED', message: 'Operator declined the operation'};
    }
    assert.ok(command === 'atlas_read' || command === 'atlas_prepare');
    const {method, params_json, wallet} = args.request;
    if (method === 'openbtxuri') {
      calls.push({command, method, params: JSON.parse(params_json), wallet});
      if (command === 'atlas_prepare') return {id: reviewId};
      throw {code: 'READ_DENIED', message: 'This method needs native review'};
    }
    assert.equal(command, 'atlas_read');
    const result = method === 'help' ? 'openbtxuri' : {};
    return {ok: true, result, epoch: 1};
  }}};
  t.after(() => {
    window.dispatchEvent(new Event('pagehide'));
    delete globalThis.__TAURI__;
    delete globalThis.window;
  });
  const topDialog = () => findAll(doc.body, node => node.tagName === 'DIALOG').at(-1);
  await import('../web/app.js');
  await settle();
  fire(buttonNamed(root, 'Connect'), 'click');
  const connect = topDialog();
  fieldInput(connect, 'Loopback endpoint').value = '127.0.0.1:18443';
  fire(buttonNamed(connect, 'Choose cookie and connect'), 'click');
  await settle();
  fire(findAll(root, node => node.dataset.view === 'models')[0], 'click');
  await settle();

  const firstUri = 'btx://abcdefghij';
  const replacementUri = 'btx://klmnopqrst';
  const action = dialog => buttonNamed(dialog, 'Ask native node to validate resource');

  function preview(value) {
    fire(buttonNamed(root, 'Open model link'), 'click');
    const dialog = topDialog();
    const input = findAll(dialog, node => node.tagName === 'TEXTAREA')[0];
    input.value = value;
    fire(input, 'input');
    const parse = () => fire(buttonNamed(dialog, 'Parse locally'), 'click');
    parse();
    return {dialog, input, parse};
  }

  async function reviewLink(dialog, uri) {
    const before = calls.length;
    fire(action(dialog), 'click');
    const operation = topDialog();
    try {
      assert.equal(fieldInput(operation, 'id').value, uri);
      assert.equal(calls.length, before, 'opening the observation form does not call the node');
      fire(buttonNamed(operation, 'Read observation'), 'click');
      await settle();
      assert.deepEqual(calls.slice(before), [
        {command: 'atlas_read', method: 'openbtxuri', params: [uri], wallet: null},
        {command: 'atlas_prepare', method: 'openbtxuri', params: [uri], wallet: null},
        {command: 'atlas_execute', id: reviewId},
      ]);
      assert.match(operation.textContent, /CANCELLED/);
    } finally {
      fire(buttonNamed(operation, 'Close'), 'click');
    }
  }

  await t.test('the unedited preview is the exact explicit review target', async () => {
    const {dialog} = preview(`  ${firstUri}  `);
    try {
      assert.match(dialog.textContent, /btx:\/\/abcdefghij/);
      await reviewLink(dialog, firstUri);
    } finally {
      fire(buttonNamed(dialog, 'Close'), 'click');
    }
  });

  await t.test('editing clears the stale preview and reparsing makes the replacement available for review', async () => {
    const {dialog, input, parse} = preview(firstUri);
    const before = calls.length;
    try {
      input.value = replacementUri;
      fire(input, 'input');
      assert.doesNotMatch(dialog.textContent, /btx:\/\/abcdefghij/);
      assert.equal(action(dialog), undefined);
      assert.equal(calls.length, before);
      parse();
      assert.match(dialog.textContent, /btx:\/\/klmnopqrst/);
      await reviewLink(dialog, replacementUri);
    } finally {
      fire(buttonNamed(dialog, 'Close'), 'click');
    }
  });

  await t.test('a changed draft cannot use the old action when no input event was delivered', () => {
    const {dialog, input, parse} = preview(firstUri);
    const before = calls.length;
    try {
      input.value = 'not a BTX URI';
      fire(action(dialog), 'click');
      const formTarget = topDialog() === dialog ? null : fieldInput(topDialog(), 'id').value;
      assert.equal(formTarget, null, 'changed unparsed text cannot open the native read form');
      assert.equal(calls.length, before);
      parse();
      assert.match(dialog.textContent, /Malformed BTX URI/);
      assert.equal(action(dialog), undefined);
    } finally {
      while (topDialog()) fire(buttonNamed(topDialog(), 'Close'), 'click');
    }
  });

  await t.test('peer and unsigned payment links retain their own preview actions', () => {
    const before = calls.length;
    const peer = preview('btx-p2p://' + 'a'.repeat(56) + '.onion:29444');
    try {
      assert.ok(buttonNamed(peer.dialog, 'Review addnode'));
      assert.equal(action(peer.dialog), undefined);
    } finally {
      fire(buttonNamed(peer.dialog, 'Close'), 'click');
    }
    const payment = preview('btx:abcdefghijklmn?amount=1');
    try {
      assert.ok(buttonNamed(payment.dialog, 'Copy into unsigned payment draft'));
      assert.equal(action(payment.dialog), undefined);
    } finally {
      fire(buttonNamed(payment.dialog, 'Close'), 'click');
    }
    assert.equal(calls.length, before);
  });
});
