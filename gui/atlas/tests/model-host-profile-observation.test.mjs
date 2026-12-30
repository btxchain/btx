import test from 'node:test';
import assert from 'node:assert/strict';
import {findAll, installDom, settle} from './dom-stub.mjs';
import {Store} from '../web/core/store.js';
import {modelsView} from '../web/views/models.js';

const catalogue = {ok: true, result: {models: []}};
const profile = localGenerate => ({ok: true, result: {local_generate: localGenerate}});
const unavailable = {ok: false, error: 'UNAVAILABLE', message: 'ModelNet helper restarting'};

function mount(t, {initial, connected = true, readProfile = () => profile(false)} = {}) {
  const doc = installDom();
  const create = doc.createElement;
  doc.createElement = tag => {
    const element = create(tag);
    element.querySelectorAll = selector => findAll(element, node => node.tagName === selector.toUpperCase());
    return element;
  };
  const sources = {listmodels: catalogue};
  if (initial !== undefined) sources.getmodelhostprofile = initial;
  const store = new Store({sources});
  const reads = [];
  const app = {
    state: store,
    bridge: {
      connected,
      mode: connected ? 'native' : 'disconnected',
      supported: () => true,
      read(method) {
        assert.equal(method, 'getmodelhostprofile');
        reads.push(method);
        return readProfile();
      },
    },
  };
  const root = modelsView(app);
  t.after(() => app.cleanup());
  return {
    root, reads,
    observe(envelope) { store.update({sources: {...sources, getmodelhostprofile: envelope}}); },
  };
}

test('Models follows helper readiness changes and clears unavailable observations', async t => {
  const ui = mount(t, {initial: profile(false)});
  await settle();
  assert.match(ui.root.textContent, /Local generate: no/);
  ui.observe(profile(true));
  assert.match(ui.root.textContent, /Local generate: yes/);
  assert.doesNotMatch(ui.root.textContent, /Local generate: no/);
  ui.observe(unavailable);
  assert.doesNotMatch(ui.root.textContent, /Local generate:/);
  ui.observe(profile(false));
  assert.match(ui.root.textContent, /Local generate: no/);
  assert.deepEqual(ui.reads, []);
});

test('an initially unavailable observation does not use a conflicting direct read', async t => {
  const ui = mount(t, {initial: unavailable, readProfile: () => profile(true)});
  await settle();
  assert.doesNotMatch(ui.root.textContent, /Local generate:/);
  assert.deepEqual(ui.reads, []);
});

test('Models can still read a profile before the first observation', async t => {
  const ui = mount(t, {readProfile: () => profile(true)});
  await settle();
  assert.match(ui.root.textContent, /Local generate: yes/);
  assert.deepEqual(ui.reads, ['getmodelhostprofile']);
  ui.observe(unavailable);
  assert.doesNotMatch(ui.root.textContent, /Local generate:/);
});

test('a delayed direct profile cannot replace a newer observation', async t => {
  let resolve;
  const pending = new Promise(done => { resolve = done; });
  const ui = mount(t, {readProfile: () => pending});
  ui.observe(profile(true));
  resolve(profile(false));
  await settle();
  assert.match(ui.root.textContent, /Local generate: yes/);
  assert.doesNotMatch(ui.root.textContent, /Local generate: no/);
});

test('a disconnected view does not read or invent helper readiness', async t => {
  const ui = mount(t, {connected: false});
  await settle();
  assert.doesNotMatch(ui.root.textContent, /Local generate:/);
  assert.deepEqual(ui.reads, []);
});
