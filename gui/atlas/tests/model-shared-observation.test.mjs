import test from 'node:test';
import assert from 'node:assert/strict';
import {buttonNamed, findAll, fire, installDom, settle} from './dom-stub.mjs';
import {Store} from '../web/core/store.js';
import {modelsView} from '../web/views/models.js';

const pinned = {name: 'old pinned model', model_id: 'old', pinned: true};
const seeded = {name: 'new seeded model', model_id: 'new', seeded: true};
const dormant = {name: 'idle model', model_id: 'idle'};
const catalogue = (...models) => ({ok: true, result: {models}});

function mount(t, {initial, readList} = {}) {
  const doc = installDom();
  const create = doc.createElement;
  doc.createElement = tag => {
    const element = create(tag);
    element.querySelectorAll = selector => findAll(element, node => node.tagName === selector.toUpperCase());
    return element;
  };
  const store = new Store({sources: initial ? {listmodels: initial} : {}});
  const app = {
    state: store,
    bridge: {
      connected: false,
      supported: () => true,
      read: async method => {
        if (method === 'listmodels' && readList) return readList();
        assert.equal(method, 'getmodelpeers');
        return {ok: true, result: {peers: [{address: 'current peer'}]}};
      },
      execute: () => assert.fail('rendering inventory must not execute an operation'),
    },
  };
  const root = modelsView(app);
  t.after(() => app.cleanup());
  return {
    root,
    async select(name) {
      const button = buttonNamed(root, name);
      assert.ok(button);
      fire(button, 'click');
      await settle();
    },
    observe(listmodels) {
      store.update({sources: {listmodels}});
    },
    resetSources() {
      store.update({sources: {}});
    },
  };
}

test('Shared follows the latest native catalogue while preserving its existing filter and controls', async t => {
  const ui = mount(t, {initial: catalogue(pinned, dormant)});
  await ui.select('Shared');
  assert.match(ui.root.textContent, /old pinned model/);
  assert.doesNotMatch(ui.root.textContent, /idle model/);
  const seed = buttonNamed(ui.root, 'seedmodel');
  assert.ok(seed);
  const findFilter = () => findAll(ui.root, node => node.getAttribute('aria-label') === 'Filter table')[0];
  const filter = findFilter();
  assert.ok(filter);
  filter.value = 'model';
  fire(filter, 'input');

  ui.observe(catalogue(seeded, dormant));
  await settle();
  assert.match(ui.root.textContent, /new seeded model/);
  assert.doesNotMatch(ui.root.textContent, /old pinned model|idle model/);
  assert.equal(buttonNamed(ui.root, 'seedmodel'), seed);
  assert.equal(findFilter(), filter);
  assert.equal(filter.value, 'model');
});

test('a catalogue read failure clears old Shared rows, and a later observation recovers', async t => {
  const ui = mount(t, {initial: catalogue(pinned)});
  await ui.select('Shared');
  ui.observe({ok: false, error: 'UNAVAILABLE', message: 'Local catalog read failed'});
  assert.match(ui.root.textContent, /Local catalog read failed/);
  assert.doesNotMatch(ui.root.textContent, /old pinned model/);

  ui.observe(catalogue());
  assert.doesNotMatch(ui.root.textContent, /Local catalog read failed|old pinned model/);
  ui.observe(catalogue(seeded));
  assert.match(ui.root.textContent, /new seeded model/);
  ui.resetSources();
  assert.doesNotMatch(ui.root.textContent, /new seeded model/);
  assert.match(ui.root.textContent, /Waiting for the local catalogue/);
});

test('Shared can read directly when the first poll has not arrived', async t => {
  const ui = mount(t, {readList: async () => catalogue(seeded)});
  await ui.select('Shared');
  assert.match(ui.root.textContent, /new seeded model/);
});

test('a pending Shared read cannot overwrite a newer observation', async t => {
  const reads = [];
  const ui = mount(t, {readList: () => new Promise(resolve => { reads.push(resolve); })});
  await ui.select('Shared');
  ui.observe(catalogue(seeded));
  for (const finish of reads) finish(catalogue(pinned));
  await settle();
  assert.match(ui.root.textContent, /new seeded model/);
  assert.doesNotMatch(ui.root.textContent, /old pinned model/);
});

test('late inventory cannot overwrite a newly selected tab', async t => {
  const reads = [];
  const ui = mount(t, {readList: () => new Promise(resolve => { reads.push(resolve); })});
  await ui.select('Shared');
  await ui.select('Peers');
  for (const finish of reads) finish(catalogue(seeded));
  ui.observe(catalogue(pinned));
  await settle();
  assert.match(ui.root.textContent, /current peer/);
  assert.doesNotMatch(ui.root.textContent, /old pinned model|new seeded model/);
});
