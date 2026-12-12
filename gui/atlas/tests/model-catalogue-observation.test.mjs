import test from 'node:test';
import assert from 'node:assert/strict';
import {buttonNamed, findAll, fire, installDom, settle} from './dom-stub.mjs';
import {Store} from '../web/core/store.js';
import {modelsView} from '../web/views/models.js';

const model = (name, id) => ({name, model_id: id});
const oldModel = model('Previous model', 'previous');
const hostedModel = model('Fresh hosted model', 'fresh');
const searchModel = model('Explicit search result', 'search');
const observation = (...models) => ({ok: true, result: {models}});

function mount(t, {initial, readList, search} = {}) {
  const doc = installDom();
  const create = doc.createElement;
  doc.createElement = tag => {
    const element = create(tag);
    element.focus = () => { doc.activeElement = element; };
    element.querySelectorAll = selector => findAll(element, node => node.tagName === selector.toUpperCase());
    return element;
  };
  const store = new Store({sources: initial ? {listmodels: initial} : {}});
  const app = {
    state: store,
    bridge: {
      connected: false,
      supported: () => true,
      read: async (method, params) => {
        if (method === 'listmodels') return readList();
        assert.equal(method, 'searchmodels');
        assert.equal(params[0].scope, 'LOCAL');
        return search();
      },
      prepare: async (method, params) => {
        assert.equal(method, 'searchmodels');
        assert.equal(params[0].scope, 'NETWORK');
        return {id: 'reviewed-search'};
      },
      execute: async id => {
        assert.equal(id, 'reviewed-search');
        return search();
      },
    },
  };
  const root = modelsView(app);
  t.after(() => app.cleanup());
  return {
    root, doc,
    observe(envelope) { store.update({sources: {listmodels: envelope}}); },
    click(name) {
      const button = buttonNamed(root, name);
      assert.ok(button);
      fire(button, 'click');
    },
    filter() { return findAll(root, node => node.getAttribute('aria-label') === 'Filter table')[0]; },
  };
}

test('the open default Catalogue follows host observations without replacing its table filter', async t => {
  const ui = mount(t, {initial: observation(oldModel)});
  await settle();
  assert.match(ui.root.textContent, /Previous model/);
  const filter = ui.filter();
  assert.ok(filter);
  filter.value = 'model';
  fire(filter, 'input');
  ui.observe(observation(hostedModel));
  assert.match(ui.root.textContent, /Fresh hosted model/);
  assert.doesNotMatch(ui.root.textContent, /Previous model/);
  assert.equal(ui.filter(), filter);
  assert.equal(filter.value, 'model');
});

test('the open Catalogue clears old rows on failure and recovers from empty and healthy observations', async t => {
  const ui = mount(t, {initial: observation(oldModel)});
  await settle();
  ui.observe({ok: false, error: 'UNAVAILABLE', message: 'ModelNet temporarily unavailable'});
  assert.match(ui.root.textContent, /ModelNet temporarily unavailable/);
  assert.doesNotMatch(ui.root.textContent, /Previous model/);
  ui.observe(observation());
  assert.doesNotMatch(ui.root.textContent, /temporarily unavailable|Previous model/);
  ui.observe(observation(hostedModel));
  assert.match(ui.root.textContent, /Fresh hosted model/);
});

for (const scope of ['LOCAL', 'NETWORK']) {
  test(`a catalogue poll preserves the pending and completed explicit ${scope} search`, async t => {
    let resolveSearch;
    const pending = new Promise(resolve => { resolveSearch = resolve; });
    const ui = mount(t, {initial: observation(oldModel), search: () => pending});
    await settle();
    findAll(ui.root, node => node.tagName === 'SELECT')[0].value = scope;
    ui.click('Search');
    await settle();
    ui.observe(observation(hostedModel));
    assert.doesNotMatch(ui.root.textContent, /Fresh hosted model/);
    resolveSearch({ok: true, result: {results: [searchModel]}});
    await settle();
    ui.observe(observation(hostedModel));
    assert.match(ui.root.textContent, /Explicit search result/);
    assert.doesNotMatch(ui.root.textContent, /Fresh hosted model/);
  });
}

test('a pending initial Catalogue read cannot replace a newer observed result', async t => {
  let resolveInitial;
  const pending = new Promise(resolve => { resolveInitial = resolve; });
  const ui = mount(t, {readList: () => pending});
  ui.observe(observation(hostedModel));
  resolveInitial(observation(oldModel));
  await settle();
  assert.match(ui.root.textContent, /Fresh hosted model/);
  assert.doesNotMatch(ui.root.textContent, /Previous model/);
});

test('refresh keeps keyboard focus on the same catalogue record', async t => {
  const original = {...oldModel, artifact_id: 'original-artifact'};
  const alternate = {...hostedModel, model_id: original.model_id, artifact_id: 'alternate-artifact'};
  const ui = mount(t, {initial: observation(original, alternate)});
  await settle();
  const previousRow = () => findAll(ui.root, node =>
    node.tagName === 'TR' && node.textContent.includes('Previous model'))[0];
  const before = previousRow();
  assert.ok(before);
  before.focus();
  ui.observe(observation(alternate, {...original, served_bytes: 512}));
  assert.match(ui.root.textContent, /Fresh hosted model/);
  assert.equal(ui.root.textContent.indexOf('Fresh hosted model') < ui.root.textContent.indexOf('Previous model'), true);
  const after = previousRow();
  assert.ok(after);
  assert.notEqual(after, before);
  assert.equal(ui.doc.activeElement === after, true);
});
