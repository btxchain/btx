import assert from 'node:assert/strict';
import {test} from 'node:test';
import {buttonNamed, fieldInput, findAll, fire, installDom, settle} from './dom-stub.mjs';
import {Store} from '../web/core/store.js';
import {modelsView} from '../web/views/models.js';

const installed = {
  name: 'Installed model', model_id: 'a'.repeat(96), artifact_id: 'b'.repeat(96), format: 'GGUF',
  local: {known: true, downloaded: true, partial: false},
};
const partial = {
  name: 'Partial model', model_id: 'c'.repeat(96),
  local: {known: true, downloaded: false, partial: true},
};
const catalogue = {
  name: 'Catalogue model', model_id: 'd'.repeat(96), bytes_verified: true, incomplete: false,
};

async function mount(t, search) {
  const doc = installDom();
  const create = doc.createElement;
  doc.createElement = tag => {
    const element = create(tag);
    element.querySelectorAll = selector => findAll(element, node => node.tagName === selector.toUpperCase());
    return element;
  };
  const calls = [];
  const envelope = result => ({ok: true, result});
  const app = {
    state: new Store({sources: {listmodels: envelope({models: [catalogue]})}}),
    bridge: {
      connected: false,
      supported: () => true,
      async read(method, params) {
        calls.push(['read', method, params]);
        return envelope(search);
      },
      async prepare(method, params) {
        calls.push(['prepare', method, params]);
        return {id: 'network-search-review'};
      },
      async execute(id) {
        calls.push(['execute', id]);
        return envelope(search);
      },
    },
  };
  const view = modelsView(app);
  doc.body.append(view);
  t.after(() => app.cleanup());
  const scope = findAll(view, node => node.tagName === 'SELECT')[0];
  const tableRow = name => findAll(view, node => node.tagName === 'TR' && node.children[0]?.textContent === name)[0];
  const status = name => tableRow(name).children.slice(3, 5).map(cell => cell.textContent);
  const topDialog = () => findAll(doc.body, node => node.tagName === 'DIALOG').at(-1);
  return {
    calls,
    status,
    topDialog,
    async search(scopeValue = 'LOCAL') {
      scope.value = scopeValue;
      fire(buttonNamed(view, 'Search'), 'click');
      await settle();
    },
    details(name) {
      fire(tableRow(name), 'click');
      return topDialog();
    },
  };
}

test('native search distinguishes installed and partial local models in the table', async t => {
  const ui = await mount(t, {results: [installed, partial]});
  await ui.search();
  assert.deepEqual(ui.status(installed.name), ['true', 'false']);
  assert.deepEqual(ui.status(partial.name), ['false', 'true']);
  assert.deepEqual(ui.calls, [['read', 'searchmodels', [{text: '', scope: 'LOCAL', limit: 100}]]]);
});

test('native search detail identifies verified local bytes and preserves the exact native record and id', async t => {
  const ui = await mount(t, {results: [installed]});
  await ui.search();
  const detail = ui.details(installed.name);
  assert.match(detail.textContent, /Verified local bytes/);
  const nativeRecord = findAll(detail, node => node.tagName === 'PRE')[0];
  assert.deepEqual(JSON.parse(nativeRecord.textContent), installed);
  fire(buttonNamed(detail, 'showmodel'), 'click');
  assert.equal(fieldInput(ui.topDialog(), 'id').value, installed.model_id);
});

test('network search displays local state only when the helper says the result is known locally', async t => {
  const remote = {
    name: 'Remote model', model_id: 'e'.repeat(96),
    local: {known: false, downloaded: true, partial: false},
    availability: {providers_complete: 3}, search: {metadata_verified: true},
  };
  const unsupported = {
    name: 'Model with invalid local booleans', model_id: 'f'.repeat(96),
    local: {known: true, downloaded: 'true', partial: 'false'},
  };
  const ui = await mount(t, {results: [remote, unsupported]});
  await ui.search('NETWORK');
  assert.deepEqual(ui.status(remote.name), ['—', '—']);
  assert.deepEqual(ui.status(unsupported.name), ['—', '—']);
  const detail = ui.details(remote.name);
  assert.match(detail.textContent, /Verification incomplete \/ unknown/);
  assert.doesNotMatch(detail.textContent, /Verified local bytes/);
  assert.deepEqual(ui.calls, [
    ['prepare', 'searchmodels', [{text: '', scope: 'NETWORK', limit: 100}]],
    ['execute', 'network-search-review'],
  ]);
});

test('the catalogue and legacy search still use their original top-level status fields', async t => {
  const ui = await mount(t, {models: [catalogue]});
  assert.deepEqual(ui.status(catalogue.name), ['true', 'false']);
  const initial = ui.details(catalogue.name);
  assert.match(initial.textContent, /Verified local bytes/);
  fire(buttonNamed(initial, 'Close'), 'click');
  await ui.search();
  assert.deepEqual(ui.status(catalogue.name), ['true', 'false']);
  assert.match(ui.details(catalogue.name).textContent, /Verified local bytes/);
});
