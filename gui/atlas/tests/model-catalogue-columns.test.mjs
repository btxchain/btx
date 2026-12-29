import test from 'node:test';
import assert from 'node:assert/strict';
import {buttonNamed, findAll, fire, installDom, settle} from './dom-stub.mjs';
import {Store} from '../web/core/store.js';
import {modelsView} from '../web/views/models.js';

// Shape of a native listmodels row after Atlas converts numbers to strings.
const native = (name, id, bytes, served, format = 'gguf') => ({
  uri: `btx://model/${id}`,
  model_id: id,
  artifact_id: `artifact-${id}`,
  label: name,
  seeded: true,
  pinned: false,
  bytes_verified: true,
  bytes,
  incomplete: false,
  complete: true,
  useful_bytes_served: served,
  useful_bytes_received: '1024',
  served,
  received: '1024',
  ratio: '2.0',
  state: 'seeding',
  share: {uri: `btx://model/${id}`, format, size_bytes: bytes, file_count: '1'},
  aliases: [],
  name,
});

function mount(t, models) {
  const doc = installDom();
  const create = doc.createElement;
  doc.createElement = tag => {
    const element = create(tag);
    element.querySelectorAll = selector => findAll(element, node => node.tagName === selector.toUpperCase());
    return element;
  };
  const app = {
    state: new Store({sources: {listmodels: {ok: true, result: {models}}}}),
    bridge: {
      connected: false,
      supported: () => true,
      read: async method => assert.fail(`unexpected read ${method}`),
      execute: () => assert.fail('rendering inventory must not execute an operation'),
    },
  };
  const root = modelsView(app);
  doc.body.append(root);
  t.after(() => app.cleanup());
  const rows = () => findAll(findAll(root, node => node.tagName === 'TBODY')[0], node => node.tagName === 'TR');
  return {
    rows,
    cells: name => rows().find(row => row.children[0].textContent === name).children.map(cell => cell.textContent),
    async click(name) {
      const button = buttonNamed(root, name);
      assert.ok(button, name);
      fire(button, 'click');
      await settle();
    },
    details(name) {
      fire(rows().find(row => row.children[0].textContent === name), 'click');
      const dialog = findAll(doc.body, node => node.tagName === 'DIALOG').at(-1);
      return JSON.parse(findAll(dialog, node => node.tagName === 'PRE')[0].textContent);
    },
  };
}

test('Catalogue shows the format and size reported by native listmodels', t => {
  const model = native('Native model', 'a', '2097152', '2048');
  const ui = mount(t, [model]);
  assert.deepEqual(ui.cells('Native model').slice(0, 3), ['Native model', 'gguf', '2.0 MiB']);
  assert.deepEqual(ui.details('Native model'), model);
});

test('Catalogue sorts by the native listmodels size', async t => {
  const ui = mount(t, [native('Large', 'a', '4096', '0'), native('Small', 'b', '512', '0')]);
  await ui.click('Size');
  assert.deepEqual(ui.rows().map(row => row.children[0].textContent), ['Small', 'Large']);
});

test('Shared shows the bytes served reported by native listmodels', async t => {
  const model = native('Shared model', 'a', '2097152', '2048');
  const ui = mount(t, [model]);
  await ui.click('Shared');
  assert.equal(ui.cells('Shared model').at(-1), '2048');
  assert.deepEqual(ui.details('Shared model'), model);
});

test('Catalogue keeps top-level fields and leaves unreported values unknown', async t => {
  const topLevel = {...native('Top level', 'a', '4096', '8'), format: 'SafeTensors', size_bytes: '1024', served_bytes: '16'};
  const unknown = {name: 'Unknown', model_id: 'b', pinned: true, share: {format: ''}};
  const ui = mount(t, [topLevel, unknown]);
  assert.deepEqual(ui.cells('Top level').slice(1, 3), ['SafeTensors', '1.0 KiB']);
  assert.deepEqual(ui.cells('Unknown').slice(1, 3), ['—', '—']);
  await ui.click('Shared');
  assert.equal(ui.cells('Top level').at(-1), '16');
  assert.equal(ui.cells('Unknown').at(-1), '—');
});
