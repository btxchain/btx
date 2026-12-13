import assert from 'node:assert/strict';
import {test} from 'node:test';
import {buttonNamed, findAll, fire, installDom, settle} from './dom-stub.mjs';
import {presentObservation} from '../web/core/observe.js';
import {Store} from '../web/core/store.js';
import {modelsView} from '../web/views/models.js';
import {observationView} from '../web/views/observations.js';

const envelope = result => ({ok: true, result});
const contacts = ['203.0.113.7:19444', '[2001:db8::9]:19444'];
const observed = {endpoint: '192.0.2.8:19444', state: 'CONNECTED', id: 'live-peer-id'};
const nativeResult = {
  schema_version: 2,
  peers: contacts,
  native_participation: {peer_observations: [observed]},
};

async function openPeers(t, surface, readPeers) {
  const doc = installDom();
  const create = doc.createElement;
  doc.createElement = tag => {
    const element = create(tag);
    element.querySelectorAll = selector => findAll(element, node => node.tagName === selector.toUpperCase());
    return element;
  };
  const methods = [];
  const app = {
    state: new Store({sources: {listmodels: envelope({models: []})}}),
    bridge: {
      connected: false,
      supported: () => true,
      async read(method) {
        methods.push(method);
        return method === 'getmodelpeers' ? readPeers() : envelope({});
      },
    },
  };
  const root = surface === 'Models' ? modelsView(app) : observationView(app, 'swarms');
  doc.body.append(root);
  t.after(() => {
    root.remove();
    app.cleanup?.();
  });
  const refresh = () => fire(buttonNamed(root, surface === 'Models' ? 'Peers' : 'Refresh these observations'), 'click');
  if (surface === 'Models') refresh();
  await settle();
  const currentPanel = () => surface === 'Models' ? root
    : findAll(root, node => node.tagName === 'SECTION' && node.children[0]?.textContent.includes('getmodelpeers'))[0];
  return {currentPanel, methods, refresh};
}

function cells(panel) {
  return findAll(panel, node => node.tagName === 'TD').map(node => node.textContent);
}

for (const surface of ['Models', 'Swarms']) {
  test(`${surface} renders the native configured contacts as rows and preserves the original record`, async t => {
    const {currentPanel, methods} = await openPeers(t, surface, () => envelope(nativeResult));
    const panel = currentPanel();
    assert.deepEqual(cells(panel), [
      contacts[0], 'Configured contact',
      contacts[1], 'Configured contact',
    ]);
    assert.deepEqual(methods.filter(method => method === 'getmodelpeers'), ['getmodelpeers']);
    assert.doesNotMatch(cells(panel).join(' '), /CONNECTED|live-peer-id/);
    const raw = findAll(panel, node => node.tagName === 'PRE')[0];
    assert.deepEqual(JSON.parse(raw.textContent), surface === 'Models' ? envelope(nativeResult) : nativeResult);
  });

  test(`${surface} continues to render a legacy object observation as returned`, async t => {
    const address = '198.51.100.10:19444';
    const {currentPanel} = await openPeers(t, surface, () => envelope({peers: [{address, id: 'legacy-peer', state: 'OBSERVED'}]}));
    assert.deepEqual(cells(currentPanel()), [address, 'legacy-peer', 'OBSERVED']);
  });

  test(`${surface} distinguishes an empty peer list from a failing read`, async t => {
    let unavailable = false;
    const {currentPanel, refresh} = await openPeers(t, surface, () => {
      if (unavailable) throw Error('Model helper unavailable');
      return envelope({peers: []});
    });
    assert.deepEqual(cells(currentPanel()), []);
    assert.equal(findAll(currentPanel(), node => node.getAttribute('role') === 'alert').length, 0);

    unavailable = true;
    refresh();
    await settle();
    assert.deepEqual(cells(currentPanel()), []);
    assert.equal(findAll(currentPanel(), node => node.getAttribute('role') === 'alert')[0]?.textContent, 'Model helper unavailable');
  });
}

test('the configured contact table stays bounded and skips empty addresses', () => {
  const endpoints = Array.from({length: 201}, (_, i) => `192.0.2.${i + 1}:19444`);
  const {rows} = presentObservation('getmodelpeers', {peers: [null, '', ' ', ...endpoints]});
  assert.equal(rows.length, 200);
  assert.equal(rows[0].address, endpoints[0]);
  assert.equal(rows.at(-1).address, endpoints[199]);
});
