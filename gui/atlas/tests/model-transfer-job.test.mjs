import test from 'node:test';
import assert from 'node:assert/strict';
import {buttonNamed, fakeApp, findAll, fire, installDom, settle} from './dom-stub.mjs';
import {modelsView} from '../web/views/models.js';

test('Downloads exposes job operations only on transfers carrying a native job identifier', async () => {
  installDom();
  const create = document.createElement;
  document.createElement = tag => {
    const element = create(tag);
    element.querySelectorAll = selector => findAll(element, n => n.tagName === selector.toUpperCase());
    return element;
  };
  const app = fakeApp();
  app.state.state.sources = {listmodels: {result: {models: []}}};
  app.state.subscribe = () => () => {};
  const rows = [
    {name: 'local-model', model_id: '11'.repeat(48), state: 'ready'},
    {name: 'active-model', model_id: '22'.repeat(48), state: 'downloading', job_id: 'fetch-22'}
  ];
  const jobReads = [];
  app.bridge.read = async (method, params) => {
    if (method === 'getmodeljob') {
      jobReads.push(JSON.parse(params));
      return {result: {id: 'fetch-22', status: 'running'}};
    }
    assert.equal(method, 'getmodeltransfers');
    return {result: {transfers: rows}};
  };
  const view = modelsView(app);
  fire(buttonNamed(view, 'Downloads'), 'click');
  await settle();
  const select = name => fire(findAll(view, n => n.tagName === 'TR' && n.textContent.includes(name))[0], 'click');
  select('active-model');
  const active = document.body.lastChild;
  assert.ok(buttonNamed(active, 'Inspect native job'));
  assert.ok(buttonNamed(active, 'Cancel job — native review'));
  fire(buttonNamed(active, 'Inspect native job'), 'click');
  const inspect = document.body.lastChild;
  fire(buttonNamed(inspect, 'Read observation'), 'click');
  await settle();
  assert.deepEqual(jobReads, [['fetch-22']]);
  fire(buttonNamed(inspect, 'Close'), 'click');
  fire(buttonNamed(active, 'Cancel job — native review'), 'click');
  const cancel = document.body.lastChild;
  const parameters = findAll(cancel, n => n.getAttribute('aria-label') === 'Exact JSON RPC parameters')[0];
  assert.deepEqual(JSON.parse(parameters.value), ['fetch-22']);
  fire(buttonNamed(cancel, 'Close'), 'click');
  fire(buttonNamed(active, 'Close'), 'click');
  select('local-model');
  const local = document.body.lastChild;
  assert.ok(local.textContent.includes('local-model'), 'catalog row remains inspectable');
  assert.equal(Boolean(buttonNamed(local, 'Inspect native job')), false, 'catalog row has no job to inspect');
  assert.equal(Boolean(buttonNamed(local, 'Cancel job — native review')), false);
  assert.deepEqual(app.prepared, []);
  app.cleanup();
});
