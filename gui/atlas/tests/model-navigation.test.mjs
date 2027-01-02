import {test} from 'node:test';
import assert from 'node:assert/strict';
import {buttonNamed, findAll, fire, installDom, settle} from './dom-stub.mjs';
import {modelsView} from '../web/views/models.js';

function deferred() {
  let resolve, reject;
  const promise = new Promise((ok, fail) => { resolve = ok; reject = fail; });
  return {promise, resolve, reject};
}

function mount(t, replies, {initial, network} = {}) {
  const doc = installDom();
  const createElement = doc.createElement;
  doc.createElement = tag => {
    const element = createElement(tag);
    element.querySelectorAll = selector => findAll(element, node => node.tagName === selector.toUpperCase());
    return element;
  };
  const calls = [];
  const app = {
    state: {
      state: {sources: initial ? {listmodels: initial} : {}},
      subscribe: () => () => {},
    },
    bridge: {
      connected: false,
      supported: () => true,
      async read(method, params) {
        calls.push(['read', method, params]);
        assert.ok(Object.hasOwn(replies, method), method);
        return replies[method];
      },
      async prepare(method, params) {
        calls.push(['prepare', method, params]);
        return {id: 'search-review'};
      },
      async execute(id) {
        calls.push(['execute', id]);
        return network;
      },
    },
  };
  const view = modelsView(app);
  const [scope] = findAll(view, node => node.tagName === 'SELECT');
  scope.value = scope.children[0].value;
  t.after(() => app.cleanup());
  return {app, view, calls, click: label => fire(buttonNamed(view, label), 'click')};
}

const models = name => ({result: {models: [{name}]}});
const hits = name => ({result: {results: [{name}]}});
const peers = address => ({result: {peers: [{address}]}});
const identities = id => ({result: {identities: [{id}]}});

test('an older catalogue load cannot replace a newer search', async t => {
  const slow = deferred();
  const {view, click} = mount(t, {listmodels: slow.promise, searchmodels: models('new search')});
  click('Search');
  await settle();
  assert.match(view.textContent, /new search/);
  slow.resolve(models('stale catalogue'));
  await settle();
  assert.match(view.textContent, /new search/);
  assert.doesNotMatch(view.textContent, /stale catalogue/);
});

test('a late search cannot replace a newly selected tab', async t => {
  const slow = deferred();
  const {view, click} = mount(t, {searchmodels: slow.promise, getmodelpeers: peers('current peer')},
    {initial: models('initial catalogue')});
  click('Search');
  click('Peers');
  await settle();
  assert.match(view.textContent, /current peer/);
  slow.resolve(hits('stale search'));
  await settle();
  assert.match(view.textContent, /current peer/);
  assert.doesNotMatch(view.textContent, /stale search/);
});

test('a late subtab reply or error leaves the active tab visible', async t => {
  for (const outcome of ['reply', 'error']) {
    await t.test(outcome, async t => {
      const slow = deferred();
      const {view, click} = mount(t, {listmodelidentities: slow.promise, getmodelpeers: peers('active peer')},
        {initial: models('initial catalogue')});
      click('Identity');
      click('Peers');
      await settle();
      assert.match(view.textContent, /active peer/);
      if (outcome === 'reply') slow.resolve(identities('stale identity'));
      else slow.reject(Error('stale error'));
      await settle();
      assert.match(view.textContent, /active peer/);
      assert.doesNotMatch(view.textContent, /stale identity|stale error/);
    });
  }
});

test('current native local and approved network search replies show their model rows', async t => {
  const {view, click, calls} = mount(t, {searchmodels: hits('local match')},
    {initial: models('initial catalogue'), network: hits('network match')});
  click('Search');
  await settle();
  assert.deepEqual(calls, [['read', 'searchmodels', [{text: '', scope: 'LOCAL', limit: 100}]]]);
  assert.match(view.textContent, /local match/);
  const [scope] = findAll(view, node => node.tagName === 'SELECT');
  scope.value = 'NETWORK';
  click('Search');
  await settle();
  assert.deepEqual(calls.slice(1), [
    ['prepare', 'searchmodels', [{text: '', scope: 'NETWORK', limit: 100}]],
    ['execute', 'search-review'],
  ]);
  assert.match(view.textContent, /network match/);
  assert.doesNotMatch(view.textContent, /local match/);
});

test('a current tab error is rendered and Downloads still shows its own row', async t => {
  const failure = deferred();
  const {view, click} = mount(t, {
    listmodelidentities: failure.promise,
    getmodeltransfers: {result: {transfers: [{name: 'current transfer', job_id: 'job-1'}]}},
  }, {initial: models('initial catalogue')});
  click('Identity');
  failure.reject(Error('current failure'));
  await settle();
  assert.match(view.textContent, /current failure/);
  click('Downloads');
  await settle();
  assert.match(view.textContent, /current transfer/);
  assert.doesNotMatch(view.textContent, /current failure/);
});

test('network search cancels prepared id when tab changes during prepare', async t => {
  const prep = deferred();
  const {app, view, click, calls} = mount(t, {getmodelpeers: peers('active peer')},
    {initial: models('initial catalogue'), network: hits('stale network hit')});
  app.bridge.epoch = 1;
  app.bridge.prepare = async (method, params) => {
    calls.push(['prepare', method, params]);
    return prep.promise;
  };
  app.bridge.cancel = async id => { calls.push(['cancel', id]); };

  const [scope] = findAll(view, node => node.tagName === 'SELECT');
  scope.value = 'NETWORK';
  click('Search');
  click('Peers');
  await settle();
  assert.match(view.textContent, /active peer/);

  prep.resolve({id: 'stale-net-1'});
  await settle();

  assert.ok(calls.some(([op, id]) => op === 'cancel' && id === 'stale-net-1'), 'stale prepared id must be cancelled');
  assert.equal(calls.some(([op]) => op === 'execute'), false, 'stale prepared search must not execute');
  assert.match(view.textContent, /active peer/);
  assert.doesNotMatch(view.textContent, /stale network hit/);
});

test('network search cancels on epoch change during prepare and ignores stale execute on epoch change', async t => {
  await t.test('epoch change during prepare', async t => {
    const prep = deferred();
    const {app, view, click, calls} = mount(t, {},
      {initial: models('initial catalogue'), network: hits('stale network hit')});
    app.bridge.epoch = 1;
    app.bridge.prepare = async (method, params) => {
      calls.push(['prepare', method, params]);
      return prep.promise;
    };
    app.bridge.cancel = async id => { calls.push(['cancel', id]); };

    const [scope] = findAll(view, node => node.tagName === 'SELECT');
    scope.value = 'NETWORK';
    click('Search');
    app.bridge.epoch = 2;
    prep.resolve({id: 'epoch-stale-1'});
    await settle();

    assert.ok(calls.some(([op, id]) => op === 'cancel' && id === 'epoch-stale-1'));
    assert.equal(calls.some(([op]) => op === 'execute'), false);
    assert.doesNotMatch(view.textContent, /stale network hit/);
  });

  await t.test('epoch change during execute', async t => {
    const exec = deferred();
    const {app, view, click} = mount(t, {},
      {initial: models('initial catalogue')});
    app.bridge.epoch = 1;
    app.bridge.execute = async () => exec.promise;

    const [scope] = findAll(view, node => node.tagName === 'SELECT');
    scope.value = 'NETWORK';
    click('Search');
    await settle();

    app.bridge.epoch = 2;
    exec.resolve(hits('stale epoch network hit'));
    await settle();

    assert.doesNotMatch(view.textContent, /stale epoch network hit/);
  });
});

