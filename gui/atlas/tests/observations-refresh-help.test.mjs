import assert from 'node:assert/strict';
import {test} from 'node:test';
import {buttonNamed, fieldInput, findAll, fire, installDom as rawInstallDom, settle} from './dom-stub.mjs';
import {activityView, observationView, toolsView} from '../web/views/observations.js';

function installDom({trackAttachment = false} = {}) {
  const doc = rawInstallDom();
  const proto = Object.getPrototypeOf(doc.body);
  Object.defineProperty(proto, 'isConnected', {
    configurable: true,
    get() {
      if (!trackAttachment) return true;
      let root = this;
      while (root.parentNode) root = root.parentNode;
      return root === doc.body;
    },
  });
  proto.querySelectorAll = function (sel) {
    return findAll(this, n => n.tagName === String(sel).toUpperCase());
  };
  proto.querySelector = function (sel) {
    return this.querySelectorAll(sel)[0] ?? null;
  };
  return doc;
}

function deferred() {
  let resolve, reject;
  const promise = new Promise((res, rej) => { resolve = res; reject = rej; });
  return {promise, resolve, reject};
}

async function flush(ticks = 8) {
  for (let i = 0; i < ticks; i++) await settle();
}

for (const [name, methods] of [
  ['mining', ['getmininginfo', 'getblockchaininfo', 'getmempoolinfo', 'getnettotals']],
  ['compute', ['getmodelhostprofile', 'getsetupstatus', 'getmodelnetworkinfo', 'getmemoryinfo']],
  ['economy', ['getmodelfeed', 'getfundablemodels', 'getrecentreleases', 'searchbounties']],
  ['swarms', ['getmodelnetworkinfo', 'getmodelpeers', 'listmodels', 'getnetworkmodelstats',
    'getmodellandiscovery', 'getmodelfeedstatus', 'getsearchpeers', 'listmodelsearchrecords']],
]) {
  test(`${name} automatically loads observations after mounting`, async () => {
    const doc = installDom({trackAttachment: true});
    const calls = [];
    const app = observationApp(calls);
    const view = observationView(app, name);
    assert.deepEqual(calls, []);

    doc.body.append(view);
    await flush();

    assert.deepEqual(calls, methods);
    const area = view.children.find(n => n.className === 'surface-stack');
    const panels = findAll(area, n => n.tagName === 'SECTION' && n.className === 'panel');
    assert.equal(panels.length, methods.length);
    methods.forEach((method, i) => assert.ok(panels[i].textContent.includes(method), method));
  });
}

test('economy observations explicitly pass LOCAL scope for feed reads', async () => {
  const doc = installDom({trackAttachment: true});
  const callArgs = [];
  const app = {
    preferences: {},
    state: {state: {wallet: '', sources: {}}},
    bridge: {
      supported: () => true,
      async read(method, params) {
        callArgs.push([method, params]);
        return {result: {}};
      },
    },
  };
  const view = observationView(app, 'economy');
  doc.body.append(view);
  await flush();
  assert.deepEqual(callArgs, [
    ['getmodelfeed', [{scope: 'LOCAL'}]],
    ['getfundablemodels', []],
    ['getrecentreleases', [{scope: 'LOCAL'}]],
    ['searchbounties', []],
  ]);
});

test('observationView does not read after the page has already been removed', async () => {
  const doc = installDom({trackAttachment: true});
  const calls = [];
  const view = observationView(observationApp(calls), 'mining');
  doc.body.append(view);
  doc.body.replaceChildren();
  await flush();
  assert.deepEqual(calls, []);
});

test('a same-turn refresh supplies the first render without a duplicate read', async () => {
  const doc = installDom({trackAttachment: true});
  const calls = [];
  const view = observationView(observationApp(calls), 'mining');
  doc.body.append(view);
  fire(buttonNamed(view, 'Refresh these observations'), 'click');
  await flush();
  assert.deepEqual(calls, ['getmininginfo', 'getblockchaininfo', 'getmempoolinfo', 'getnettotals']);
});

function observationApp(calls) {
  return {
    preferences: {},
    state: {state: {wallet: '', sources: {}}},
    bridge: {
      supported: () => true,
      async read(method) {
        calls.push(method);
        return {result: {}};
      },
    },
  };
}

test('observationView discards superseded refreshes without duplicating panels or sync banners', async () => {
  installDom();
  const pending = [];
  const app = {
    preferences: {},
    state: {state: {wallet: '', sources: {}}},
    bridge: {
      supported: () => true,
      read: method => {
        const d = deferred();
        pending.push({method, ...d});
        return d.promise;
      },
    },
  };

  const mining = observationView(app, 'mining');
  document.body.append(mining);
  await flush(2);
  // While the first read is still pending, no empty headerless panel should be rendered.
  const pendingArea = mining.children.find(n => n.className === 'surface-stack');
  assert.equal(findAll(pendingArea, n => n.tagName === 'SECTION' && n.className === 'panel').length, 0);
  fire(buttonNamed(mining, 'Refresh these observations'), 'click');
  await flush(2);

  // First (stale) read rejects late; newer refresh resolves all four methods cleanly.
  const stale = pending.shift();
  stale.reject(new Error('Stale mining error'));
  await flush(2);

  while (pending.length) {
    const req = pending.shift();
    if (req.method === 'getblockchaininfo') {
      req.resolve({ok: true, result: {chain: 'main', blocks: 42, headers: 120, initialblockdownload: true}});
    } else {
      req.resolve({ok: true, result: {blocks: 42}});
    }
    await flush(3);
  }

  const area = mining.children.find(n => n.className === 'surface-stack');
  const panels = findAll(area, n => n.tagName === 'SECTION' && n.className === 'panel');
  const syncLines = findAll(area, n => n.tagName === 'P' && n.className === 'sync-line');
  assert.equal(panels.length, 4);
  assert.equal(syncLines.length, 1);
  assert.doesNotMatch(area.textContent, /Stale mining error/);
});

test('activityView keeps the newest audit reply when an earlier refresh finishes late', async () => {
  installDom();
  const calls = [];
  const app = {
    events: {values: () => [{time: '01:00', kind: 'info', message: 'ready'}]},
    bridge: {
      activity: () => {
        const d = deferred();
        calls.push(d);
        return d.promise;
      },
    },
  };

  const view = activityView(app);
  await flush(2);
  fire(buttonNamed(view, 'Refresh audit observations'), 'click');
  await flush(2);

  calls[1].resolve({scope: 'FRESH_AUDIT_SCOPE', unresolved: [], entries: [], checkpoint: 'cp-2'});
  await flush(3);
  calls[0].resolve({scope: 'STALE_AUDIT_SCOPE', unresolved: [{id: 'old'}], entries: [], checkpoint: 'cp-1'});
  await flush(3);

  assert.match(view.textContent, /FRESH_AUDIT_SCOPE/);
  assert.doesNotMatch(view.textContent, /STALE_AUDIT_SCOPE/);
});

test('toolsView Help fails closed on missing or non-string result and ignores superseded replies', async () => {
  installDom();
  let step = 0;
  const pendingHelp = [];
  const app = {
    preferences: {peerStripes: false},
    state: {state: {wallet: '', sources: {}}},
    bridge: {
      available: ['getblockcount'],
      supported: () => true,
      read: (method, params) => {
        if (method === 'getpeerinfo') {
          return Promise.resolve({ok: true, result: [{addr: '198.51.100.9:19335', subver: '/btx:0.34.18/', synced_headers: 10, bytessent: 64}]});
        }
        if (method !== 'help') return Promise.resolve({ok: true, result: []});
        step++;
        if (step === 1) return Promise.resolve({ok: true});
        if (step === 2) return Promise.resolve({ok: true, result: '   '});
        const d = deferred();
        pendingHelp.push({params, ...d});
        return d.promise;
      },
    },
  };

  const tools = toolsView(app);
  await flush(4);
  const helpSection = findAll(tools, n => n.tagName === 'SECTION' && n.children[0]?.textContent === 'Help')[0];
  const helpBtn = buttonNamed(helpSection, 'Show help');
  const cmdInput = fieldInput(helpSection, 'Command name');

  fire(helpBtn, 'click');
  await flush(3);
  assert.match(helpSection.textContent, /RPC help text is unavailable/);
  assert.doesNotMatch(helpSection.textContent, /Native help/);

  fire(helpBtn, 'click');
  await flush(3);
  assert.match(helpSection.textContent, /RPC help text is unavailable/);

  cmdInput.value = 'getpeerinfo';
  fire(helpBtn, 'click');
  await flush(2);
  cmdInput.value = 'getblockcount';
  helpBtn.disabled = false;
  fire(helpBtn, 'click');
  await flush(2);

  pendingHelp[1].resolve({ok: true, result: 'getblockcount\nReturns tip height.'});
  await flush(3);
  pendingHelp[0].resolve({ok: true, result: 'getpeerinfo\nStale help output.'});
  await flush(3);

  assert.match(helpSection.textContent, /getblockcount/);
  assert.doesNotMatch(helpSection.textContent, /Stale help output/);
});
