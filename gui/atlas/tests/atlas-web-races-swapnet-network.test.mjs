import test from 'node:test';
import assert from 'node:assert/strict';
import {buttonNamed, fieldInput, findAll, fire, installDom, settle} from './dom-stub.mjs';
import {Store} from '../web/core/store.js';
import {walletView} from '../web/views/wallet.js';
import {swapnetWorkspace} from '../web/views/swapnet-workspace.js';
import {networkView} from '../web/views/network.js';

function gate() {
  let release, reject;
  const wait = new Promise((res, rej) => { release = res; reject = rej; });
  return {wait, release, reject};
}

function installQueryDom() {
  const doc = installDom();
  const create = doc.createElement;
  doc.createElement = tag => {
    const node = create(tag);
    node.style = {};
    node.querySelectorAll = selector => findAll(node, child => child.tagName === selector.toUpperCase());
    return node;
  };
  doc.addEventListener = () => {};
  return doc;
}

test('wallet Addresses tab ignores stale listlabels response after switching tabs', async () => {
  const doc = installQueryDom();
  const labelsGate = gate();
  const app = {
    preferences: {unit: 'BTX'},
    state: new Store({wallet: null, privacy: false}),
    bridge: {
      epoch: 1,
      supported: () => true,
      async read(method) {
        if (method === 'listwallets') return {result: ['alpha'], epoch: 1};
        if (method === 'listlabels') {
          await labelsGate.wait;
          return {result: ['stale-label']};
        }
        return {result: []};
      },
    },
  };
  globalThis.localStorage = {getItem: () => null, setItem() {}};
  const root = walletView(app, {tab: 'Addresses'});
  doc.body.append(root);
  await settle();

  // Switch to Receive while listlabels is still in-flight.
  fire(buttonNamed(root, 'Receive'), 'click');
  await settle();
  assert.ok(buttonNamed(root, 'Create receiving address — native review'));

  // Resolve stale listlabels from Addresses tab.
  labelsGate.release();
  await settle();

  assert.equal(buttonNamed(root, 'Set address label'), undefined, 'stale Addresses controls must not append into Receive tab');
  assert.doesNotMatch(root.textContent, /stale-label/, 'stale label rows must not append into Receive tab');
});

test('wallet Addresses tab handles non-array listlabels response without throwing TypeError', async () => {
  const doc = installQueryDom();
  const app = {
    preferences: {unit: 'BTX'},
    state: new Store({wallet: null, privacy: false}),
    bridge: {
      epoch: 1,
      supported: () => true,
      async read(method) {
        if (method === 'listwallets') return {result: ['alpha'], epoch: 1};
        if (method === 'listlabels') return {result: null};
        return {result: []};
      },
    },
  };
  const root = walletView(app, {tab: 'Addresses'});
  doc.body.append(root);
  await settle();

  const alerts = findAll(root, n => n.getAttribute('role') === 'alert');
  assert.equal(alerts.length, 1, 'non-array listlabels should show one error');
  assert.match(alerts[0].textContent, /listlabels did not return a list/);
  assert.doesNotMatch(alerts[0].textContent, /TypeError/);
});

test('wallet Address book pins target wallet and cancels stale writes across awaits', async () => {
  const doc = installQueryDom();
  const labelGate = gate();
  const calls = [];
  const app = {
    preferences: {unit: 'BTX'},
    state: new Store({wallet: 'alpha', privacy: false}),
    bridge: {
      epoch: 1,
      supported: () => true,
      async read(method, params, wallet) {
        if (method === 'listwallets') return {result: ['alpha', 'beta'], epoch: 1};
        calls.push({method, params, wallet});
        if (method === 'listreceivedbyaddress') return {result: []};
        if (method === 'listlabels') {
          if (wallet === 'alpha') {
            await labelGate.wait;
            return {result: ['alpha-label']};
          }
          return {result: ['beta-label']};
        }
        if (method === 'getaddressesbylabel') {
          return {result: {[`${wallet}-addr`]: {purpose: 'send'}}};
        }
        return {result: []};
      },
    },
  };
  const root = walletView(app, {tab: 'Address book'});
  doc.body.append(root);
  await settle();

  // Switch wallet from alpha to beta while alpha's listlabels is still pending.
  const picker = fieldInput(root, 'Loaded wallet');
  picker.value = 'beta';
  fire(picker, 'change');
  await settle();

  // Now resolve alpha's stale listlabels.
  labelGate.release();
  await settle();

  assert.equal(
    calls.some(c => c.method === 'getaddressesbylabel' && c.params[0] === 'alpha-label'),
    false,
    'stale alpha address book must not continue into getaddressesbylabel after wallet switch',
  );
  assert.doesNotMatch(root.textContent, /alpha-addr/, 'stale alpha addresses must not render in beta view');
  assert.match(root.textContent, /beta-addr/, 'current beta address book must render');
});

test('wallet Send disables Sign and Broadcast buttons while money calls are in-flight', async () => {
  const doc = installQueryDom();
  const signGate = gate();
  const broadcastGate = gate();
  const moneyCalls = [];
  const app = {
    preferences: {unit: 'BTX'},
    state: new Store({wallet: 'alpha', privacy: false}),
    bridge: {
      epoch: 1,
      supported: () => true,
      async read(method) {
        if (method === 'listwallets') return {result: ['alpha'], epoch: 1};
        return {result: []};
      },
      async money(action, payload) {
        moneyCalls.push({action, payload});
        if (action === 'prepare') return {id: 'plan-1', state: 'UNSIGNED'};
        if (action === 'sign') {
          await signGate.wait;
          return {id: 'plan-1', state: 'SIGNED_NOT_BROADCAST'};
        }
        if (action === 'broadcast') {
          await broadcastGate.wait;
          return {id: 'plan-1', state: 'BROADCAST'};
        }
        throw Error('unexpected money action');
      },
    },
  };
  const root = walletView(app, {tab: 'Send'});
  doc.body.append(root);
  await settle();

  fieldInput(root, 'Recipient address').value = 'btx1qtest';
  fieldInput(root, 'Amount (BTX)').value = '1';
  fire(buttonNamed(root, 'Prepare unsigned transaction'), 'click');
  await settle();

  const signBtn = buttonNamed(root, 'Sign in native wallet');
  assert.ok(signBtn);
  assert.equal(signBtn.disabled, false);

  // Trigger sign and attempt a second click while in-flight.
  fire(signBtn, 'click');
  assert.equal(signBtn.disabled, true, 'Sign button must be disabled while sign is in-flight');
  fire(signBtn, 'click');
  assert.equal(moneyCalls.filter(c => c.action === 'sign').length, 1, 'in-flight sign must not allow duplicate calls');

  signGate.release();
  await settle();

  const broadcastBtn = buttonNamed(root, 'Broadcast — separate approval');
  assert.ok(broadcastBtn);
  assert.equal(broadcastBtn.disabled, false);

  // Trigger broadcast and attempt a second click while in-flight.
  fire(broadcastBtn, 'click');
  assert.equal(broadcastBtn.disabled, true, 'Broadcast button must be disabled while broadcast is in-flight');
  fire(broadcastBtn, 'click');
  assert.equal(moneyCalls.filter(c => c.action === 'broadcast').length, 1, 'in-flight broadcast must not allow duplicate calls');

  broadcastGate.release();
  await settle();
});

test('swapnet-invitation-entry clears prepared id before execute and re-enables review on error', async () => {
  const doc = installQueryDom();
  const cancelled = [];
  let prepareCount = 0;
  let executeAttempts = 0;
  globalThis.__TAURI__ = {
    core: {
      async invoke(command, args) {
        if (command === 'atlas_take_swapnet_invites') return ['btx://swapnet/v1/inviteToken123'];
        if (command === 'atlas_read') return {ok: true, result: {endpoints: ['198.51.100.1:8333']}};
        if (command === 'atlas_prepare') return {id: `op-${++prepareCount}`};
        if (command === 'atlas_execute') {
          executeAttempts++;
          if (executeAttempts === 1) throw {message: 'Approval declined'};
          return {ok: true, result: {connected: true}};
        }
        if (command === 'atlas_cancel') {
          cancelled.push(args.id);
          return null;
        }
        return null;
      },
    },
  };

  await import(`../web/core/swapnet-invitation-entry.js?t=${Date.now()}`);
  await settle();

  const dialog = doc.body.children.find(n => n.tagName === 'DIALOG');
  assert.ok(dialog, 'invitation dialog should be mounted');

  fire(buttonNamed(dialog, 'Inspect signature and network'), 'click');
  await settle();

  const reviewBtn = buttonNamed(dialog, 'Review one connection attempt');
  assert.ok(reviewBtn);
  fire(reviewBtn, 'click');
  await settle();
  assert.equal(reviewBtn.disabled, true);

  const confirmBtn = buttonNamed(dialog, 'Confirm the reviewed connection attempt');
  assert.ok(confirmBtn);
  fire(confirmBtn, 'click');
  await settle();

  // After execute fails: review must be re-enabled so user can re-prepare, and old confirm button removed/disabled.
  assert.equal(reviewBtn.disabled, false, 'Review button must re-enable after execute error');
  const staleConfirm = buttonNamed(dialog, 'Confirm the reviewed connection attempt');
  assert.ok(!staleConfirm || staleConfirm.disabled, 'consumed confirm button must be removed or disabled');

  // Closing the dialog must NOT try to cancel the already-consumed op-1.
  fire(buttonNamed(dialog, 'Close'), 'click');
  await settle();
  assert.deepEqual(cancelled, [], 'closing after failed execute must not cancel consumed approval ID');
});

test('swapnet-invitation-entry invalidates prepared review when endpoint or policy flags change', async () => {
  const doc = installQueryDom();
  const cancelled = [];
  const preparedArgs = [];
  let prepareCount = 0;
  globalThis.__TAURI__ = {
    core: {
      async invoke(command, args) {
        if (command === 'atlas_take_swapnet_invites') return ['btx://swapnet/v1/inviteToken456'];
        if (command === 'atlas_read') return {ok: true, result: {endpoints: ['198.51.100.1:8333', '198.51.100.2:8333']}};
        if (command === 'atlas_prepare') {
          preparedArgs.push(args);
          return {id: `op-${++prepareCount}`};
        }
        if (command === 'atlas_cancel') {
          cancelled.push(args.id);
          return null;
        }
        return null;
      },
    },
  };

  await import(`../web/core/swapnet-invitation-entry.js?change-after=${Date.now()}`);
  await settle();

  const dialog = doc.body.children.find(n => n.tagName === 'DIALOG');
  assert.ok(dialog);
  fire(buttonNamed(dialog, 'Inspect signature and network'), 'click');
  await settle();

  const [select] = findAll(dialog, n => n.tagName === 'SELECT');
  const [dns, local] = findAll(dialog, n => n.tagName === 'INPUT');
  const reviewBtn = buttonNamed(dialog, 'Review one connection attempt');

  // Review endpoint 0.
  select.value = '0';
  fire(reviewBtn, 'click');
  await settle();
  assert.equal(reviewBtn.disabled, true);
  assert.ok(buttonNamed(dialog, 'Confirm the reviewed connection attempt'));

  // Change endpoint -> cancels op-1, removes Confirm, re-enables Review.
  select.value = '1';
  fire(select, 'change');
  await settle();
  assert.deepEqual(cancelled, ['op-1']);
  assert.equal(buttonNamed(dialog, 'Confirm the reviewed connection attempt'), undefined);
  assert.equal(reviewBtn.disabled, false);

  // Re-review with endpoint 1 + dns checked, then uncheck dns -> cancels op-2.
  dns.checked = true;
  fire(reviewBtn, 'click');
  await settle();
  assert.equal(reviewBtn.disabled, true);
  assert.ok(buttonNamed(dialog, 'Confirm the reviewed connection attempt'));

  dns.checked = false;
  fire(dns, 'change');
  await settle();
  assert.deepEqual(cancelled, ['op-1', 'op-2']);
  assert.equal(buttonNamed(dialog, 'Confirm the reviewed connection attempt'), undefined);
  assert.equal(reviewBtn.disabled, false);

  // Re-review with local checked, then uncheck local -> cancels op-3.
  local.checked = true;
  fire(reviewBtn, 'click');
  await settle();
  local.checked = false;
  fire(local, 'change');
  await settle();
  assert.deepEqual(cancelled, ['op-1', 'op-2', 'op-3']);
  assert.equal(buttonNamed(dialog, 'Confirm the reviewed connection attempt'), undefined);
  assert.equal(reviewBtn.disabled, false);

  fire(buttonNamed(dialog, 'Close'), 'click');
  await settle();
  assert.deepEqual(cancelled, ['op-1', 'op-2', 'op-3'], 'close must not double-cancel already invalidated IDs');
});

test('swapnet-invitation-entry cancels in-flight prepare if options change before it resolves', async () => {
  const doc = installQueryDom();
  const cancelled = [];
  const prepGate = gate();
  let prepareCount = 0;
  globalThis.__TAURI__ = {
    core: {
      async invoke(command, args) {
        if (command === 'atlas_take_swapnet_invites') return ['btx://swapnet/v1/inviteToken789'];
        if (command === 'atlas_read') return {ok: true, result: {endpoints: ['198.51.100.1:8333', '198.51.100.2:8333']}};
        if (command === 'atlas_prepare') {
          const n = ++prepareCount;
          if (n === 1) await prepGate.wait;
          return {id: `op-${n}`};
        }
        if (command === 'atlas_cancel') {
          cancelled.push(args.id);
          return null;
        }
        return null;
      },
    },
  };

  await import(`../web/core/swapnet-invitation-entry.js?change-inflight=${Date.now()}`);
  await settle();

  const dialog = doc.body.children.find(n => n.tagName === 'DIALOG');
  assert.ok(dialog);
  fire(buttonNamed(dialog, 'Inspect signature and network'), 'click');
  await settle();

  const [select] = findAll(dialog, n => n.tagName === 'SELECT');
  const reviewBtn = buttonNamed(dialog, 'Review one connection attempt');

  select.value = '0';
  fire(reviewBtn, 'click');
  await settle();
  assert.equal(reviewBtn.disabled, true);

  // Change endpoint while op-1 prepare is still in-flight.
  select.value = '1';
  fire(select, 'change');
  assert.equal(reviewBtn.disabled, false, 'changing options during in-flight prepare must re-enable Review');

  // Now resolve stale in-flight prepare op-1.
  prepGate.release();
  await settle();

  assert.deepEqual(cancelled, ['op-1'], 'stale in-flight prepare must be cancelled on resolution');
  assert.equal(buttonNamed(dialog, 'Confirm the reviewed connection attempt'), undefined, 'stale prepare must not mount Confirm button');

  fire(buttonNamed(dialog, 'Close'), 'click');
  await settle();
});


test('swapnetWorkspace distinguishes unnamed wallet from Use node binding without collision', async t => {
  installQueryDom();
  const readWallets = [];
  const replies = {
    listwallets: ['', '@atlas-unnamed-wallet', 'alpha'],
    getswapnetworkinfo: {},
    getswapreadiness: {},
    getswapmode: {mode: 'taker', discovery_enabled: true},
    getswapauthinfo: {principal: 'owner:cookie'},
    listswappublicoffers: {offers: []},
  };
  const root = swapnetWorkspace({
    bridge: {
      epoch: 1,
      read(method, _params, wallet) {
        if (method === 'getswapmode') readWallets.push(wallet);
        return {result: replies[method]};
      },
      async cancel() {},
    },
  });
  t.after(() => root.dispose());
  await settle();

  const picker = findAll(root, n => n.getAttribute('aria-label') === 'Native BTX wallet')[0];
  assert.ok(picker);
  const unnamedOption = picker.children.find(o => o.textContent === 'Unnamed wallet (empty name)');
  assert.ok(unnamedOption, 'unnamed wallet must have explicit label');
  assert.notEqual(unnamedOption.value, '', 'unnamed wallet option value must not collide with Use node binding');
  assert.notEqual(unnamedOption.value, '@atlas-unnamed-wallet', 'unnamed wallet sentinel must avoid collision with literal wallet name');

  // Select the unnamed wallet -> bridge receives '' (empty string), not null.
  picker.value = unnamedOption.value;
  fire(picker, 'change');
  await settle();
  assert.equal(readWallets.at(-1), '', 'selecting unnamed wallet must pass empty string wallet name');

  // Select Use node binding -> bridge receives null.
  picker.value = '';
  fire(picker, 'change');
  await settle();
  assert.equal(readWallets.at(-1), null, 'selecting Use node binding must pass null');
});

test('swapnetWorkspace rejects invalid or non-positive market lifetime hours', async t => {
  installQueryDom();
  t.mock.method(Date, 'now', () => 1700000000000);
  const prepared = [];
  const replies = {
    listwallets: ['test-wallet'],
    getswapnetworkinfo: {},
    getswapreadiness: {},
    getswapmode: {},
    getswapauthinfo: {principal: 'owner:cookie'},
    listswappublicoffers: {offers: []},
  };
  const root = swapnetWorkspace({
    bridge: {
      epoch: 1,
      read(method) { return {result: replies[method]}; },
      prepare(method, params, wallet) {
        prepared.push({method, params, wallet});
        return {id: 'native-review'};
      },
      async cancel() {},
    },
  });
  t.after(() => root.dispose());
  await settle();

  fire(buttonNamed(root, 'Provide liquidity'), 'click');
  await settle();

  const field = label => findAll(root, n => n.getAttribute('aria-label') === label)[0];
  field('Taker receives / maker pays (exact asset ID)').value = `btc:${'2'.repeat(64)}:0:native`;
  field('Cumulative maker payout + fee budget (output atoms)').value = '200';
  field('Maximum maker payout per trade (output atoms)').value = '75';
  field('Maximum maker outgoing fees (output atoms)').value = '3';

  for (const badHours of ['', '0', '-5', 'abc', 'NaN', 'Infinity', '0.0001']) {
    field('Market lifetime in hours').value = badHours;
    fire(buttonNamed(root, 'Review bounded maker mandate'), 'click');
    await settle();
    assert.equal(prepared.length, 0, `invalid lifetime "${badHours}" must not prepare a mandate`);
  }
});

test('networkView cleanup cancels in-flight loadBlocks RPC loop', async () => {
  installQueryDom();
  const firstHashGate = gate();
  const calls = [];
  const app = {
    state: new Store({
      sources: {
        getblockchaininfo: {result: {chain: 'regtest', blocks: '10', bestblockhash: '1'.repeat(64)}},
      },
    }),
    mempoolSamples: [],
    bridge: {
      async read(method, [arg]) {
        calls.push({method, arg: String(arg)});
        if (calls.length === 1) await firstHashGate.wait;
        if (method === 'getblockhash') return {result: 'a'.repeat(64)};
        return {result: {hash: 'a'.repeat(64), time: '1', nTx: '1'}};
      },
    },
  };

  networkView(app);
  assert.equal(calls.length, 1, 'initial getblockhash should be in-flight');

  // Navigate away while first RPC is still pending.
  app.cleanup();
  firstHashGate.release();
  await settle();
  await settle();

  assert.equal(calls.length, 1, 'cleanup must cancel remaining block reads instead of continuing the 8-block loop');
});

test('Bridge.invoke handles null rejection without throwing TypeError', async () => {
  globalThis.__TAURI__ = {
    core: {
      async invoke() { throw null; },
    },
  };
  const {Bridge} = await import(`../web/core/bridge.js?null-reject=${Date.now()}`);
  const bridge = new Bridge();
  await assert.rejects(
    () => bridge.invoke('atlas_status'),
    err => !(err instanceof TypeError) && err instanceof Error && err.message === 'null',
  );
});
