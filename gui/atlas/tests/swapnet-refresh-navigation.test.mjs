import {test} from 'node:test';
import assert from 'node:assert/strict';
import {buttonNamed, findAll, fire, installDom, settle} from './dom-stub.mjs';
import {swapnetWorkspace} from '../web/views/swapnet-workspace.js';

function deferred() {
  let resolve;
  const promise = new Promise(done => { resolve = done; });
  return {promise, resolve};
}

function mount(t, overrides = {}, operations = {}) {
  installDom();
  const reads = [];
  const replies = {
    listwallets: [],
    getswapnetworkinfo: {},
    getswapreadiness: {ready: true},
    getswapmode: {mode: 'observe', discovery_enabled: true},
    getswapauthinfo: {},
    listswappublicoffers: {offers: []},
    listswaps: {swaps: [{swap_id: 'sample-swap', stage: 'committed'}]},
    ...overrides,
  };
  const bridge = {
    epoch: 1,
    async read(method) {
      reads.push(method);
      assert.ok(Object.hasOwn(replies, method), method);
      const reply = replies[method];
      if (reply instanceof Error) throw reply;
      return {result: await reply};
    },
    prepare: () => assert.fail('Status refresh must not prepare an operation'),
    execute: () => assert.fail('Status refresh must not execute an operation'),
    ...operations,
  };
  const root = swapnetWorkspace({bridge});
  t.after(() => root.dispose());
  return {
    root, reads, replies, bridge,
    async click(name) {
      const target = buttonNamed(root, name);
      assert.ok(target, name);
      fire(target, 'click');
      await settle();
    },
    field: name => findAll(root, node => node.getAttribute('aria-label') === name)[0],
  };
}

test('Refresh updates activity in place and preserves the current form', async t => {
  const ui = mount(t);
  await settle();
  await ui.click('Swaps & recovery');
  assert.match(ui.root.textContent, /committed · sample-swap/);
  const input = ui.field('Confirm recovery passphrase');
  assert.ok(input);
  input.value = 'disposable test input';
  ui.replies.listswaps = {swaps: [{swap_id: 'sample-swap', stage: 'complete'}]};
  await ui.click('Refresh');
  assert.match(ui.root.textContent, /Swaps and recovery/);
  assert.match(ui.root.textContent, /complete · sample-swap/);
  assert.doesNotMatch(ui.root.textContent, /committed · sample-swap/);
  assert.equal(ui.field('Confirm recovery passphrase'), input);
  assert.equal(input.value, 'disposable test input');
  assert.equal(ui.reads.filter(method => method === 'listswaps').length, 2);
});

async function openActivityReview(t, method, execute) {
  const ui = mount(t, {}, {
    prepare(actual, params) {
      assert.equal(actual, method);
      assert.deepEqual(params, [{swap_id: 'sample-swap'}]);
      return {id: 'activity-review'};
    },
    execute(id) {
      assert.equal(id, 'activity-review');
      return execute();
    },
  });
  await settle();
  await ui.click('Swaps & recovery');
  await ui.click(method);
  assert.equal(ui.reads.filter(name => name === 'listswaps').length, 1);
  return ui;
}

for (const [method, stage] of [['cancelswap', 'cancelled'], ['refundswap', 'refunded'], ['resumeswap', 'complete']]) {
  test(`${method} reloads the Activity list after successful execution`, async t => {
    const ui = await openActivityReview(t, method, () => {
      ui.replies.listswaps = {swaps: [{swap_id: 'sample-swap', stage}]};
      return {result: {swap_id: 'sample-swap', stage}};
    });
    const pass = ui.field('Recovery export passphrase');
    pass.value = 'unsaved test input';
    await ui.click('Continue to native confirmation');
    assert.match(ui.root.textContent, /Native result/);
    assert.ok(ui.root.textContent.includes(`${stage} · sample-swap`));
    assert.doesNotMatch(ui.root.textContent, /committed · sample-swap/);
    assert.equal(ui.reads.filter(name => name === 'listswaps').length, 2);
    assert.equal(ui.field('Recovery export passphrase'), pass);
    assert.equal(pass.value, 'unsaved test input');
  });
}

test('receipt export and a rejected operation leave Activity untouched', async t => {
  for (const method of ['exportswapreceipt', 'cancelswap']) {
    const ui = await openActivityReview(t, method, () => {
      if (method === 'cancelswap') throw Error('Native confirmation cancelled');
      return {result: {receipt: 'exported'}};
    });
    await ui.click('Continue to native confirmation');
    assert.match(ui.root.textContent, method === 'cancelswap' ? /Native confirmation cancelled/ : /exported/);
    assert.equal(ui.reads.filter(name => name === 'listswaps').length, 1);
    assert.match(ui.root.textContent, /committed · sample-swap/);
  }
});

test('a late operation result cannot reload Activity after a wallet change', async t => {
  const pending = deferred();
  const ui = await openActivityReview(t, 'cancelswap', () => pending.promise);
  await ui.click('Continue to native confirmation');
  const wallet = ui.field('Native BTX wallet');
  wallet.value = 'other-wallet';
  fire(wallet, 'change');
  await settle();
  pending.resolve({result: {swap_id: 'sample-swap', stage: 'cancelled'}});
  await settle();
  assert.equal(ui.reads.filter(name => name === 'listswaps').length, 1);
  assert.match(ui.root.textContent, /Public maker offers/);
  assert.doesNotMatch(ui.root.textContent, /Native result/);
});

test('Refresh updates readiness without replacing the open verifier form', async t => {
  const ui = mount(t);
  await settle();
  await ui.click('Verifier setup');
  const input = ui.field('Bitcoin loopback RPC URL');
  assert.ok(input);
  input.value = 'http://127.0.0.1:18443';
  ui.replies.getswapmode = {mode: 'recovery', discovery_enabled: false};
  await ui.click('Refresh');
  assert.match(ui.root.textContent, /Mode: recovery/);
  assert.equal(ui.field('Bitcoin loopback RPC URL'), input);
  assert.equal(input.value, 'http://127.0.0.1:18443');
  assert.equal(ui.reads.filter(method => method === 'listswappublicoffers').length, 1);
});

test('a late activity read cannot replace the newest refresh result', async t => {
  const ui = mount(t);
  await settle();
  const old = deferred();
  ui.replies.listswaps = old.promise;
  await ui.click('Swaps & recovery');
  ui.replies.listswaps = {swaps: [{swap_id: 'sample-swap', stage: 'complete'}]};
  await ui.click('Refresh');
  assert.match(ui.root.textContent, /complete · sample-swap/);
  old.resolve({swaps: [{swap_id: 'sample-swap', stage: 'committed'}]});
  await settle();
  assert.match(ui.root.textContent, /complete · sample-swap/);
  assert.doesNotMatch(ui.root.textContent, /committed · sample-swap/);
});

test('late readiness cannot replace a subsequently selected form', async t => {
  const doc = mount(t);
  await settle();
  const slow = deferred();
  doc.replies.getswapreadiness = slow.promise;
  await doc.click('Refresh');
  await doc.click('Verifier setup');
  const input = doc.field('Bitcoin loopback RPC URL');
  assert.ok(input);
  slow.resolve({ready: true});
  await settle();
  assert.equal(doc.field('Bitcoin loopback RPC URL'), input);
});

test('Refresh on Markets still reads the current offers', async t => {
  const ui = mount(t);
  await settle();
  assert.match(ui.root.textContent, /Public maker offers/);
  await ui.click('Refresh');
  assert.match(ui.root.textContent, /Public maker offers/);
  assert.equal(ui.reads.filter(method => method === 'listswappublicoffers').length, 2);
});

const busy = () => Object.assign(new Error('Native readiness is temporarily busy.'), {code: 'BUSY'});

test('Refresh still fetches the active swap list when readiness is busy', async t => {
  const ui = mount(t);
  await settle();
  await ui.click('Swaps & recovery');
  assert.match(ui.root.textContent, /committed · sample-swap/);

  const mode = deferred();
  ui.replies.getswapreadiness = busy();
  ui.replies.getswapmode = mode.promise;
  ui.replies.listswaps = {swaps: [{swap_id: 'sample-swap', stage: 'complete'}]};
  await ui.click('Refresh');
  assert.equal(ui.reads.filter(method => method === 'listswaps').length, 1);
  mode.resolve({mode: 'observe', discovery_enabled: true});
  await settle();

  assert.match(ui.root.textContent, /Native readiness is temporarily busy/);
  assert.match(ui.root.textContent, /complete · sample-swap/);
  assert.doesNotMatch(ui.root.textContent, /committed · sample-swap/);
  assert.equal(ui.reads.filter(method => method === 'listswaps').length, 2);
});

test('Markets still loads a known signed offer when a startup diagnostic is busy', async t => {
  const ui = mount(t, {
    getswapreadiness: busy(),
    listswappublicoffers: {offers: [{body: {
      kind: 'firm', provider: 'test-maker', offer_id: 'a'.repeat(64), sequence: 1, expires_at: 4102444800,
      sell_asset: 'input', buy_asset: 'output',
      tiers: [{sell_atoms: '10', buy_atoms: '20', maker_fee_atoms: '1', max_receive_network_fee_atoms: '2', slots: 1}],
    }}]},
  });
  await settle();

  assert.match(ui.root.textContent, /Native readiness is temporarily busy/);
  assert.match(ui.root.textContent, /Provider: test-maker/);
  assert.equal(ui.reads.filter(method => method === 'listswappublicoffers').length, 1);
});

test('wallet choices remain available after navigating while startup reads the wallet list', async t => {
  const pending = deferred();
  const ui = mount(t, {listwallets: pending.promise});
  await ui.click('Quotes');
  const request = ui.field('Request identifier');
  request.value = 'unfinished input';
  pending.resolve(['first', 'second']);
  await settle();

  const selector = ui.field('Native BTX wallet');
  assert.deepEqual(selector.children.map(option => option.value), ['', 'first', 'second']);
  assert.equal(selector.value, '');
  assert.equal(ui.field('Request identifier'), request);
  assert.equal(request.value, 'unfinished input');

  const wallets = [];
  const read = ui.bridge.read.bind(ui.bridge);
  ui.bridge.read = (method, params, wallet) => {
    if (method === 'listswappublicoffers') wallets.push(wallet);
    return read(method, params, wallet);
  };
  selector.value = 'second';
  fire(selector, 'change');
  await settle();
  assert.deepEqual(wallets, ['second']);
  assert.equal(ui.reads.filter(method => method === 'listwallets').length, 1);
});

test('a single wallet is selected only while the original startup context is current', async t => {
  const initial = mount(t, {listwallets: ['only']});
  await settle();
  assert.equal(initial.field('Native BTX wallet').value, 'only');

  const pending = deferred();
  const ui = mount(t, {listwallets: pending.promise});
  await ui.click('Quotes');
  pending.resolve(['only']);
  await settle();
  const selector = ui.field('Native BTX wallet');
  assert.deepEqual(selector.children.map(option => option.value), ['', 'only']);
  assert.equal(selector.value, '');
  assert.ok(ui.field('Request identifier'));
});

for (const stale of ['disposal', 'connection change']) {
  test(`a wallet list received after ${stale} cannot update the old workspace`, async t => {
    const pending = deferred();
    const ui = mount(t, {listwallets: pending.promise});
    if (stale === 'disposal') ui.root.dispose();
    else ui.bridge.epoch++;
    pending.resolve(['old wallet']);
    await settle();
    assert.deepEqual(ui.field('Native BTX wallet').children.map(option => option.value), ['']);
    assert.deepEqual(ui.reads, ['listwallets']);
  });
}
