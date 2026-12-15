import { test } from 'node:test';
import assert from 'node:assert/strict';
import { buttonNamed, findAll, fire, installDom, settle } from './dom-stub.mjs';
import { swapnetWorkspace } from '../web/views/swapnet-workspace.js';

const ltcPolicy = {
  asset: 'ltc:' + 'a'.repeat(64) + ':0:native',
  rpc_url: 'http://127.0.0.1:19443',
  cookie_path: '/disposable/litecoin/.cookie',
  wallet: 'funding',
  watch_wallet: 'watch only',
};

async function mount(t, { rejectPreparation = false, rejectExecution = false } = {}) {
  installDom();
  const prepared = [];
  const executed = [];
  const bridge = {
    mode: 'native',
    epoch: 1,
    async read(method) {
      if (method === 'listwallets') return { result: ['test-btx'] };
      return { result: {} };
    },
    async prepare(...args) {
      prepared.push(args);
      if (rejectPreparation) throw Error('Selected node refused this operation');
      return { result: { id: 'prepared-verifier' } };
    },
    async cancel() {},
    async execute(id) {
      executed.push(id);
      if (rejectExecution) throw Error('Node rejected the verifier policy');
      assert.fail('Setup preparation must never execute');
    },
  };
  const root = swapnetWorkspace({ bridge });
  t.after(() => root.dispose());
  async function click(text) {
    const button = buttonNamed(root, text);
    assert.ok(button, text);
    fire(button, 'click');
    await settle();
  }
  function set(label, value) {
    const field = findAll(root, node => node.getAttribute('aria-label') === label)[0];
    assert.ok(field, label);
    field.value = value;
  }
  await settle();
  await click('Verifier setup');
  return { root, click, executed, prepared, set };
}

function fillLitecoin(ui, policy = ltcPolicy) {
  ui.set('Exact Litecoin asset ID', policy.asset);
  ui.set('Litecoin loopback RPC URL', policy.rpc_url);
  ui.set('Local Litecoin cookie path (if required)', policy.cookie_path);
  ui.set('Loaded Litecoin funding wallet', policy.wallet);
  ui.set('Loaded Litecoin watch-only wallet', policy.watch_wallet);
}

test('Litecoin setup prepares an exact policy for native review without executing', async t => {
  const ui = await mount(t);
  assert.match(ui.root.textContent, /Litecoin uses manual configuration/);
  fillLitecoin(ui);
  await ui.click('Review Litecoin verifier policy');
  assert.deepEqual(ui.prepared, [['setswapassetpolicy', [{ policy: ltcPolicy }], 'test-btx']]);
  assert.ok(buttonNamed(ui.root, 'Continue to native confirmation'));
  assert.deepEqual(ui.executed, []);
});

test('Litecoin setup rejects a different asset family or a reused wallet before review', async t => {
  const ui = await mount(t);
  fillLitecoin(ui, { ...ltcPolicy, asset: ltcPolicy.asset.replace('ltc:', 'btc:') });
  await ui.click('Review Litecoin verifier policy');
  assert.match(ui.root.textContent, /exact Litecoin asset ID/i);
  fillLitecoin(ui, { ...ltcPolicy, watch_wallet: ltcPolicy.wallet });
  await ui.click('Review Litecoin verifier policy');
  assert.match(ui.root.textContent, /separate loaded/i);
  assert.deepEqual(ui.prepared, []);
});

test('A preparation failure remains visible and offers no native confirmation', async t => {
  const ui = await mount(t, { rejectPreparation: true });
  fillLitecoin(ui);
  await ui.click('Review Litecoin verifier policy');
  assert.match(ui.root.textContent, /Selected node refused this operation/);
  assert.equal(buttonNamed(ui.root, 'Continue to native confirmation'), undefined);
});

test('A node-style refusal after Continue is visible with no automatic retry', async t => {
  const ui = await mount(t, { rejectExecution: true });
  fillLitecoin(ui, { ...ltcPolicy, cookie_path: '' });
  await ui.click('Review Litecoin verifier policy');
  const { cookie_path, ...policy } = ltcPolicy;
  assert.deepEqual(ui.prepared, [['setswapassetpolicy', [{ policy }], 'test-btx']]);
  assert.deepEqual(ui.executed, []);
  await ui.click('Continue to native confirmation');
  assert.match(ui.root.textContent, /Node rejected the verifier policy/);
  assert.deepEqual(ui.executed, ['prepared-verifier']);
  assert.equal(buttonNamed(ui.root, 'Continue to native confirmation'), undefined);
});

test('Bitcoin setup keeps its discovery-specific reviewed action', async t => {
  const ui = await mount(t);
  ui.set('Local Bitcoin cookie path', '/disposable/bitcoin/.cookie');
  ui.set('Loaded Bitcoin funding wallet', 'btc-funding');
  await ui.click('Review Bitcoin watch-wallet setup');
  const policy = { rpc_url: 'http://127.0.0.1:8332', cookie_path: '/disposable/bitcoin/.cookie', wallet: 'btc-funding' };
  assert.deepEqual(ui.prepared, [['setupswapbitcoin', [{ policy }], 'test-btx']]);
});

test('EVM setup keeps the reviewed policy and deployment object', async t => {
  const ui = await mount(t);
  const policy = {
    asset: 'evm:' + 'b'.repeat(64) + ':31337:native',
    rpc_url: 'http://127.0.0.1:8545',
    contract: '0x' + 'c'.repeat(40),
    runtime_hash: 'd'.repeat(64),
    deployment: { kind: 'create2' },
  };
  ui.set('Exact EVM asset ID', policy.asset);
  ui.set('Pinned HTLC contract address', policy.contract);
  ui.set('Expected runtime Keccak-256', policy.runtime_hash);
  ui.set('Owner-verified deployment manifest JSON', JSON.stringify(policy.deployment));
  await ui.click('Review EVM verifier policy');
  assert.deepEqual(ui.prepared, [['setswapassetpolicy', [{ policy }], 'test-btx']]);
});
