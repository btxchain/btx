import test from 'node:test';
import assert from 'node:assert/strict';
import {buttonNamed, findAll, fire, installDom, settle} from './dom-stub.mjs';
import {twoSidedMakerPanel} from '../web/views/swapnet-maker.js';
import {operationDialog} from '../web/views/operations.js';

function gate() {
  let release, reject;
  const wait = new Promise((res, rej) => { release = res; reject = rej; });
  return {wait, release, reject};
}

function installStyledDom() {
  const doc = installDom();
  const create = doc.createElement;
  doc.createElement = (tag) => {
    const node = create(tag);
    node.style = {};
    return node;
  };
  return doc;
}

function fillValidMakerForm(panel, wallet = 'alpha') {
  const values = {
    wallet,
    base_asset: `btx:${'1'.repeat(64)}:0:native`,
    quote_asset: `btc:${'2'.repeat(64)}:0:native`,
    ttl_seconds: '3600',
    'buy_base.mandate_id': 'a'.repeat(64),
    'buy_base.numerator': '20',
    'buy_base.denominator': '3',
    'buy_base.max_input_atoms': '1000',
    'buy_base.maker_fee_atoms': '0',
    'buy_base.max_receive_network_fee_atoms': '1',
    'buy_base.max_local_fee_atoms': '20',
    'buy_base.refund_fee_atoms': '10',
    'buy_base.claim_fee_atoms': '10',
    'sell_base.mandate_id': 'b'.repeat(64),
    'sell_base.numerator': '7',
    'sell_base.denominator': '2',
    'sell_base.max_input_atoms': '2000',
    'sell_base.maker_fee_atoms': '0',
    'sell_base.max_receive_network_fee_atoms': '1',
    'sell_base.max_local_fee_atoms': '20',
    'sell_base.refund_fee_atoms': '10',
    'sell_base.claim_fee_atoms': '10',
  };
  const inputs = findAll(panel, (n) => n.tagName === 'INPUT');
  for (const input of inputs) {
    if (Object.hasOwn(values, input.dataset.field)) {
      input.value = values[input.dataset.field];
    }
  }
  return inputs.find((n) => n.dataset.field === 'wallet');
}

function confirmButtons(panel) {
  return findAll(panel, (n) => n.tagName === 'BUTTON' && n.textContent === 'Confirm both reviewed market policies');
}

test('twoSidedMakerPanel: execute rejection clears Confirm button and does not cancel dead ID on subsequent wallet change', async () => {
  installStyledDom();
  const cancelled = [];
  const executed = [];
  const app = {
    bridge: {
      mode: 'native',
      async prepare() { return {id: 'op-maker-1'}; },
      async execute(id) {
        executed.push(id);
        throw Error('User declined native approval');
      },
      async cancel(id) { cancelled.push(id); },
    },
  };

  const panel = twoSidedMakerPanel(app);
  const walletInput = fillValidMakerForm(panel, 'alpha');

  fire(buttonNamed(panel, 'Review both market policies'), 'click');
  await settle();
  assert.equal(confirmButtons(panel).length, 1);

  fire(confirmButtons(panel)[0], 'click');
  await settle();

  assert.deepEqual(executed, ['op-maker-1']);
  assert.equal(confirmButtons(panel).length, 0, 'failed execute must remove the consumed Confirm button');

  walletInput.value = 'beta';
  fire(walletInput, 'change');
  await settle();

  assert.deepEqual(cancelled, [], 'wallet change after consumed execute must not cancel dead operation ID');
});

test('twoSidedMakerPanel: clicking Review twice produces only 1 Confirm button', async () => {
  installStyledDom();
  let seq = 0;
  const cancelled = [];
  const app = {
    bridge: {
      mode: 'native',
      async prepare() { return {id: `op-maker-${++seq}`}; },
      async execute(id) { return {ok: true, id}; },
      async cancel(id) { cancelled.push(id); },
    },
  };

  const panel = twoSidedMakerPanel(app);
  fillValidMakerForm(panel, 'alpha');
  const reviewBtn = buttonNamed(panel, 'Review both market policies');

  fire(reviewBtn, 'click');
  await settle();
  assert.equal(confirmButtons(panel).length, 1);

  fire(reviewBtn, 'click');
  await settle();

  assert.equal(confirmButtons(panel).length, 1, 'second Review click must replace prior Confirm button');
  assert.deepEqual(cancelled, ['op-maker-1'], 'second Review click must cancel first prepared operation');
});

test('twoSidedMakerPanel: changing wallet while prepare is pending cancels stale prepared ID and appends no Confirm button', async () => {
  installStyledDom();
  const prepGate = gate();
  const cancelled = [];
  const app = {
    bridge: {
      mode: 'native',
      async prepare() {
        await prepGate.wait;
        return {id: 'op-stale-wallet'};
      },
      async execute() { throw Error('execute must not be called'); },
      async cancel(id) { cancelled.push(id); },
    },
  };

  const panel = twoSidedMakerPanel(app);
  const walletInput = fillValidMakerForm(panel, 'alpha');
  const reviewBtn = buttonNamed(panel, 'Review both market policies');

  fire(reviewBtn, 'click');
  await settle();

  walletInput.value = 'beta';
  fire(walletInput, 'change');
  await settle();

  prepGate.release();
  await settle();

  assert.deepEqual(cancelled, ['op-stale-wallet'], 'stale prepared ID must be cancelled after wallet change');
  assert.equal(confirmButtons(panel).length, 0, 'stale prepare must not append a Confirm button');
  assert.equal(reviewBtn.disabled, false, 'review button must be re-enabled after stale prepare settles');
});

test('operationDialog: closing dialog while bridge.prepare is pending calls bridge.cancel(id) and never calls bridge.execute', async () => {
  installStyledDom();
  const prepGate = gate();
  const cancelled = [];
  const executed = [];
  const app = {
    state: {state: {wallet: 'alpha'}},
    bridge: {
      epoch: 1,
      supported: () => true,
      help: async () => '',
      async prepare() {
        await prepGate.wait;
        return {id: 'op-dialog-stale-1'};
      },
      async execute(id) {
        executed.push(id);
        return {ok: true, result: null};
      },
      async cancel(id) { cancelled.push(id); },
    },
    refreshSoon() {},
  };

  const d = operationDialog(app, 'custom_write_op');
  const runBtn = buttonNamed(d.element, 'Prepare for native review');
  fire(runBtn, 'click');
  await settle();

  d.close();
  await settle();

  prepGate.release();
  await settle();

  assert.deepEqual(cancelled, ['op-dialog-stale-1'], 'closing dialog while prepare is pending must cancel prepared ID');
  assert.deepEqual(executed, [], 'closed dialog must never call bridge.execute');
});

test('operationDialog: changing bridge.epoch while bridge.prepare is pending calls bridge.cancel(id) and never calls bridge.execute', async () => {
  installStyledDom();
  const prepGate = gate();
  const cancelled = [];
  const executed = [];
  const app = {
    state: {state: {wallet: 'alpha'}},
    bridge: {
      epoch: 1,
      supported: () => true,
      help: async () => '',
      async prepare() {
        await prepGate.wait;
        return {id: 'op-dialog-epoch-1'};
      },
      async execute(id) {
        executed.push(id);
        return {ok: true, result: null};
      },
      async cancel(id) { cancelled.push(id); },
    },
    refreshSoon() {},
  };

  const d = operationDialog(app, 'custom_write_op');
  const runBtn = buttonNamed(d.element, 'Prepare for native review');
  fire(runBtn, 'click');
  await settle();

  app.bridge.epoch = 2;
  prepGate.release();
  await settle();

  assert.deepEqual(cancelled, ['op-dialog-epoch-1'], 'epoch change while prepare is pending must cancel prepared ID');
  assert.deepEqual(executed, [], 'stale epoch prepare must never call bridge.execute');
});
