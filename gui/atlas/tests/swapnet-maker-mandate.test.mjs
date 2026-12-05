import {test} from 'node:test';
import assert from 'node:assert/strict';
import {buttonNamed, findAll, fire, installDom, settle} from './dom-stub.mjs';
import {swapnetWorkspace} from '../web/views/swapnet-workspace.js';

const makerAsset = `btc:${'2'.repeat(64)}:0:native`;
const mandateId = 'a'.repeat(64);

async function maker(t) {
  installDom();
  t.mock.method(Date, 'now', () => 1700000000000);
  const prepared = [];
  const executed = [];
  const replies = {
    listwallets: ['test-wallet'], getswapnetworkinfo: {}, getswapreadiness: {}, getswapmode: {},
    getswapauthinfo: {principal: 'owner:cookie'}, listswappublicoffers: {offers: []},
  };
  const root = swapnetWorkspace({bridge: {
    epoch: 1,
    read(method) { assert.ok(Object.hasOwn(replies, method)); return {result: replies[method]}; },
    prepare(method, params, wallet) {
      prepared.push({method, params, wallet});
      return {id: 'native-review'};
    },
    execute(id) { executed.push(id); return {result: {mandate_id: mandateId}}; },
    async cancel() {},
  }});
  t.after(() => root.dispose());
  const click = async label => {
    const button = buttonNamed(root, label);
    assert.ok(button, label);
    fire(button, 'click');
    await settle();
  };
  const field = label => {
    const input = findAll(root, node => node.getAttribute('aria-label') === label)[0];
    assert.ok(input, label);
    return input;
  };
  await settle();
  await click('Provide liquidity');
  field('Taker receives / maker pays (exact asset ID)').value = makerAsset;
  field('Cumulative maker payout + fee budget (output atoms)').value = '200';
  field('Maximum maker payout per trade (output atoms)').value = '75';
  field('Maximum maker outgoing fees (output atoms)').value = '3';
  field('Market lifetime in hours').value = '1.5';
  return {root, prepared, executed, click, field};
}

test('bounded maker mandate can be reviewed before quoting a price', async t => {
  const ui = await maker(t);
  await ui.click('Review bounded maker mandate');
  assert.equal(ui.prepared.length, 1, 'expected one bounded mandate ready for native review');
  const nonce = ui.prepared[0].params[0].mandate.nonce;
  assert.match(nonce, /^[0-9a-f]{64}$/);
  assert.deepEqual(ui.prepared, [{
    method: 'createswapmandate', wallet: 'test-wallet',
    params: [{mandate: {principal: 'owner:cookie', asset: makerAsset, max_total_atoms: '200',
      max_trade_atoms: '75', max_fee_atoms: '3', expires_at: 1700005400, nonce}}],
  }]);
  assert.deepEqual(ui.executed, []);
  assert.equal(ui.field('Existing maker mandate ID').value, '');
  await ui.click('Continue to native confirmation');
  assert.deepEqual(ui.executed, ['native-review']);
  assert.equal(ui.field('Existing maker mandate ID').value, mandateId);
});

test('mandate review still requires positive canonical payout and fee limits', async t => {
  const ui = await maker(t);
  for (const [label, invalid] of [
    ['Cumulative maker payout + fee budget (output atoms)', ''],
    ['Maximum maker payout per trade (output atoms)', '0'],
    ['Maximum maker outgoing fees (output atoms)', '1e2'],
  ]) {
    const input = ui.field(label);
    const previous = input.value;
    input.value = invalid;
    await ui.click('Review bounded maker mandate');
    assert.match(ui.root.textContent, /exact unsigned integer|out of range/);
    assert.deepEqual(ui.prepared, []);
    input.value = previous;
  }
});

test('maker policy still requires its own price and uses the chosen lifetime', async t => {
  const ui = await maker(t);
  ui.field('Taker sells (exact asset ID)').value = `btx:${'1'.repeat(64)}:0:native`;
  ui.field('Existing maker mandate ID').value = mandateId;
  ui.field('Input denominator').value = '10';
  ui.field('Maximum input atoms').value = '100';
  ui.field('Maximum recipient network fees (output atoms)').value = '2';
  ui.field('Maker refund budget (output atoms)').value = '1';
  ui.field('Maker claim budget (input atoms)').value = '1';
  await ui.click('Review maker policy');
  assert.deepEqual(ui.prepared, []);
  ui.field('Gross output numerator').value = '11';
  await ui.click('Review maker policy');
  assert.equal(ui.prepared.length, 1);
  assert.equal(ui.prepared[0].method, 'setswapmarket');
  assert.equal(ui.prepared[0].params[0].market.numerator, '11');
  assert.equal(ui.prepared[0].params[0].market.expires_at, 1700005400);
  assert.deepEqual(ui.executed, []);
});
