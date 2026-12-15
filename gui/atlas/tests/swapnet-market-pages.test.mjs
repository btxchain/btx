import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {buttonNamed, findAll, fire, installDom, settle} from './dom-stub.mjs';
import {swapnetWorkspace} from '../web/views/swapnet-workspace.js';

const NOW = 2_000_000_000;
function offer(number, sell) {
  return {body: {
    provider: 'sample maker', offer_id: String(number).padStart(64, '0'),
    sequence: number, kind: 'indicative', expires_at: NOW + 120,
    sell_asset: 'sample BTX', buy_asset: 'sample BTC',
    tiers: [{sell_atoms: sell, buy_atoms: '600', maker_fee_atoms: '1',
      max_receive_network_fee_atoms: '2', slots: 1}],
  }};
}
const fixture = process.env.BTX_ATLAS_MARKET_PAGES
  ? JSON.parse(readFileSync(process.env.BTX_ATLAS_MARKET_PAGES, 'utf8'))
  : {now: NOW, first: {offers: [offer(1, '100')], next_cursor: 'next-page'},
      second: {offers: [offer(2, '200')], next_cursor: null}};
const firstCount = fixture.first.offers.length;

function mount(t, pageRead) {
  installDom();
  t.mock.method(Date, 'now', () => fixture.now * 1000);
  const requested = [];
  const status = {listwallets: [], getswapnetworkinfo: {}, getswapreadiness: {},
    getswapmode: {mode: 'observe', discovery_enabled: true}, getswapauthinfo: {}};
  const bridge = {
    epoch: 7,
    async read(method, params) {
      if (method === 'listswappublicoffers') {
        assert.equal(params[0].limit, 64);
        requested.push(params[0].after);
        return {result: await pageRead(params[0].after)};
      }
      assert.ok(Object.hasOwn(status, method), method);
      return {result: status[method]};
    },
    prepare: () => assert.fail('Browsing must not prepare an operation'),
    execute: () => assert.fail('Browsing must not execute an operation'),
  };
  const root = swapnetWorkspace({bridge});
  t.after(() => root.dispose());
  return {
    root, requested,
    offerRows: () => findAll(root, node => node.tagName === 'BUTTON'
      && node.textContent === 'Request exact signed quote'),
    async click(name) {
      const button = buttonNamed(root, name);
      assert.ok(button, name);
      fire(button, 'click');
      await settle();
    },
  };
}

test('a second-page failure retains valid offers and labels partial coverage', async t => {
  let fail = true;
  const ui = mount(t, after => {
    if (!after) return fixture.first;
    if (fail) throw Error('Catalog page timed out');
    return fixture.second;
  });
  await settle();
  assert.deepEqual(ui.requested, ['', fixture.first.next_cursor]);
  assert.equal(ui.offerRows().length, firstCount);
  assert.match(ui.root.textContent, /Indicative · 100 input atoms/);
  assert.match(ui.root.textContent, /partial/i);
  assert.match(ui.root.textContent, /Catalog page timed out/);
  assert.doesNotMatch(ui.root.textContent, /No live public offers are known/);

  fail = false;
  await ui.click('Refresh');
  assert.equal(ui.offerRows().length, firstCount + fixture.second.offers.length);
  assert.match(ui.root.textContent, /Indicative · 200 input atoms/);
  assert.doesNotMatch(ui.root.textContent, /Catalog page timed out|Public offers are partial/);
});

test('a healthy catalog follows the next cursor and renders both pages', async t => {
  const ui = mount(t, after => after ? fixture.second : fixture.first);
  await settle();
  assert.deepEqual(ui.requested, ['', fixture.first.next_cursor]);
  assert.equal(ui.offerRows().length, firstCount + fixture.second.offers.length);
  assert.match(ui.root.textContent, /Indicative · 200 input atoms/);
});

test('a failed first page does not become an empty-market assertion', async t => {
  const ui = mount(t, () => { throw Error('Catalog unavailable'); });
  await settle();
  assert.equal(ui.offerRows().length, 0);
  assert.match(ui.root.textContent, /Catalog unavailable/);
  assert.doesNotMatch(ui.root.textContent, /No live public offers are known/);
});

test('a failed catalog read with no error detail still reports a partial result', async t => {
  const ui = mount(t, after => after ? Promise.reject() : fixture.first);
  await settle();
  assert.equal(ui.offerRows().length, firstCount);
  assert.match(ui.root.textContent, /Public offers are partial.*Catalog read failed/);
});

test('a successfully empty catalog retains its ordinary empty state', async t => {
  const ui = mount(t, () => ({offers: [], next_cursor: null}));
  await settle();
  assert.equal(ui.offerRows().length, 0);
  assert.match(ui.root.textContent, /No live public offers are known/);
});

test('an old page error cannot populate another panel', async t => {
  let reject;
  const pending = new Promise((_resolve, fail) => { reject = fail; });
  const ui = mount(t, after => after ? pending : fixture.first);
  await settle();
  assert.deepEqual(ui.requested, ['', fixture.first.next_cursor]);
  await ui.click('Verifier setup');
  reject(Error('Obsolete page failure'));
  await settle();
  assert.match(ui.root.textContent, /Independent verification setup/);
  assert.equal(ui.offerRows().length, 0);
  assert.doesNotMatch(ui.root.textContent, /Obsolete page failure/);
});
