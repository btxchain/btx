import test from 'node:test';
import assert from 'node:assert/strict';
import {atomString,parseInvitation,offerRows,prepareReviewed,INVITE_PREFIX} from '../web/core/swapnet-market.js';
import {swapnetWorkspace} from '../web/views/swapnet-workspace.js';
import {buttonNamed, fakeApp, findAll, fire, installDom, settle} from './dom-stub.mjs';
test('asset atoms retain full precision and reject noncanonical numbers',()=>{
 assert.equal(atomString('9007199254740993'),'9007199254740993');
 for(const x of [1,'1.0','01','-1','1e8',' 1',''])assert.throws(()=>atomString(x));
 assert.throws(()=>atomString('0',{positive:true}));
});
test('opening an invitation is inert and bounded',()=>{
 const parsed=parseInvitation(INVITE_PREFIX+'abc_DEF-123');
 assert.equal(parsed.spendingAuthority,false);assert.equal(parsed.connectionStarted,false);
 assert.throws(()=>parseInvitation('https://example.com'));assert.throws(()=>parseInvitation(INVITE_PREFIX+'A'.repeat(32768)));
});
test('firm and indicative prices are not mislabeled as guaranteed balances',()=>{
 const record={body:{provider:'key',offer_id:'a'.repeat(64),sequence:1,expires_at:200,kind:'firm',sell_asset:'a',buy_asset:'b',withdrawn:false,
 tiers:[{sell_atoms:'1',buy_atoms:'9007199254740999',maker_fee_atoms:'1',max_receive_network_fee_atoms:'2',slots:1}]}};
 const rows=offerRows({offers:[record]},100);assert.equal(rows[0].minimumReceiveAtoms,'9007199254740996');assert.match(rows[0].assurance,/on-chain/);
 assert.equal(offerRows({offers:[record]},201).length,0);
});
test('native preparation sends one request object and does not execute',async()=>{
 const calls=[];const bridge={mode:'native',prepare:async(...args)=>{calls.push(args);return {id:'review'};},execute:()=>{throw Error('must not execute');}};
 await prepareReviewed(bridge,'connectswapinvite',{uri:'inert'},'wallet');
 assert.deepEqual(calls,[['connectswapinvite',[{uri:'inert'}],'wallet']]);
 await assert.rejects(()=>prepareReviewed({mode:'demo'},'confirmswap',{}));
});

test('requester-bound quotes distinguish a provider refusal from waiting for a reply', async () => {
  installDom();
  const app = fakeApp();
  const requestId = 'ab'.repeat(32);
  const quote = {id: 'cd'.repeat(32), provider: 'maker', minimum_receive_atoms: '12'};
  const declined = {code: 'BUDGET_LIMIT', message: 'Available amount < requested amount'};
  let response;
  const requests = [];
  app.bridge.read = async (method, params) => {
    if (method === 'listwallets') return [];
    if (method === 'getswapquotes') {
      requests.push(params);
      return response;
    }
    return {};
  };
  const root = swapnetWorkspace(app);
  await settle();
  fire(buttonNamed(root, 'Quotes'), 'click');
  const [request] = findAll(root, n => n.getAttribute('aria-label') === 'Request identifier');
  request.value = requestId;
  const refresh = buttonNamed(root, 'Refresh quotes');

  for (const result of [{quotes: []}, {quotes: [], declined}, {quotes: [quote]}, {quotes: [quote], declined}]) {
    response = result;
    fire(refresh, 'click');
    await settle();
    assert.deepEqual(requests.at(-1), [{request_id: requestId}]);
    assert.equal(root.textContent.includes('No live executable quote yet'), !result.quotes.length && !result.declined);
    assert.equal(Boolean(buttonNamed(root, 'Preview this exact trade')), result.quotes.length > 0);
    const refuseDetails = findAll(root, n => n.tagName === 'DETAILS' && n.textContent.includes('Signed provider refusal'));
    assert.equal(refuseDetails.length, result.declined ? 1 : 0);
    if (result.declined) {
      const [source] = findAll(refuseDetails[0], n => n.tagName === 'PRE');
      assert.deepEqual(JSON.parse(source.textContent), declined);
      assert.equal(source.children.length, 0);
    }
  }
  assert.equal(requests.length, 4);
  assert.deepEqual(app.prepared, []);
});

test('offerRows isolates malformed offers, invalid expiries, bad tiers, and negative net receive', () => {
  const validTier = {
    sell_atoms: '100',
    buy_atoms: '250',
    maker_fee_atoms: '10',
    max_receive_network_fee_atoms: '5',
    slots: 2,
  };
  const validBody = {
    provider: 'maker-good',
    offer_id: '1'.repeat(64),
    sequence: 1,
    expires_at: 500,
    kind: 'firm',
    sell_asset: 'btx',
    buy_asset: 'btc',
    withdrawn: false,
    tiers: [
      null,
      {sell_atoms: 'bad', buy_atoms: '100', maker_fee_atoms: '0', max_receive_network_fee_atoms: '0', slots: 1},
      {sell_atoms: '100', buy_atoms: '10', maker_fee_atoms: '8', max_receive_network_fee_atoms: '5', slots: 1},
      validTier,
    ],
  };
  const result = {
    offers: [
      null,
      {},
      {body: null},
      {body: {...validBody, offer_id: '2'.repeat(64), expires_at: '500abc'}},
      {body: {...validBody, offer_id: '3'.repeat(64), expires_at: 9_000_000_000_000}},
      {body: {...validBody, offer_id: '4'.repeat(64), expires_at: -9_000_000_000_000}},
      {body: {...validBody, offer_id: '5'.repeat(64), expires_at: Number.NaN}},
      {body: {...validBody, offer_id: '6'.repeat(64), tiers: 'not-an-array'}},
      {body: validBody},
    ],
  };
  const rows = offerRows(result, 100);
  assert.equal(rows.length, 1);
  assert.equal(rows[0].provider, 'maker-good');
  assert.equal(rows[0].tier, 3);
  assert.equal(rows[0].minimumReceiveAtoms, '235');
  assert.equal(rows[0].expiresAt, 500);
  assert.deepEqual(offerRows({offers: 'bad'}, 100), []);
  const nativeRows = offerRows({offers: [{body: {...validBody, expires_at: '500'}}]}, 100);
  assert.equal(nativeRows.length, 1);
  assert.equal(nativeRows[0].expiresAt, 500);
});

test('SwapNet Markets renders valid offers even when catalog includes malformed offers or tiers', async () => {
  installDom();
  const app = fakeApp();
  const future = Math.floor(Date.now() / 1000) + 3600;
  app.bridge.epoch = 1;
  app.bridge.cancel = async () => {};
  app.bridge.read = async (method) => {
    if (method === 'listwallets') return [];
    if (method === 'listswappublicoffers') {
      return {
        offers: [
          null,
          {body: {provider: 'bad-expiry', offer_id: 'a'.repeat(64), sequence: 1, expires_at: 9_000_000_000_000, kind: 'firm', sell_asset: 'btx', buy_asset: 'btc', withdrawn: false, tiers: [{sell_atoms: '10', buy_atoms: '20', maker_fee_atoms: '0', max_receive_network_fee_atoms: '0', slots: 1}]}},
          {body: {provider: 'bad-tiers', offer_id: 'b'.repeat(64), sequence: 1, expires_at: future, kind: 'firm', sell_asset: 'btx', buy_asset: 'btc', withdrawn: false, tiers: null}},
          {body: {provider: 'good-maker', offer_id: 'c'.repeat(64), sequence: 1, expires_at: future, kind: 'indicative', sell_asset: 'btx', buy_asset: 'btc', withdrawn: false, tiers: [{sell_atoms: 'not-atoms', buy_atoms: '20', maker_fee_atoms: '0', max_receive_network_fee_atoms: '0', slots: 1}, {sell_atoms: '50', buy_atoms: '90', maker_fee_atoms: '5', max_receive_network_fee_atoms: '5', slots: 1}]}},
        ],
      };
    }
    return {};
  };
  const root = swapnetWorkspace(app);
  await settle();
  await settle();
  assert.ok(root.textContent.includes('Provider: good-maker'));
  assert.ok(root.textContent.includes('Minimum receive under the advertised fee caps: 80 atoms.'));
  assert.ok(!root.textContent.includes('Provider: bad-expiry'));
  assert.ok(!root.textContent.includes('Provider: bad-tiers'));
  assert.ok(!root.textContent.includes('Invalid time value'));
});

test('SwapNet Markets renders a native offer whose expires_at arrived as a decimal string', async () => {
  installDom();
  const app = fakeApp();
  const future = String(Math.floor(Date.now() / 1000) + 3600);
  app.bridge.epoch = 1;
  app.bridge.cancel = async () => {};
  app.bridge.read = async (method) => {
    if (method === 'listwallets') return [];
    if (method === 'listswappublicoffers') {
      return {offers: [{body: {provider: 'native-maker', offer_id: 'd'.repeat(64), sequence: '1', expires_at: future, kind: 'firm', sell_asset: 'btx', buy_asset: 'btc', withdrawn: false, tiers: [{sell_atoms: '50', buy_atoms: '90', maker_fee_atoms: '5', max_receive_network_fee_atoms: '5', slots: '1'}]}}]};
    }
    return {};
  };
  const root = swapnetWorkspace(app);
  await settle();
  await settle();
  assert.ok(root.textContent.includes('Provider: native-maker'));
  assert.ok(root.textContent.includes('Minimum receive under the advertised fee caps: 80 atoms.'));
  assert.ok(!root.textContent.includes('No live public offers are known'));
});

test('SwapNet workspace keeps valid quotes, swaps, and invitation endpoints beside malformed list entries', async () => {
  installDom();
  const app = fakeApp();
  app.bridge.epoch = 1;
  app.bridge.cancel = async () => {};
  app.bridge.read = async (method) => {
    if (method === 'listwallets') return [];
    if (method === 'listswappublicoffers') return {offers: {bad: true}};
    if (method === 'getswapquotes') {
      return {quotes: [null, {id: 'cd'.repeat(32), provider: 'good-quote', minimum_receive_atoms: '12'}]};
    }
    if (method === 'listswaps') {
      return {swaps: [null, {swap_id: 'sample-swap', stage: 'funded'}]};
    }
    if (method === 'inspectswapinvite') {
      return {endpoints: [null, {endpoint: 'peer.example:1'}, {endpoint:7}]};
    }
    return {};
  };
  const root = swapnetWorkspace(app);
  await settle();
  await settle();
  assert.ok(!root.textContent.includes('is not iterable'));
  assert.ok(root.textContent.includes('No live public offers are known'));

  fire(buttonNamed(root, 'Quotes'), 'click');
  const request = findAll(root, n => n.getAttribute('aria-label') === 'Request identifier')[0];
  request.value = 'ab'.repeat(32);
  fire(buttonNamed(root, 'Refresh quotes'), 'click');
  await settle();
  assert.ok(root.textContent.includes('Provider: good-quote'));
  assert.ok(root.textContent.includes('Net floor: 12 output atoms'));

  fire(buttonNamed(root, 'Swaps & recovery'), 'click');
  await settle();
  assert.ok(root.textContent.includes('funded · sample-swap'));

  fire(buttonNamed(root, 'Peer invitations'), 'click');
  const invitation = findAll(root, n => n.getAttribute('aria-label') === 'Signed SwapNet invitation')[0];
  invitation.value = 'btx://swapnet/v1/abc_DEF-123';
  fire(buttonNamed(root, 'Verify invitation without connecting'), 'click');
  await settle();
  const options = findAll(root, n => n.tagName === 'OPTION' && n.textContent === 'peer.example:1');
  assert.equal(options.length, 1);
  assert.equal(options[0].value, '1');
});
