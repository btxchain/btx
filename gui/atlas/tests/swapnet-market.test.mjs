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
