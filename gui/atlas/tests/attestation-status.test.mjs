import assert from 'node:assert/strict';
import {test} from 'node:test';
import {attestationAttention, attestationStatus} from '../web/core/attestation.js';
import {syncBanner} from '../web/core/qt-gaps.js';
import {Store} from '../web/core/store.js';
import {networkView} from '../web/views/network.js';
import {findAll, installDom, settle} from './dom-stub.mjs';

test('100 percent estimated verification never hides a native stale-tip warning', () => {
  const banner = syncBanner({verificationprogress: 1, initialblockdownload: false, is_stale: true});
  assert.equal(banner.visible, true);
  assert.equal(banner.title, 'Chain tip needs attention');
  assert.match(banner.detail, /Do not credit deposits/);
  assert.match(banner.detail, /is_stale=false/);
  assert.equal(syncBanner({verificationprogress: '1', competing_heavier_header: true}).visible, true);
});

test('stored quorum outside active chain stays visible without asserting a ban or invalidity', () => {
  const info = {verificationprogress: 1, matmul_signed_frontier: {height: '299683', on_active_chain: false}};
  const banner = syncBanner(info);
  assert.equal(banner.visible, true);
  assert.equal(banner.title, 'Attestation frontier needs attention');
  assert.match(banner.detail, /may still need to be fetched or connected/);
  assert.doesNotMatch(banner.detail, /banned|invalid|corrupt|passed|qualified/i);
  assert.equal(attestationAttention({...info, is_stale: true}).title, 'Chain tip needs attention');
});

test('missing, malformed and absent quorum observations do not become healthy or stalled claims', () => {
  for (const height of [-1, '-1', '-2', '01', '', null, {}, '2147483648', '1e3', 1.5]) {
    assert.equal(attestationAttention({matmul_signed_frontier: {height, on_active_chain: false}}), null);
  }
  assert.equal(attestationAttention({matmul_signed_frontier: {height: 0, on_active_chain: 'false'}}), null);
  assert.equal(attestationAttention({is_stale: 'true'}), null);
  for (const info of [null, undefined, [], {}, {matmulvalidationmode: 'invented'}]) {
    const status = attestationStatus(info);
    assert.equal(status.metrics[0].value, 'Unavailable');
    assert.match(status.frontierNote, /does not establish/);
    assert.equal(status.attention, null);
  }
});

test('validation tiers remain distinct and frontier fields stay exact or unavailable', () => {
  const common = {blocks: '299680', headers: 299683, behind_best_header: '3', matmul_signed_frontier: {height: 299683, on_active_chain: true, on_chain_attested_height: -1, blocks_behind: '299684'}};
  const mirror = attestationStatus({...common, matmulvalidationmode: 'trusted'});
  assert.match(mirror.explanation, /does not independently ExactReplay/);
  assert.equal(mirror.metrics.find(item => item.label === 'Stored quorum height').value, '299683');
  assert.equal(mirror.metrics.find(item => item.label === 'Attested ancestor height').value, 'None observed');
  assert.equal(mirror.metrics.find(item => item.label === 'Frontier distance').value, '299684');
  assert.match(attestationStatus({matmulvalidationmode: 'consensus'}).explanation, /do not replace/);
  assert.match(attestationStatus({matmulvalidationmode: 'relay'}).explanation, /not a chain-tip oracle/);
  for (const mode of ['economic', 'spv']) assert.match(attestationStatus({matmulvalidationmode: mode}).explanation, /not permitted on mainnet/);
  assert.equal(attestationStatus({blocks: '9007199254740993'}).metrics[1].value, 'Unavailable');
});

test('warning arrays contain only actual strings and preserve the individual warning text', () => {
  const banner = syncBanner({verificationprogress: 1, warnings: ['first', null, {}, ' second ']});
  assert.equal(banner.visible, true);
  assert.match(banner.detail, /first\nsecond/);
  assert.doesNotMatch(banner.detail, /object Object|null/);
  assert.equal(syncBanner({verificationprogress: 1, warnings: [null, {}, 5]}).visible, false);
});

test('network diagnostics update from observations and never write or infer remote state', async () => {
  const doc = installDom();
  const create = doc.createElement;
  doc.createElement = tag => {
    const node = create(tag);
    node.querySelectorAll = selector => findAll(node, child => child.tagName === selector.toUpperCase());
    return node;
  };
  const calls = [];
  const app = {
    state: new Store({sources: {getblockchaininfo: {result: {matmulvalidationmode: 'trusted'}}}}),
    mempoolSamples: [],
    bridge: {read: async (...args) => { calls.push(args); throw Error('Unexpected RPC'); }},
  };
  const view = networkView(app);
  const panel = findAll(view, node => node.tagName === 'SECTION' && node.children[0]?.textContent === 'MatMul synchronization')[0];
  assert.ok(panel);
  assert.match(panel.textContent, /does not independently ExactReplay/);
  assert.match(panel.textContent, /cannot report a remote ban/);
  assert.match(panel.textContent, /Unavailable/);
  app.state.update({sources: {getblockchaininfo: {result: {matmulvalidationmode: 'consensus', verificationprogress: 1, is_stale: true}}}});
  await settle();
  assert.match(panel.textContent, /Local ExactReplay/);
  assert.match(panel.textContent, /Do not credit deposits/);
  assert.doesNotMatch(panel.textContent, /does not independently ExactReplay/);
  assert.deepEqual(calls, []);
  app.cleanup();
});
