import {el,button,heading,note,metric,table,jsonView,dialog,humanBytes,toast,field} from '../components/ui.js';
import {buildGraph} from '../core/graph.js';
import {JsonNumber} from '../core/json.js';
import {banDurationSeconds,banSubnet,blockHeights,headerBars,moneyPeers,networkWarnings,sessionSamples,trafficDelta} from '../core/network.js';
import {operationDialog} from './operations.js';
import {attestationStatus} from '../core/attestation.js';

function sessionBytes(text) {
  if (typeof text !== 'string' || !/^(0|[1-9]\d*)$/.test(text)) return '—';
  const amount = Number(text);
  return Number.isSafeInteger(amount) ? humanBytes(amount) : `${text} B`;
}

export function networkView(app) {
  const root = el('div', {class:'page'}, heading('Peer network', 'Atlas is the window onto this node. Money and models move on the same BTX peer network. Counts and peers below are what this node has observed.'));
  const metricsHost = el('div', {class:'metrics'});
  const banHours = el('input', {type:'number', min:1, max:8760, value:24, 'aria-label':'Ban duration in hours'});
  let warningNote = null;
  const sessionHost = el('div');
  const attestationHost = el('div', {class:'surface-stack'});
  const moneyHost = el('div');
  const modelHost = el('div');
  const blocksHost = el('div');
  const mempoolHost = el('div');
  let blockGeneration = 0;
  let shownTip = null;
  let shownTipHash = null;
  let lastChainObservation = null;
  let recentBlocksIncomplete = false;
  root.append(
    el('div', {class:'row'},
      button('Open a BTX link', () => app.openResource()),
      button('Review addnode', () => operationDialog(app, 'addnode')),
      button('Banned peers', () => operationDialog(app, 'listbanned')),
      button('Open the network map', () => app.navigate('atlas'))),
    metricsHost,
    el('section', {class:'panel'}, el('h2', {}, 'MatMul synchronization'), attestationHost,
      el('details', {}, el('summary', {}, 'Diagnose a missing attestation'),
        note('If a trusted mirror stops advancing, compare its tip and signed frontier with its signer. The signer may still be replaying the next block. To investigate a suspected ban, inspect the signer’s logs and ban list; this node cannot report a remote ban.'),
        button('Inspect chain status', () => operationDialog(app, 'getblockchaininfo')))),
    el('section', {class:'panel'}, el('h2', {}, 'This session'), note('Counts since this page first read totals.'), sessionHost),
    el('section', {class:'panel'}, el('h2', {}, 'Money peers'), note('Disconnect and ban open a native review. They do not run from this table.'), field('Ban duration (hours)', banHours), moneyHost),
    el('section', {class:'panel'}, el('h2', {}, 'Model peers'), note('A model peer is another participant this node has observed. It is not permission to train, seed, or spend.'), modelHost),
    el('section', {class:'panel'}, el('h2', {}, 'Recent blocks'), note('Headers from this node, newest first. This is not a second chain.'), blocksHost),
    el('section', {class:'panel'}, el('h2', {}, 'Mempool during this session'), note('Samples start when this page is open. They are not the node’s historical mempool.'), mempoolHost));
  function paint() {
    const sources = app.state.state.sources || {};
    const warning = networkWarnings(sources.getnetworkinfo?.result);
    if (warning) {
      if (!warningNote) {
        warningNote = note(warning, 'warning');
        warningNote.style.whiteSpace = 'pre-line';
        metricsHost.before(warningNote);
      } else {
        warningNote.textContent = warning;
      }
    } else if (warningNote) {
      warningNote.remove();
      warningNote = null;
    }
    const chainObservation = sources.getblockchaininfo;
    const chain = chainObservation?.result || {};
    const attestation = attestationStatus(chain);
    attestationHost.replaceChildren(
      note(attestation.explanation),
      el('div', {class:'metrics'}, ...attestation.metrics.map(item => metric(item.label, item.value))),
      note(attestation.frontierNote),
      ...(attestation.attention ? [note(attestation.attention.detail, 'warning')] : []));
    const network = sources.getnetworkinfo?.result || {};
    const modelnet = sources.getmodelnetworkinfo?.result || {};
    const totals = sources.getnettotals?.result || {};
    if (app.trafficBaseline == null && totals && typeof totals === 'object' && !Array.isArray(totals)) {
      const snapshot = {totalbytesrecv: totals.totalbytesrecv, totalbytessent: totals.totalbytessent};
      if (snapshot.totalbytesrecv != null && snapshot.totalbytessent != null && trafficDelta(snapshot, snapshot)) app.trafficBaseline = snapshot;
    }
    const session = trafficDelta(app.trafficBaseline, totals);
    const info = sources.getmempoolinfo?.result || {};
    const privacy = app.state.state.privacy !== false;
    metricsHost.replaceChildren(
      metric('Chain', chain.chain ?? '—', chain.blocks != null ? `${chain.blocks} blocks` : ''),
      metric('Money peers', network.connections ?? '—', network.networkactive === false ? 'Network inactive' : 'Network active'),
      metric('Model peers', modelnet.native_participation?.authenticated_peers ?? '—', 'Observed by this node'),
      metric('Received', humanBytes(totals.totalbytesrecv), 'Since this node started'),
      metric('Sent', humanBytes(totals.totalbytessent), 'Since this node started'),
      metric('Mempool', info.size ?? '—', humanBytes(info.bytes)));
    sessionHost.replaceChildren(session
      ? el('div', {class:'metrics'},
          metric('Session received', sessionBytes(session.received), 'Since this page first read totals'),
          metric('Session sent', sessionBytes(session.sent), 'Since this page first read totals'))
      : note('The session totals are unavailable.'));
    const peers = moneyPeers(sources.getpeerinfo?.result, {privacy});
    const rows = peers.map((peer, index) => ({index, address: peer.shown, direction: peer.direction, type: peer.type, ping: peer.ping, height: peer.height, version: peer.version}));
    const canToast = typeof toast === 'function';
    const actions = (_value, row) => {
      const endpoint = peers[row.index]?.endpoint || '';
      return el('div', {class:'row'},
        button('Copy', event => {
          event.stopPropagation();
          if (privacy) {
            if (canToast) toast('Address hidden while values are masked', 'warning');
            return;
          }
          if (endpoint) {
            const pending = app.bridge.copy(endpoint);
            if (pending && typeof pending.catch === 'function') pending.catch(error => { if (canToast) toast(error && error.message ? error.message : 'Copy failed', 'danger'); });
          }
        }, '', {disabled: privacy ? !canToast : !endpoint}),
        button('Disconnect', event => { event.stopPropagation(); if (endpoint) operationDialog(app, 'disconnectnode', [endpoint]); }, '', {disabled: !endpoint}),
        button('Ban', event => {
          event.stopPropagation();
          if (!endpoint) return;
          let bantime;
          try {
            bantime = banDurationSeconds(Number(banHours.value));
          } catch (error) {
            if (canToast) toast(error && error.message ? error.message : String(error), 'warning');
            return;
          }
          operationDialog(app, 'setban', [banSubnet(endpoint), 'add', bantime]);
        }, '', {disabled: !endpoint}));
    };
    moneyHost.replaceChildren(table(rows, ['address', 'direction', 'type', 'ping', {key:'height', label:'Start height'}, 'version', {key:'actions', label:'Review', render: actions}], {empty:'No money peers observed.'}));
    const graph = buildGraph(sources, {privacy});
    const models = graph.nodes.filter(node => node.network === 'models').map(node => ({label: node.label, state: node.state, id: node.id}));
    modelHost.replaceChildren(table(models, ['label', 'state'], {onSelect: row => app.focus(row.id), empty:'No model peers observed.'}));
    const observation = sources.getmempoolinfo;
    if (observation && observation !== app.lastMempoolObservation) {
      app.mempoolSamples = sessionSamples(app.mempoolSamples, info, Date.now());
      app.lastMempoolObservation = observation;
    }
    const samples = app.mempoolSamples;
    const peak = Math.max(1, ...samples.map(sample => sample.size));
    mempoolHost.replaceChildren(samples.length ? el('div', {class:'mempool-bars', role:'img', 'aria-label':`${samples.length} mempool samples this session`}, ...samples.map(sample => el('span', {style:`height:${Math.max(4, Math.round(sample.size / peak * 48))}px`, title:`${sample.size} transactions`}))) : note('No mempool sample yet.'));
    const tip = chain.blocks;
    const tipHash = chain.bestblockhash;
    const tipChanged = tip !== shownTip || tipHash !== shownTipHash;
    const newObservation = chainObservation !== lastChainObservation;
    lastChainObservation = chainObservation;
    if (tipChanged || (newObservation && recentBlocksIncomplete)) {
      shownTip = tip;
      shownTipHash = tipHash;
      recentBlocksIncomplete = false;
      loadBlocks(tip, tipChanged);
    }
  }
  async function loadBlocks(tip, tipChanged) {
    const generation = ++blockGeneration;
    const heights = blockHeights(tip, 8);
    if (!heights.length) { blocksHost.replaceChildren(note('Block height is not available from this node.')); return; }
    if (tipChanged) blocksHost.replaceChildren(note('Reading recent block headers from this node.'));
    const rows = [];
    let incomplete = false;
    for (const height of heights) {
      if (generation !== blockGeneration) return;
      try {
        const hash = await app.bridge.read('getblockhash', [new JsonNumber(height)]);
        if (generation !== blockGeneration) return;
        const id = typeof hash.result === 'string' ? hash.result : '';
        const reply = id ? await app.bridge.read('getblockheader', [id]) : null;
        if (generation !== blockGeneration) return;
        const header = reply?.result;
        if (!id || !header) incomplete = true;
        rows.push({height, time: header?.time ?? '', transactions: header?.nTx ?? '', hash: header?.hash || id});
      } catch (error) {
        if (generation !== blockGeneration) return;
        incomplete = true;
        rows.push({height, time:'', transactions:'', hash: error.message || 'Unreadable'});
      }
    }
    if (generation !== blockGeneration) return;
    recentBlocksIncomplete = incomplete;
    if (!rows.some(row => row.hash)) { blocksHost.replaceChildren(note('This node did not return recent block hashes.')); return; }
    const bars = headerBars(rows);
    const peak = bars.reduce((max, bar) => Math.max(max, bar.transactions), 1);
    blocksHost.replaceChildren(
      table(rows, ['height', 'time', 'transactions', 'hash'], {onSelect: row => dialog(`Block ${row.height}`, jsonView(row, {open:true})), empty:'No blocks returned.'}),
      note('Transaction counts from the headers just read.'),
      el('div', {class:'mempool-bars', role:'img', 'aria-label':'Transaction counts from the headers just read'}, ...bars.map(bar => el('span', {style:`height:${Math.max(4, Math.round(bar.transactions / peak * 48))}px`, title:`${bar.transactions}`}))),
    );
  }
  const unsubscribe = app.state.subscribe(paint);
  app.cleanup = () => { blockGeneration++; unsubscribe(); };
  paint();
  return root;
}
