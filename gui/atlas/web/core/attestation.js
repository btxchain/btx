// These are observations from getblockchaininfo, never a remote signer's state.
const MODES = new Set(['consensus', 'trusted', 'relay', 'economic', 'spv']);

function record(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function height(value, allowUnknown = false) {
  const text = typeof value === 'number' && Number.isSafeInteger(value)
    ? String(value) : typeof value === 'string' ? value : '';
  if (allowUnknown && text === '-1') return '-1';
  if (!/^(0|[1-9]\d{0,9})$/.test(text) || Number(text) > 2147483647) return null;
  return text;
}

export function attestationAttention(info) {
  if (!record(info)) return null;
  if (info.is_stale === true || info.competing_heavier_header === true) {
    return {
      title: 'Chain tip needs attention',
      detail: 'This node reports a stale tip or a competing heavier header chain. Do not credit deposits from its confirmations until the node reports is_stale=false.',
    };
  }
  const frontier = info.matmul_signed_frontier;
  if (record(frontier) && height(frontier.height) !== null && frontier.on_active_chain === false) {
    return {
      title: 'Attestation frontier needs attention',
      detail: 'The stored signer quorum is not on this node’s active chain. Compare the frontier hash with the signer; the block may still need to be fetched or connected.',
    };
  }
  return null;
}

export function attestationStatus(info) {
  const chain = record(info) ? info : {};
  const mode = MODES.has(chain.matmulvalidationmode) ? chain.matmulvalidationmode : null;
  const frontier = record(chain.matmul_signed_frontier) ? chain.matmul_signed_frontier : null;
  const frontierHeight = height(frontier?.height, true);
  const ancestorHeight = height(frontier?.on_chain_attested_height, true);
  let explanation = 'Validation mode is unavailable from this node.';
  if (mode === 'consensus') explanation = 'Local ExactReplay is the MatMul validity check. Stored attestations do not replace it.';
  if (mode === 'trusted') explanation = 'MatMul authority comes from the operator-configured signer quorum. This mirror does not independently ExactReplay those blocks.';
  if (mode === 'relay') explanation = 'This node introduces peers. It is not a chain-tip oracle and does not request or serve MatMul attestations.';
  if (mode === 'economic' || mode === 'spv') explanation = 'This mode skips MatMul authority and is not permitted on mainnet.';
  const metrics = [
    {label: 'Validation mode', value: mode ?? 'Unavailable'},
    {label: 'Connected height', value: height(chain.blocks) ?? 'Unavailable'},
    {label: 'Known header height', value: height(chain.headers) ?? 'Unavailable'},
    {label: 'Headers ahead', value: height(chain.behind_best_header) ?? 'Unavailable'},
  ];
  if (frontier) {
    metrics.push(
      {label: 'Stored quorum height', value: frontierHeight === '-1' ? 'None observed' : frontierHeight ?? 'Unavailable'},
      {label: 'Attested ancestor height', value: ancestorHeight === '-1' ? 'None observed' : ancestorHeight ?? 'Unavailable'},
      {label: 'Frontier distance', value: height(frontier.blocks_behind) ?? 'Unavailable'},
    );
  }
  return {
    metrics,
    explanation,
    attention: attestationAttention(chain),
    frontierNote: frontier
      ? 'Stored quorum reflects this node’s configured keys and observations. It is not proof of current signer availability or of independent replay.'
      : 'No signed-frontier observation was returned. This does not establish whether a remote signer is online, replaying a block, or banning this peer.',
  };
}
