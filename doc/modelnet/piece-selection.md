# Piece selection

This source is **0.34.20**. v0.34.20 is the shipped release. `v0.34.19` is the previous shipped release. Consensus is unchanged. `automatic_spend_atoms` stays `"0"`.

`src/modelnet/piece_picker.cpp` implements:

- rarity with identity / netgroup / endpoint diversity (one host is not
  ten independent sources)
- rarest-first after a short random-first bootstrap window
- endgame duplicate cap (max 2)
- adaptive request window
- SNUBBED vs FAILED
- endangered / currently-unavailable summaries

Fine-grained availability is learned over PQ1 after connect. Routing
records only carry a compact complete/ranges summary.
