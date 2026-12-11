# Monitoring checklist (seed/full node)

Poll every 30-60s (require the RPC bearer token when configured):

- `GET /info` — chain_id/network/genesis stable, height advancing,
  mempool not stuck at 0 for long stretches on a producing network.
- `GET /relaystats` — compact_success vs compact_fallbacks ratio;
  a sustained fallback spike means mempool divergence or a bad peer.
- `GET /mmrroot` — utxo_root/spent_root changing with height;
  `spent_complete=false` after a prune is expected, flipping unexpectedly
  on a non-pruned node is not.

Alert thresholds to tune per deployment:

- Height lag vs peer median height > 10 blocks for > 5 minutes.
- `compact_fallbacks` > 50% of attempts over 1 hour.
- Disk free < 20% (LevelDB + snapshots + .mmr/.smt growth).
- `spent_complete` changes true -> false without a prune event.

Backups (see operator guide section 6): stop node cleanly, copy storage
dir plus `.peers`, `.mmr`, `.smt`, `.snapshot`, identity and trust files.
Verify a restore quarterly by opening the copy on a scratch node and
comparing `utxodigest` + manifest verification.
