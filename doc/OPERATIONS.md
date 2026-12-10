# Operations Runbook (Aurelia node)

Status: **Draft** — for regtest/testnet operation; mainnet launch still
requires the independent audit and genesis decisions in `BAN_KE_HOACH.md`.

## Node configuration (environment)

| Variable | Meaning |
|---|---|
| `AURELIA_NODE_IDENTITY_FILE` | Path of this node's ML-DSA-65 identity key file (auto-created on first start; default `.aurelia-node-identity` in the working directory). Protect it like a wallet file. |
| `AURELIA_PEER_AUTH_MODE` | `tofu` (default; pin peer keys on first use) or `strict` (only pre-pinned keys). The legacy PSK mode was removed; `AURELIA_AUTH_KEY` is ignored. |
| `AURELIA_PEER_TRUST_FILE` | Peer trust pins file (default `<identity>.trust`, one hex public key per line). |
| `AURELIA_SEED_PEERS` | Comma-separated `host:port` seed list for bootstrapping (also persisted into the peer book on successful sync). |
| `AURELIA_RPC_TLS_CERT` / `AURELIA_RPC_TLS_KEY` | RPC TLS certificate chain + key (PEM). Self-signed acceptable for regtest; CA-issued in production. |
| `AURELIA_RPC_ALLOW_PLAIN` | Set to `1` to explicitly allow plaintext RPC (local dev only). Without it and without certs, RPC refuses to start. |
| `AURELIA_RPC_TOKEN` | Optional Bearer token required on every RPC request. |

Storage layout next to the LevelDB directory (`<storage>`):
`<storage>.peers` (peer book), `<identity>.trust` (pinned peer keys).

## Backup and restore

1. Stop the node cleanly (SIGINT; `serve` drains peer threads gracefully).
2. Copy the whole LevelDB storage directory **plus** the identity file,
   its `.trust` file, and the `.peers` file. Copying only the LevelDB
   directory loses peer book/trust/identity but the chain itself restores.
3. Restore = put the copies back, start the same binary. Startup verifies
   the storage format version and replays from snapshot/genesis as needed.

Never copy a LevelDB directory while the node is running without a
filesystem snapshot — use the clean-stop procedure above.

## Upgrade

1. Build the new version (`scripts/make_release.sh <outdir>`), verify
   `sha256sum -c SHA256SUMS.txt` in the output directory.
2. Stop the node, back up (above), replace the binary, start.
3. A newer storage format version is rejected loudly on open (no silent
   corruption); follow the migration notes in `doc/DATABASE.md` if a
   future format version appears.

## Rollback

Keep the previous release directory. Rollback = stop node, restore the
backup taken before upgrade, restart the previous binary. Block storage
written by an equal format version is readable by the previous binary;
if the format version increased, rollback requires the pre-upgrade backup.

## Health checks

- RPC `GET /health` (or `/info`) returns chain id, height, tip, UTXO count.
- Compare height/tip across your nodes; divergence = partition or fork —
  check seed connectivity and peer logs before intervening.

## Incident response checklist

- **Invalid block flood / malicious peers**: peers are scored and dropped;
  check `serve` logs for "peer score exhausted" / handshake failures.
  Persistent offenders: remove their pins/entries is not needed (scores are
  per-connection); block at the network layer if necessary.
- **RPC abuse**: rate limits return HTTP 429; repeat offenders are banned
  for 60s automatically. Rotate `AURELIA_RPC_TOKEN` if it may have leaked.
- **Identity key compromise**: generate a new identity file, distribute the
  new public key to peers' trust files out-of-band (`strict` mode), retire
  the old key everywhere.
- **Database corruption**: stop the node, restore from the last backup; if
  none exists, rejoinder the network with header-first sync from a seed
  peer into a fresh storage directory (chainstate re-validates everything).
- **Consensus bug suspected**: preserve the storage directory and logs
  untouched for analysis, do not delete; coordinate upgrade/rollback per
  `doc/UPGRADE_PROCESS.md`.


## Network selection (F50)

Choose the network explicitly per process: `aurelia --network testnet serve <port> <storage>`,
`--network=<name>`, or env `AURELIA_NETWORK`. Omitting it defaults to
regtest (existing behavior); unknown names are refused before any storage
is touched. Storage directories are stamped with their chain_id: opening
one network's database with another network selected fails with a
`network mismatch` error and leaves data untouched — use a separate
storage path per network. Port `0` for `serve`/`rpc` means the network's
proposed default port. Testnet identity values are proposals pending
owner approval (`docs/PUBLIC_TESTNET_PARAMETERS.md`); no public network
is launched from them yet.
