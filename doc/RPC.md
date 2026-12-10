# RPC

Status: **MVP observer RPC (TLS/auth/rate-limit) implemented / not production**

## Implemented endpoints (`rpc <port> [storage]`)

- `GET /` or `/info` or `/health`: chain_id, height, tip, utxos, issued, mempool, timestamp, target.
- `GET /blockcount`: current height.
- `GET /mempool`: mempool count.
- `GET /block`: tip header summary.
- `GET /block/<hash_hex>`: tip or any stored block summary by hash.
- `GET /blockhex/<hash_hex>`: raw serialized block hex for a stored block.
- `GET /height/<n>`: block summary by append-order height (MVP linear-chain assumption).
- `GET /tx/<txid_hex>`: transaction summary found by scanning stored blocks.
- `GET /txhex/<txid_hex>`: raw serialized transaction hex for a stored tx.
- `GET /explorer`: minimal HTML page with chain height/tip/UTXO/issued/mempool.

The server is observer-only: no wallet, signing, or chain-mutation methods.
Responses are `application/json`; unknown paths return 404.

## Transport security

- TLS is the default transport. Set `AURELIA_RPC_TLS_CERT` and
  `AURELIA_RPC_TLS_KEY` (PEM certificate chain + key) to serve HTTPS
  (TLS 1.2+, OpenSSL). For regtest/dev a self-signed certificate is
  acceptable, e.g.:

  ```
  openssl req -x509 -newkey rsa:2048 -keyout key.pem -out cert.pem -days 365 -nodes -subj "/CN=localhost"
  ```

  In production point the same variables at a real CA-issued chain — no
  code change needed. Plain HTTP probes to a TLS port fail the handshake
  and are dropped without affecting other clients.
- Plaintext is refused by default: without certificates the server exits
  unless `AURELIA_RPC_ALLOW_PLAIN=1` is set explicitly (local dev/regtest
  only; never in production).
- Optional bearer-token auth: `AURELIA_RPC_TOKEN` requires
  `Authorization: Bearer <token>` on every request (constant-time compare;
  HTTP 401 otherwise). Recommended in addition to TLS, not instead of it.
- Per-endpoint rate limits (token buckets per peer IP): light endpoints
  (`/`, `/info`, `/health`, `/blockcount`, `/mempool`) burst 300/refill
  50/s; heavy storage-scanning endpoints (`/tx*`, `/block*`, `/height/*`)
  and `/explorer` burst 60/refill 5/s; anything else burst 120/refill 20/s.
  Excess requests get HTTP 429. 50+ violations within 5 minutes ban the IP
  for 60 seconds (HTTP 429 `ip temporarily banned`). At most 64 handlers
  run concurrently (excess gets HTTP 503).

## Still required

- Full block/tx retrieval by hash/height (needs block index in storage).
- Wallet RPC only after encrypted wallet storage exists.
- No private-key export over RPC.
