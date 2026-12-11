# 05 — P2P protocol

Canonical: `doc/NETWORK_SPEC.md`. Framing: magic || version || type ||
length || checksum(SHA3-512-derived u32) || payload (`protocol.cpp:66`
`decode_message`); payload cap 4 MiB (`kMaxNetPayload`), exact-length
enforcement (length-field lies rejected — F57 tests).

Message flow: HELLO (v6/v7: chain_id, version, height, tip, nonce, genesis)
→ AUTH2 (see 06) → header-first sync, compact blocks, inventory relay
(kInv/kGetData, max 10,000 GetData responses per connection since F59),
orphan persistence, gossip peer exchange.

Transport: `TcpConnection::recv_exact` 60s overall deadline (slow-loris
bound), `recv_message` checks length cap BEFORE allocating the payload.
Optional TLS pinning on top of AUTH2 (defense in depth, off by default).

Auditor focus: every decoder's count/length honesty (compact block,
inventory, blocktx req/resp, witness), header-first sync fork handling,
orphan retry loops, peer scoring/ban interaction with pre-AUTH2 failures
(known residual: IP bans can punish shared-IP bystanders — documented).
Do NOT claim absolute Sybil/eclipse resistance; architecture bounds only.
