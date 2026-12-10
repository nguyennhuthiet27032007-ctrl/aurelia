# Blockchain Reference Notes

Status: **Draft**

## Bitcoin Core

Take away: UTXO model, mature validation pipeline, chainwork reorg, checkpoints as
policy not consensus, mempool/policy separation, and long-term operability.

Do not copy: legacy script complexity, fee market assumptions, or Bitcoin's
specific PoW/signature choices without review.

## Litecoin

Take away: parameter changes can be socially significant; difficulty and emission
must be modeled under different hashrate regimes.

## Monero

Take away: privacy adds verification and audit complexity. Aurelia should not
ship privacy features before base consensus correctness is proven.

## Post-quantum chains

Take away: signature size affects block capacity and IBD cost; algorithm registry
and migration paths matter more than any single scheme.
