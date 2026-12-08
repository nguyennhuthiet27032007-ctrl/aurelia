"use strict";
// AURELIA chain viewer core (pure JS, runs entirely in the browser).
// Replays an aurelia_chain.txt store file EXACTLY like the C++ node does:
//   - per block: reward schedule, 5% treasury split, largest-remainder share split
//   - embedded txs: nonce order, Ed25519 signature, balance sufficiency
//   - hash chain: recomputes every block hash from its preimage
// Any mismatch is reported in `errors` and the replay STOPS (fail-closed,
// same rule as the node's load_chain). Balances are BigInt micro-AER.
// NO network calls. The file is read locally by the user (drag & drop / picker).
import { sha256 } from "./sha256.js";
import { ed25519Verify, addressFromPk, hexToBytes } from "./wallet.js";

const MICRO = 100000000n;
const EMISSION_EPOCH_BLOCKS = 50000000n;
const INITIAL_REWARD = 100n * MICRO;
const GENESIS_HASH = "4721eea0b68c1de37cb320cc0327debe6fb10730c6c1f85babd0d13247462cbb";
const TREASURY = "__treasury__";
const MAX_LINES = 2000000; // sanity bound for a browser tab

function rewardAt(height) {
  if (height === 0n) return 0n;
  const epoch = height / EMISSION_EPOCH_BLOCKS;
  if (epoch >= 62n) return 0n;
  return INITIAL_REWARD >> epoch;
}
function splitReward(reward) {
  const treasury = (reward * 500n) / 10000n;
  return { miner: reward - treasury, treasury };
}
// Largest-remainder pro-rata split. NOTE: the C++ node computes remainders in
// double precision; bit-exact parity there is NOT guaranteed for huge values.
// For values in this system (reward <= 1e10 micro, shares small) the double
// path is exact (products < 2^53), and JS Number follows the same IEEE-754
// rounding, so results match. The interop test pins this against the node.
function splitByShares(total, shares) {
  const tot = shares.reduce((a, s) => a + s, 0n);
  if (tot === 0n) return shares.map(() => 0n);
  const n = shares.length;
  const out = new Array(n).fill(0n);
  const rem = new Array(n).fill(0);
  let assigned = 0n;
  for (let i = 0; i < n; i++) {
    const exact = Number(total) * Number(shares[i]) / Number(tot);
    out[i] = BigInt(Math.floor(exact));
    rem[i] = exact - Math.floor(exact);
    assigned += out[i];
  }
  const order = [...Array(n).keys()].sort((a, b) => {
    if (rem[b] !== rem[a]) return rem[b] - rem[a];
    return a - b; // stable tie-break: C++ selection sort is stable for equal remainders
  });
  let leftover = total - assigned;
  for (let k = 0; leftover > 0n; k++, leftover--) out[order[k % n]] += 1n;
  return out;
}
function parseBigIntStrict(s) {
  if (!/^-?\d+$/.test(s)) return null;
  try { return BigInt(s); } catch { return null; }
}
function parseU64Strict(s) {
  if (!/^\d+$/.test(s)) return null;
  try { return BigInt(s); } catch { return null; }
}
const hexToStr = (bytes) => [...bytes].map(b => b.toString(16).padStart(2, "0")).join("");
function sha256Hex(text) {
  return hexToStr(sha256(new TextEncoder().encode(text)));
}
function blockPreimageHash(f, txsCsv) {
  // f: raw 13 fields. Node preimage: prev|height|miner|nonce|shares|timestamp|
  // then txs joined by ';' (empty string when none) -> trailing '|' always present.
  const pre = `${f[1]}|${f[0]}|${f[3]}|${f[4]}|${f[5]}|${f[11]}|${txsCsv}`;
  return sha256Hex(pre);
}
function builtinVerifyTx(tx, balances, nonces) {
  // Mirror of C++ validate_tx.
  if (tx.amount <= 0n) return "tx amount<=0";
  if (tx.fee < 0n) return "tx fee<0";
  const expect = nonces.get(tx.from) ?? 0n;
  if (tx.nonce !== expect) return "tx nonce mismatch (replay/gap)";
  if (!/^[0-9a-fA-F]{64}$/.test(tx.pkHex) || !/^[0-9a-fA-F]{128}$/.test(tx.sigHex)) return "tx bad hex";
  const msg = new TextEncoder().encode(`AER-TX2|${tx.from}|${tx.to}|${tx.amount}|${tx.fee}|${tx.nonce}`);
  let pk, sig;
  try { pk = hexToBytes(tx.pkHex); sig = hexToBytes(tx.sigHex); } catch { return "tx bad hex"; }
  if (addressFromPk(pk) !== tx.from) return "tx bad signature (pk/address mismatch)";
  if (!ed25519Verify(sig, msg, pk)) return "tx bad signature";
  const have = balances.get(tx.from) ?? 0n;
  if (have < tx.amount + tx.fee) return "tx insufficient funds (amount+fee)";
  return null;
}

/**
 * Replay a chain store text. Returns:
 * { ok, errors:[], height, tip, issuedMicro, treasuryMicro,
 *   balances: Map(addr->BigInt), nonces: Map(addr->BigInt),
 *   history: Map(addr -> [{height,kind,deltaMicro,balanceAfter,counterparty,fee}...]) }
 * On any inconsistency: ok=false, errors populated, balances reflect state
 * up to the last GOOD block (fail-closed at the bad line).
 */
export function replayChainText(text) {
  const errors = [];
  const balances = new Map();
  const nonces = new Map();
  const history = new Map();
  const addHist = (addr, rec) => {
    if (!history.has(addr)) history.set(addr, []);
    history.get(addr).push(rec);
  };
  const credit = (addr, amt, height, kind, cp = null, fee = null) => {
    balances.set(addr, (balances.get(addr) ?? 0n) + amt);
    addHist(addr, { height: Number(height), kind, deltaMicro: amt, balanceAfterMicro: balances.get(addr), counterparty: cp, feeMicro: fee });
  };

  const lines = String(text).split(/\r?\n/).filter(l => l.trim() !== "");
  if (lines.length > MAX_LINES) errors.push(`chain too large (${lines.length} lines > ${MAX_LINES})`);
  if (lines.length === 0) errors.push("empty store");

  let issued = 0n;
  let prevHash = null;
  let lastTs = null;
  let tip = null;
  let height = -1;

  for (let li = 0; li < lines.length; li++) {
    const f = lines[li].split("|");
    const at = `line ${li + 1}`;
    if (f.length !== 13) { errors.push(`${at}: bad field count (${f.length} != 13)`); break; }
    const h = parseBigIntStrict(f[0]);
    const nonce = parseU64Strict(f[4]);
    const difficulty = Number(f[6]);
    const reward = parseBigIntStrict(f[9]);
    const ts = parseBigIntStrict(f[11]);
    if (h === null || nonce === null || reward === null || ts === null || !Number.isFinite(difficulty)) {
      errors.push(`${at}: unparsable numeric field`); break;
    }
    if (h !== BigInt(li)) { errors.push(`${at}: height gap (store line ${li}, height ${h})`); break; }

    // Genesis pin (canonical record, same rule as node loader).
    if (h === 0n) {
      if (f[1] !== "0".repeat(64) || f[3] !== "genesis" || f[4] !== "0" || f[11] !== "0" ||
          f[5] !== "" || f[10] !== "" || f[12] !== "" || reward !== 0n) {
        errors.push(`${at}: non-canonical genesis record`); break;
      }
    } else {
      if (f[1] !== prevHash) { errors.push(`${at}: prev mismatch at height ${h}`); break; }
      if (lastTs !== null && ts < lastTs) { errors.push(`${at}: timestamp backwards at height ${h}`); break; }
    }

    // Hash integrity: recompute from preimage. txsCsv = field 13 verbatim.
    const recomputed = blockPreimageHash(f, f[12]);
    if (recomputed !== f[2]) { errors.push(`${at}: hash mismatch at height ${h}`); break; }
    if (h === 0n && f[2] !== GENESIS_HASH) { errors.push(`${at}: genesis hash mismatch`); break; }

    // Shares / payees.
    const shares = f[5] === "" ? [] : f[5].split(",").map(parseBigIntStrict);
    const names = f[10] === "" ? [] : f[10].split(",");
    if (shares.some(s => s === null)) { errors.push(`${at}: bad shares at height ${h}`); break; }
    if (shares.length !== names.length) { errors.push(`${at}: share_names/shares length mismatch at height ${h}`); break; }
    if (h > 0n && shares.length === 0) { errors.push(`${at}: reward block with no shares at height ${h}`); break; }

    // Reward schedule.
    if (reward !== rewardAt(h)) { errors.push(`${at}: reward mismatch at height ${h}`); break; }
    const { miner, treasury } = splitReward(reward);
    const payouts = splitByShares(miner, shares);
    for (let k = 0; k < names.length; k++) {
      if (payouts[k] !== 0n) credit(names[k], payouts[k], h, "reward");
      else balances.set(names[k], balances.get(names[k]) ?? 0n);
    }
    if (treasury !== 0n) credit(TREASURY, treasury, h, "treasury");
    issued += reward;

    // Embedded txs (field 13): "from~pk~to~amount~fee~nonce~sig" joined by ';'.
    if (f[12] !== "") {
      const parts = f[12].split(";");
      let bad = null;
      for (const one of parts) {
        const tf = one.split("~");
        if (tf.length !== 7) { bad = `${at}: bad tx field count at height ${h}`; break; }
        const tx = {
          from: tf[0], pkHex: tf[1], to: tf[2],
          amount: parseBigIntStrict(tf[3]), fee: parseBigIntStrict(tf[4]), nonce: parseU64Strict(tf[5]),
          sigHex: tf[6],
          canonical: one,
        };
        if (tx.amount === null || tx.fee === null || tx.nonce === null) { bad = `${at}: bad tx numbers at height ${h}`; break; }
        const why = builtinVerifyTx(tx, balances, nonces);
        if (why) { bad = `${at}: invalid tx at height ${h}: ${why}`; break; }
        // apply: sender -(amount+fee), recipient +amount, miner(miner field) +fee
        balances.set(tx.from, (balances.get(tx.from) ?? 0n) - (tx.amount + tx.fee));
        addHist(tx.from, { height: Number(h), kind: "sent", deltaMicro: -(tx.amount + tx.fee), balanceAfterMicro: balances.get(tx.from), counterparty: tx.to, feeMicro: tx.fee });
        credit(tx.to, tx.amount, h, "received", tx.from, null);
        if (tx.fee > 0n) credit(f[3], tx.fee, h, "fee", tx.from, null);
        nonces.set(tx.from, tx.nonce + 1n);
      }
      if (bad) { errors.push(bad); break; }
    }

    prevHash = f[2];
    tip = f[2];
    lastTs = ts;
    height = li;
  }

  return {
    ok: errors.length === 0,
    errors,
    height,
    tip,
    issuedMicro: issued,
    treasuryMicro: balances.get(TREASURY) ?? 0n,
    balances,
    nonces,
    history,
    lineCount: lines.length,
  };
}

export function fmtAer(micro) {
  const neg = micro < 0n;
  const a = neg ? -micro : micro;
  const whole = a / MICRO;
  const frac = (a % MICRO).toString().padStart(8, "0").replace(/0+$/, "");
  return (neg ? "-" : "") + whole.toString() + (frac ? "." + frac : "");
}
export { TREASURY, GENESIS_HASH };
