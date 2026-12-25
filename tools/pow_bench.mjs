// Registration proof-of-work cost on THIS machine (story 5243 AC5). Standard library only; no secrets, no network.
//
// The solver below is the Mac app's solver, copied as is (sprintable-mobile desktop-host/src/relay2/relay-wire.ts: `labeled`, `u64`,
// `powHash`, `leadingZeroBits`, `powOk`, `solvePow`; the driver runs it `DEFAULT_POW_TRIES_PER_SLICE` = 2000 tries at a time and yields to the event
// loop between slices, which this script does too). It is checked first against the published vector (relay-v1.json positive.c2): the first
// working `pow_nonce` for that challenge must be the vector's. A copy that drifted from the relay's rule would fail there.
//
// Output: one JSON line for the machine, one for the hash rate, then per bit count the mean and 95th percentile of ONE registration's solve time.
// The model columns come from the rate: solve time is geometric, so mean = 2^bits / rate and p95 = 3.0 x mean (-ln 0.05 = 3.0); the measured columns are
// real solves (fewer at high bit counts: they take long). Usage: node tools/pow_bench.mjs [relay-v1.json]
import { createHash, randomBytes } from 'node:crypto';
import { readFileSync } from 'node:fs';
import os from 'node:os';

const LABEL_POW = 'sprintable/relay/v1/pow';
const POW_BITS_MAX = 40;
const ascii = (s) => Buffer.from(s, 'ascii');
const sha256 = (...parts) => { const h = createHash('sha256'); for (const p of parts) h.update(p); return h.digest(); };
function u64(n) { const v = BigInt(n); if (v < 0n || v > 0xffffffffffffffffn) throw new Error('field'); const b = Buffer.alloc(8); b.writeBigUInt64BE(v); return b; }
const labeled = (label, ...fields) => Buffer.concat([ascii(label), Buffer.from([0]), ...fields]);
const powHash = (nonce, pubRaw, powNonce) => sha256(labeled(LABEL_POW, nonce, pubRaw, u64(powNonce)));
function leadingZeroBits(h) { let n = 0; for (const byte of h) { if (byte === 0) { n += 8; continue; } n += Math.clz32(byte) - 24; break; } return n; }
const MAX_U64 = 0xffffffffffffffffn;
const powOk = (nonce, pubRaw, powNonce, bits) => powNonce >= 0n && powNonce <= MAX_U64 && (bits === 0 || leadingZeroBits(powHash(nonce, pubRaw, powNonce)) >= bits);
function solvePow(nonce, pubRaw, bits, from, tries) {
  if (!Number.isSafeInteger(tries) || tries < 1 || bits < 0 || bits > POW_BITS_MAX || from < 0n) throw new Error('field');
  let x = from; for (let i = 0; i < tries; i++, x++) { if (x > MAX_U64) return { found: null, next: x }; if (powOk(nonce, pubRaw, x, bits)) return { found: x, next: x + 1n }; }
  return { found: null, next: x };
}
const SLICE = 2000;
const yieldLoop = () => new Promise((res) => setImmediate(res));
async function solveSliced(nonce, pub, bits) {
  let from = 0n;
  for (;;) { const r = solvePow(nonce, pub, bits, from, SLICE); if (r.found !== null) return r.found; from = r.next; await yieldLoop(); }
}

// 1) the copy against the vector
const vec = JSON.parse(readFileSync(process.argv[2] ?? new URL('../relay-v1.json', import.meta.url), 'utf8'));
const nonce0 = Buffer.from(vec.positive.c1.nonce, 'hex'); const pub0 = Buffer.from(vec.positive.c2.hex, 'hex').subarray(2, 67);
const bits0 = Number(vec.fixed.pow_bits);
if (pub0.length !== 65 || (await solveSliced(nonce0, pub0, bits0)) !== BigInt(vec.positive.c2.pow_nonce)) { console.log('FAIL: the solver copy does not give the vector pow_nonce'); process.exit(1); }
console.log(JSON.stringify({ check: 'solver copy gives the vector pow_nonce', bits: bits0 }));

// 2) the machine and the hash rate (3 samples of ~2 s of solvePow that cannot succeed: 40 bits)
console.log(JSON.stringify({ machine: { platform: process.platform, arch: process.arch, node: process.version, cpu: os.cpus()[0]?.model, cores: os.cpus().length } }));
const pub = Buffer.concat([Buffer.from([4]), randomBytes(64)]);
const rates = [];
for (let s = 0; s < 3; s++) {
  const nonce = randomBytes(32); let tries = 0; const t0 = process.hrtime.bigint(); let from = 0n;
  while (Number(process.hrtime.bigint() - t0) < 2e9) { solvePow(nonce, pub, 40, from, SLICE); from += BigInt(SLICE); tries += SLICE; }
  rates.push(tries / (Number(process.hrtime.bigint() - t0) / 1e9));
}
rates.sort((a, b) => a - b);
const rate = rates[1]; // the median of three
console.log(JSON.stringify({ hashes_per_s: { min: Math.round(rates[0]), median: Math.round(rate), max: Math.round(rates[2]) } }));

// 3) per bit count: the model from the rate, and real solves while they are short enough
const rows = [];
for (let bits = 12; bits <= 24; bits++) {
  const mean = (2 ** bits / rate) * 1000;
  const row = { bits, model_mean_ms: +mean.toFixed(1), model_p95_ms: +(3 * mean).toFixed(1) };
  if (mean <= 800) {
    const n = mean <= 100 ? 100 : mean <= 400 ? 50 : 25; const ts = [];
    for (let k = 0; k < n; k++) { const nn = randomBytes(32); const t = process.hrtime.bigint(); await solveSliced(nn, pub, bits); ts.push(Number(process.hrtime.bigint() - t) / 1e6); }
    ts.sort((a, b) => a - b);
    row.measured = { n, mean_ms: +(ts.reduce((a, b) => a + b, 0) / n).toFixed(1), p95_ms: +ts[Math.min(n - 1, Math.floor(n * 0.95))].toFixed(1), max_ms: +ts[n - 1].toFixed(1) };
  }
  rows.push(row); console.log(JSON.stringify(row));
}
const p95 = (limitMs) => Math.max(...rows.filter((r) => r.model_p95_ms <= limitMs).map((r) => r.bits), 0);
console.log(JSON.stringify({ largest_bits_p95_within: { '1000ms': p95(1000), '2500ms': p95(2500) } }));
