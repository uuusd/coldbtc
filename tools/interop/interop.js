// Interop test against BlueWallet's own QR module (blue_modules/ur/index.ts) and the libraries it uses.
// Usage: node interop.js <exchange dir> <BlueWallet source dir> phase1|phase2   (see run.sh)
const fs = require('fs'), path = require('path'), assert = require('assert'), mod = require('module');
const [X, BW, phase] = process.argv.slice(2);
const bitcoin = require('bitcoinjs-lib');

// BlueWallet's module as shipped: types stripped, imports turned into require, app-only imports stubbed.
const stubs = [
  [/async-storage/, { default: { getItem: async () => null } }],
  [/multisig-cosigner/, { MultisigCosigner: class { isValid() { return false; } } }],
  [/multisig-hd-wallet/, { MultisigHDWallet: { PATH_NATIVE_SEGWIT: "m/48'/0'/0'/2'", PATH_WRAPPED_SEGWIT: "m/48'/0'/0'/1'", PATH_LEGACY: "m/45'" } }],
  [/bbqr/, {}],
  [/bc-ur\/dist$/, { decodeUR() { throw new Error('not v1'); }, encodeUR() {}, extractSingleWorkload() {} }],
];
function load(file) {
  if (fs.statSync(file).isDirectory()) file = ['index.ts', 'index.js'].map(f => path.join(file, f)).find(fs.existsSync);
  let src = mod.stripTypeScriptTypes(fs.readFileSync(file, 'utf8'));
  src = src.replace(/import\s+'([^']+)';/g, "req('$1');")
    .replace(/import\s+\{([^}]*)\}\s+from\s+'([^']+)';/g, (_, n, f) => `const {${n.replace(/ as /g, ': ')}} = req('${f}');`)
    .replace(/import\s+(\w+)\s+from\s+'([^']+)';/g, (_, n, f) => `const ${n} = (m => m.default ?? m)(req('${f}'));`)
    .replace(/export\s+\{([^}]*)\};/g, (_, n) => `Object.assign(exports, {${n}});`)
    .replace(/export (async )?function (\w+)/g, (_, a, n) => `exports.${n} = ${n}; ${a || ''}function ${n}`)
    .replace(/export const (\w+)/g, 'const $1 = exports.$1');
  const exports = {};
  const req = f => {
    // The registry package and the v1 module both match /bc-ur/: only relative paths are BlueWallet's own.
    const stub = stubs.find(([re]) => re.test(f) && (f.startsWith('.') || /async-storage/.test(f)));
    if (stub) return stub[1];
    return f.startsWith('.') ? load(path.resolve(path.dirname(file), f)) : require(f);
  };
  new Function('exports', 'req', 'require', src)(exports, req, require);
  return exports;
}
const { encodeUR, BlueURDecoder } = load(path.join(BW, 'blue_modules/ur/index.ts'));
const scan = name => {
  const d = new BlueURDecoder();
  for (const l of fs.readFileSync(path.join(X, name), 'utf8').split('\n')) { d.receivePart(l); if (d.isComplete()) return d.toString(); }
  throw new Error('incomplete ' + name);
};

// Independent ECDSA verification, straight from the definition.
const p = 2n ** 256n - 2n ** 32n - 977n, n = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
const G = [0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798n, 0x483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8n];
const M = (a, m) => ((a % m) + m) % m;
const pow = (b, e, m) => { let r = 1n; for (b = M(b, m); e; e >>= 1n, b = b * b % m) if (e & 1n) r = r * b % m; return r; };
const inv = (a, m) => pow(a, m - 2n, m);
const add = (P, Q) => {
  if (!P) return Q; if (!Q) return P;
  if (P[0] === Q[0] && P[1] !== Q[1]) return null;
  const l = P[0] === Q[0] ? 3n * P[0] * P[0] * inv(2n * P[1], p) : (Q[1] - P[1]) * inv(M(Q[0] - P[0], p), p);
  const x = M(l * l - P[0] - Q[0], p); return [x, M(l * (P[0] - x) - P[1], p)];
};
const mul = (k, P) => { let R = null; for (; k; k >>= 1n, P = add(P, P)) if (k & 1n) R = add(R, P); return R; };
const big = b => BigInt('0x' + Buffer.from(b).toString('hex'));
function verify(hash, pub, der) {
  const { signature, hashType } = bitcoin.script.signature.decode(der); // strict DER
  assert.strictEqual(hashType, 1);
  const r = big(signature.slice(0, 32)), s = big(signature.slice(32)), x = big(pub.slice(1));
  assert(s <= n / 2n, 'low s');
  let y = pow(x ** 3n + 7n, (p + 1n) / 4n, p); if ((y & 1n) !== BigInt(pub[0] & 1)) y = p - y;
  const w = inv(s, n), R = add(mul(M(big(hash) * w, n), G), mul(M(r * w, n), [x, y]));
  return M(R[0], n) === r;
}

const KEYS = JSON.parse(fs.readFileSync(path.join(__dirname, 'keys.json'))); // first addresses of the test mnemonic
const mfp = Buffer.from('73c5da0a', 'hex');
// A Taproot recipient, as a script: bitcoinjs needs an extra library to encode the address.
const stranger = Buffer.from('512079be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798', 'hex');
const cases = {
  single: { ins: [[0, 0, 150000]], outs: [[stranger, 100000]], change: 49000 },
  many: { ins: Array.from({ length: 12 }, (_, i) => [i % 2, i % 3, 20000 + i]), outs: [[stranger, 100000], ['1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa', 30000], ['3P14159f73E4gFr7JterCCQh9QjiTjiZrG', 30000]], change: 70000 },
  max: { ins: [[0, 2, 77777]], outs: [[stranger, 77000]] },
};
// Same calls as BlueWallet's AbstractHDElectrumWallet.createTransaction / _addPsbtInput with skipSigning.
function build(c) {
  const psbt = new bitcoin.Psbt();
  c.ins.forEach(([ch, i, value], k) => {
    const pubkey = Buffer.from(KEYS[ch][i], 'hex');
    psbt.addInput({ hash: Buffer.alloc(32, k + 1).toString('hex'), index: k, sequence: 2147483648,
      bip32Derivation: [{ masterFingerprint: mfp, path: `m/84'/0'/0'/${ch}/${i}`, pubkey }],
      witnessUtxo: { script: bitcoin.payments.p2wpkh({ pubkey }).output, value: BigInt(value) } });
  });
  c.outs.forEach(([address, v]) => psbt.addOutput({ ...(typeof address === 'string' ? { address } : { script: address }), value: BigInt(v), bip32Derivation: [], tapBip32Derivation: [] }));
  if (c.change) {
    const pubkey = Buffer.from(KEYS[1][2], 'hex');
    psbt.addOutput({ address: bitcoin.payments.p2wpkh({ pubkey }).address, value: BigInt(c.change), tapBip32Derivation: [],
      bip32Derivation: [{ masterFingerprint: mfp, path: "m/84'/0'/0'/1/2", pubkey }] });
  }
  return psbt;
}

if (phase === 'phase1') {
  assert.deepStrictEqual(JSON.parse(scan('account.txt')), [{
    ExtPubKey: 'zpub6rFR7y4Q2AijBEqTUquhVz398htDFrtymD9xYYfG1m4wAcvPhXNfE3EfH1r1ADqtfSdVCToUG868RvUUkgDKf31mGDtKsAYz2oz2AGutZYs',
    MasterFingerprint: '73C5DA0A', AccountKeyPath: "m/84'/0'/0'" }]);
  console.log('pairing: BlueWallet reads the zpub, fingerprint and path');
  for (const [name, c] of Object.entries(cases)) fs.writeFileSync(path.join(X, `req-${name}.txt`), encodeUR(build(c).toHex(), 175).join('\n'));
} else {
  for (const [name, c] of Object.entries(cases)) {
    const data = scan(`sig-${name}.txt`);
    assert(/[+=]/.test(data), 'BlueWallet would take this for hex');
    const psbt = build(c);
    psbt.combine(bitcoin.Psbt.fromBase64(data)); // combinePsbt()
    const pubs = c.ins.map(([ch, i]) => Buffer.from(KEYS[ch][i], 'hex'));
    const tx = psbt.finalizeAllInputs().extractTransaction();
    tx.ins.forEach((t, i) => {
      const [sig, pub] = t.witness;
      assert(Buffer.from(pub).equals(pubs[i]));
      const code = bitcoin.payments.p2pkh({ pubkey: pubs[i] }).output;
      assert(verify(tx.hashForWitnessV0(i, code, BigInt(c.ins[i][2]), 1), pubs[i], sig), `${name} input ${i}`);
    });
    const [fee, sent, change] = fs.readFileSync(path.join(X, `review-${name}.txt`), 'utf8').split(' ').map(Number);
    const sum = a => a.reduce((x, y) => x + y, 0), out = sum(c.outs.map(o => o[1])), chg = c.change || 0;
    assert.deepStrictEqual([fee, sent, change], [sum(c.ins.map(i => i[2])) - out - chg, out, chg]);
    console.log(`${name}: ${tx.ins.length} signature(s) valid, BlueWallet combines and extracts ${tx.virtualSize()} vB, fee ${fee}`);
  }
}
