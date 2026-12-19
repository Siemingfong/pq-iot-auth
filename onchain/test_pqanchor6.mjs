// Security tests for PQAnchor6 (M5: PQ-only registration, M6: epoch = leaf index), each run
// against PQAnchor5 as well, so that the attack that PQAnchor6 closes is shown to succeed on the
// previous contract. Osaka rules, EthereumJS VM 10.1.3. Usage: node test_pqanchor6.mjs [--out results13]
import fs from 'node:fs'
import crypto from 'node:crypto'
import { spawn } from 'node:child_process'
import readline from 'node:readline'
import solc from 'solc'
import { secp256k1 } from '@noble/curves/secp256k1.js'
import { keccak_256 } from '@noble/hashes/sha3.js'
import { AbiCoder, Interface } from 'ethers'
import { createVM, runTx } from '@ethereumjs/vm'
import { Common, Hardfork, Mainnet } from '@ethereumjs/common'
import { createFeeMarket1559Tx } from '@ethereumjs/tx'
import { createBlock } from '@ethereumjs/block'
import { Account, Address, hexToBytes, privateToAddress } from '@ethereumjs/util'

const OUT = process.argv.includes('--out') ? process.argv[process.argv.indexOf('--out') + 1] : 'results13'
fs.mkdirSync(OUT, { recursive: true })
const abi = AbiCoder.defaultAbiCoder(), hex = (u) => '0x' + Buffer.from(u).toString('hex')
const kec = (h) => hex(keccak_256(hexToBytes(h))), rnd = (b) => '0x' + crypto.randomBytes(b).toString('hex')

// ---- signer
const sp = spawn('python3', ['lms_signer6.py'], { stdio: ['pipe', 'pipe', 'inherit'] })
const rl = readline.createInterface({ input: sp.stdout }), Q = []
rl.on('line', (l) => Q.shift()(JSON.parse(l)))
const call = (r) => new Promise((res) => { Q.push(res); sp.stdin.write(JSON.stringify(r) + '\n') })
const pkOf = async (k) => '0x' + (await call({ key: k, pk: true })).pk
const signL = async (k, m) => { const r = await call({ key: k, msg: m.slice(2) }); return { sig: '0x' + r.sig, q: r.q } }

// ---- compile
const files = ['PQAnchor5.sol', 'PQAnchor6.sol', 'LMSVerifier3.sol']
const out = JSON.parse(solc.compile(JSON.stringify({ language: 'Solidity', sources: Object.fromEntries(files.map(f => [f, { content: fs.readFileSync(f, 'utf8') }])),
  settings: { optimizer: { enabled: true, runs: 200 }, viaIR: true, evmVersion: 'cancun', outputSelection: { '*': { '*': ['abi', 'evm.bytecode.object'] } } } })))
const errs = (out.errors || []).filter(e => e.severity === 'error'); if (errs.length) { console.error(errs.map(e => e.formattedMessage).join('\n')); process.exit(1) }
const A5 = out.contracts['PQAnchor5.sol'].PQAnchor5, A6 = out.contracts['PQAnchor6.sol'].PQAnchor6, V3 = out.contracts['LMSVerifier3.sol'].LMSVerifier3
const i5 = new Interface(A5.abi), i6 = new Interface(A6.abi)
const REJ = hex(keccak_256(new TextEncoder().encode('DeviceRejected(uint32,uint64)')))

// ---- chain
const common = new Common({ chain: Mainnet, hardfork: Hardfork.Osaka })
const vm = await createVM({ common })
const raKey = hexToBytes('0x' + '55'.repeat(32)), ra = new Address(privateToAddress(raKey))
const evKey = hexToBytes('0x' + '77'.repeat(32)), ev = new Address(privateToAddress(evKey))   // an unrelated submitter
for (const a of [ra, ev]) await vm.stateManager.putAccount(a, new Account(0n, 10n ** 30n))
const block = createBlock({ header: { number: 23_000_000n, gasLimit: 60_000_000n, baseFeePerGas: 1n, timestamp: 1_780_000_000n } }, { common })
async function send(key, to, data) {
  const from = new Address(privateToAddress(key)), nonce = (await vm.stateManager.getAccount(from)).nonce
  const tx = createFeeMarket1559Tx({ nonce, to, data: typeof data === 'string' ? hexToBytes(data) : data, gasLimit: 16_000_000n, maxFeePerGas: 10n ** 10n, maxPriorityFeePerGas: 1n }, { common }).sign(key)
  const r = await runTx(vm, { tx, block, skipBlockGasLimitValidation: true, skipHardForkValidation: true })
  const rejected = (r.receipt?.logs || []).filter(l => hex(l[1][0]) === REJ).length
  return { ok: r.execResult.exceptionError === undefined, gas: Number(r.totalGasSpent), addr: r.createdAddress, rejected }
}
const deploy = async (c, args = '0x') => { const r = await send(raKey, undefined, '0x' + c.evm.bytecode.object + args.slice(2)); if (!r.ok) throw new Error('deploy'); return r.addr }

// ---- results
const T = []
function check(name, cond, detail = '') { T.push({ test: name, pass: !!cond, detail }); console.log((cond ? 'PASS ' : 'FAIL ') + name + (detail ? '  (' + detail + ')' : '')) }

const v3 = await deploy(V3)
const RA_KEY = 'HSS-n32-H5-W4'                               // RA post-quantum key (two-level HSS)
const raPk = await pkOf(RA_KEY)
const anchor5 = await deploy(A5, abi.encode(['address', 'bool'], [v3.toString(), true]))
await send(raKey, anchor5, i5.encodeFunctionData('setRaPqKey', [raPk]))
const anchor6 = await deploy(A6, abi.encode(['address', 'bool', 'bool', 'bytes'], [v3.toString(), true, true, raPk]))
const I = (a) => (a === anchor5 ? i5 : i6)
const regMsg = (a, op, idx, pk, n) => kec(abi.encode(['uint256', 'address', 'string', 'uint32', 'bytes32', 'uint64'], [1n, a.toString(), op, idx, kec(pk), n]))
const revMsg = (a, idx, c, n) => kec(abi.encode(['uint256', 'address', 'string', 'uint32', 'bytes32', 'uint64'], [1n, a.toString(), 'revoke', idx, c, n]))
const msgDR = (a, c, idx, e, R, k) => kec(abi.encode(['uint256', 'address', 'bytes32', 'uint32', 'uint64', 'bytes32', 'uint32'], [1n, a.toString(), c, idx, e, R, k]))
const nonceOf = async (a, idx) => { const r = await vm.evm.runCall({ to: a, data: hexToBytes(I(a).encodeFunctionData('regNonce', [idx])), block }); return BigInt(I(a).decodeFunctionResult('regNonce', r.execResult.returnValue)[0]) }
async function regPQ(a, idx, pk, op = 'register') {
  const { sig } = await signL(RA_KEY, regMsg(a, op, idx, pk, await nonceOf(a, idx)))
  return send(evKey, a, I(a).encodeFunctionData(op === 'register' ? 'registerDevicePQ' : 'registerDeviceCodePQ', [idx, pk, sig]))   // anyone can relay
}
async function submit(a, idx, pk, sig, e, R, k = 100, key = evKey) { return send(key, a, I(a).encodeFunctionData('submit', [[[idx, pk, sig, e, R, k, []]]])) }
async function devRoot(a, keyName, idx, pk, e, R = rnd(32), k = 100) {
  const s = await signL(keyName, msgDR(a, kec(pk), idx, e, R, k)); return { ...s, R, k, e }
}

// ================= M5: key substitution through the RA's ECDSA account =================
const DEV = 'LMS-n32-H5-W4', devPk = await pkOf(DEV)
for (const a of [anchor5, anchor6]) {
  const tag = a === anchor5 ? 'PQAnchor5' : 'PQAnchor6', idx = 7
  const r0 = await regPQ(a, idx, devPk); check(`${tag}: honest device registered with RA PQ signature`, r0.ok)
  if (a === anchor6) { const s = await send(raKey, a, i6.encodeFunctionData('seal', [])); check('PQAnchor6: seal()', s.ok) }
  // attacker: forges the RA's ECDSA transaction (modelled by using the RA key) and binds idx 7 to its own ECDSA key
  const atk = secp256k1.utils.randomSecretKey(), atkAddr = hex(keccak_256(secp256k1.getPublicKey(atk, false).slice(1)).slice(12))
  const r1 = await send(raKey, a, I(a).encodeFunctionData('registerDevice', [idx, atkAddr]))
  check(`${tag}: ECDSA-authorized overwrite of an honest index ${a === anchor5 ? 'SUCCEEDS (vulnerability)' : 'is refused'}`, a === anchor5 ? r1.ok : !r1.ok)
  // attacker anchors a root of its choice under the honest device's index
  const R = rnd(32), m = msgDR(a, kec(atkAddr), idx, 1n, R, 100)
  const s = secp256k1.Signature.fromBytes(secp256k1.sign(hexToBytes(m), atk, { prehash: false, format: 'recovered' }), 'recovered')
  const sig = '0x' + s.r.toString(16).padStart(64, '0') + s.s.toString(16).padStart(64, '0') + (27 + s.recovery).toString(16)
  const r2 = await submit(a, idx, atkAddr, sig, 1n, R)
  const forged = r2.ok && r2.rejected === 0
  check(`${tag}: attacker's root anchored under the honest index ${a === anchor5 ? 'is ACCEPTED (vulnerability)' : 'is rejected'}`, a === anchor5 ? forged : !forged)
}
// PQAnchor6 bootstrap rules before seal (fresh deployment)
{
  const a = await deploy(A6, abi.encode(['address', 'bool', 'bool', 'bytes'], [v3.toString(), true, true, raPk]))
  const r1 = await send(raKey, a, i6.encodeFunctionData('registerDevice', [1, devPk])); check('PQAnchor6: ECDSA bootstrap registration before seal', r1.ok)
  const r2 = await send(raKey, a, i6.encodeFunctionData('registerDevice', [1, rnd(56)])); check('PQAnchor6: bootstrap cannot overwrite an index in use', !r2.ok)
  const r3 = await send(evKey, a, i6.encodeFunctionData('registerDevice', [2, devPk])); check('PQAnchor6: bootstrap only from the RA account', !r3.ok)
  await send(raKey, a, i6.encodeFunctionData('seal', []))
  const r4 = await send(raKey, a, i6.encodeFunctionData('registerDevice', [3, devPk])); check('PQAnchor6: no ECDSA registration after seal', !r4.ok)
}
// PQ registration, revocation, replay
{
  const a = anchor6, idx = 20, pk = await pkOf('LMS-n24-H5-W4')
  const n0 = await nonceOf(a, idx), { sig: auth } = await signL(RA_KEY, regMsg(a, 'register', idx, pk, n0))
  const r1 = await send(evKey, a, i6.encodeFunctionData('registerDevicePQ', [idx, pk, auth])); check('PQAnchor6: PQ registration relayed by any account', r1.ok)
  const r2 = await regPQ(a, idx, rnd(48)); check('PQAnchor6: PQ registration cannot overwrite an index in use', !r2.ok)
  const { sig: rv } = await signL(RA_KEY, revMsg(a, idx, kec(pk), await nonceOf(a, idx)))
  const r3 = await send(evKey, a, i6.encodeFunctionData('revokeDevicePQ', [idx, rv])); check('PQAnchor6: PQ revocation', r3.ok)
  const r4 = await send(evKey, a, i6.encodeFunctionData('registerDevicePQ', [idx, pk, auth])); check('PQAnchor6: replayed registration authorization rejected after revocation (nonce)', !r4.ok)
  const r5 = await regPQ(a, 21, await pkOf('HSS-n24-H5-W4'), 'register-code'); check('PQAnchor6: PQ registration with on-chain key (registerDeviceCodePQ)', r5.ok)
  const bad = await signL(RA_KEY, regMsg(a, 'register', 22, pk, 0n))
  const r6 = await send(evKey, a, i6.encodeFunctionData('registerDeviceCodePQ', [22, pk, bad.sig])); check('PQAnchor6: authorization for op "register" not accepted for "register-code"', !r6.ok)
}

// ================= M6: epoch = global leaf index =================
async function m6Suite(keyName, idx5, idx6, codeKey = false) {
  const pk = await pkOf(keyName)
  await regPQ(anchor5, idx5, pk); await regPQ(anchor6, idx6, pk, codeKey ? 'register-code' : 'register')
  const pkArg = codeKey ? '0x' : pk
  for (const [a, idx] of [[anchor5, idx5], [anchor6, idx6]]) {
    const tag = (a === anchor5 ? 'PQAnchor5' : 'PQAnchor6') + ` ${keyName}${codeKey && a === anchor6 ? ' (key on-chain)' : ''}`
    // (a) epoch equal to the leaf index
    // the next leaf is learned from a backup copy of the key, which is then restored
    await call({ key: keyName, snap: 'p' + idx }); const q0 = BigInt((await devRoot(a, keyName, idx, pk, 1n)).q); await call({ key: keyName, restore: 'p' + idx })
    let d = await devRoot(a, keyName, idx, pk, q0 + 1n)             // sign for epoch = leaf index + 1
    let r = await submit(a, idx, a === anchor6 ? pkArg : pk, d.sig, BigInt(d.q) + 1n, d.R)
    check(`${tag}: root with epoch = leaf index + 1 accepted`, r.ok && r.rejected === 0 && BigInt(d.q) === q0, `q=${d.q}`)
    // (b) epoch different from the leaf index
    const e2 = BigInt(d.q) + 11n; d = await devRoot(a, keyName, idx, pk, e2)
    r = await submit(a, idx, a === anchor6 ? pkArg : pk, d.sig, e2, d.R)
    const acc = r.ok && r.rejected === 0
    check(`${tag}: root with epoch != leaf index + 1 ${a === anchor5 ? 'accepted (no binding)' : 'rejected'}`, a === anchor5 ? acc : !acc, `q=${d.q}, e=${e2}`)
    // (c) rollback: backup taken, a root signed and anchored at leaf q, backup restored, the same leaf signs another root
    await call({ key: keyName, snap: 'b' + idx })
    const qa = BigInt((await devRoot(a, keyName, idx, pk, 1n)).q)        // learn the next leaf
    await call({ key: keyName, restore: 'b' + idx })
    const A1 = await devRoot(a, keyName, idx, pk, qa + 1n)                // leaf qa, honest root
    r = await submit(a, idx, a === anchor6 ? pkArg : pk, A1.sig, qa + 1n, A1.R)
    check(`${tag}: honest root at leaf ${qa} accepted`, r.ok && r.rejected === 0 && BigInt(A1.q) === qa)
    await call({ key: keyName, restore: 'b' + idx })
    const eFresh = qa + 51n
    const B1 = await devRoot(a, keyName, idx, pk, eFresh)                 // leaf qa reused for another message
    check(`${tag}: rollback reuses leaf ${qa}`, BigInt(B1.q) === qa)
    r = await submit(a, idx, a === anchor6 ? pkArg : pk, B1.sig, eFresh, B1.R)
    const accB = r.ok && r.rejected === 0
    check(`${tag}: second signature from reused leaf ${a === anchor5 ? 'ACCEPTED under a fresh epoch (exposure)' : 'rejected under a fresh epoch'}`, a === anchor5 ? accB : !accB)
    await call({ key: keyName, restore: 'b' + idx })                       // reuse leaf qa again, at its own epoch
    const B3 = await devRoot(a, keyName, idx, pk, qa + 1n)
    r = await submit(a, idx, a === anchor6 ? pkArg : pk, B3.sig, qa + 1n, B3.R)
    check(`${tag}: second signature from reused leaf rejected at its own epoch (already used)`, !(r.ok && r.rejected === 0))
  }
}
await m6Suite('LMS-n32-H5-W4', 30, 31)
await m6Suite('LMS-n24-H5-W4', 32, 33)
await m6Suite('HSS-n24-H5-W4', 34, 35, true)

// HSS global index across bottom-tree boundaries and out-of-order acceptance within the window
{
  const idx = 40
  // a dedicated key, so that leaves start at 0
  const pk2 = await pkOf('HSS-n32-H5-W2'); await regPQ(anchor6, idx, pk2)
  let all = true, n = 0; const held = []
  for (let t = 0; t < 70; t++) {
    const d = await devRoot(anchor6, 'HSS-n32-H5-W2', idx, pk2, BigInt(t) + 1n)
    if (BigInt(d.q) !== BigInt(t)) { all = false; break }
    if (t % 10 === 3) { held.push(d); continue }                     // submitted late, out of order
    const r = await submit(anchor6, idx, pk2, d.sig, BigInt(d.q) + 1n, d.R); if (!(r.ok && r.rejected === 0)) all = false; else n++
  }
  for (const d of held) { const r = await submit(anchor6, idx, pk2, d.sig, BigInt(d.q) + 1n, d.R); if (!(r.ok && r.rejected === 0)) all = false; else n++ }
  check('PQAnchor6 HSS (H5)^2: 70 roots across two bottom-tree boundaries, epoch = q_top*32 + q_bot + 1, 7 of them out of order', all && n === 70, `${n}/70 accepted`)
  const d = await devRoot(anchor6, 'HSS-n32-H5-W2', idx, pk2, 72n)     // leaf 70 signed for epoch 72
  const r = await submit(anchor6, idx, pk2, d.sig, 72n, d.R); check('PQAnchor6 HSS: off-by-one epoch rejected', !(r.ok && r.rejected === 0), `q=${d.q}`)
}
// per-record path: sequence number = leaf index
{
  const name = 'LMS-n32-H5-W8', pk = await pkOf(name), idx = 50; await regPQ(anchor6, idx, pk)
  const rec = () => ({ ct: rnd(32), ts: 1_700_000_000n, chk: rnd(32), seed: rnd(20) })
  const leaf = (r) => kec('0x00' + abi.encode(['bytes32', 'uint64', 'bytes32', 'bytes20'], [r.ct, r.ts, r.chk, r.seed]).slice(2))
  const prMsg = (s, lf) => kec(abi.encode(['uint256', 'address', 'bytes32', 'uint32', 'uint64', 'bytes32'], [1n, anchor6.toString(), kec(pk), idx, s, lf]))
  const recs = []; for (let s = 1n; s <= 3n; s++) { const x = rec(); const { sig } = await signL(name, prMsg(s, leaf(x))); recs.push([x.ct, x.ts, x.chk, x.seed, sig]) }
  let r = await send(evKey, anchor6, i6.encodeFunctionData('submitPR', [[[idx, pk, 1n, recs]]]))
  check('PQAnchor6 per-record: sequence numbers 1..3 = leaf indices 0..2 + 1 accepted', r.ok && r.rejected === 0)
  const x = rec(); const { sig, q } = await signL(name, prMsg(9n, leaf(x)))
  r = await send(evKey, anchor6, i6.encodeFunctionData('submitPR', [[[idx, pk, 9n, [[x.ct, x.ts, x.chk, x.seed, sig]]]]]))
  check('PQAnchor6 per-record: sequence number != leaf index + 1 rejected', r.ok && r.rejected === 1, `q=${q}, s=9`)
}

sp.stdin.end()
const pass = T.filter(t => t.pass).length
console.log(`\n${pass}/${T.length} passed`)
fs.writeFileSync(`${OUT}/test_pqanchor6.json`, JSON.stringify({ environment: { evm: '@ethereumjs/vm 10.1.3', hardfork: 'osaka', solc: solc.version() }, passed: pass, total: T.length, tests: T }, null, 2))
process.exit(pass === T.length ? 0 : 1)
