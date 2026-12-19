// Gas cost of the PQAnchor6 fixes. Two EVMs execute the same transaction sequence, one with
// PQAnchor5 and one with PQAnchor6 (STATEFUL): deployments use the same sender and nonces, so the
// contracts have the same addresses, the signed messages are identical and every submission is the
// same calldata in both. The difference in transaction gas is the cost of the epoch = leaf index + 1
// check (M6). Usage: node pq_gasbench13.mjs [--out results13]
import fs from 'node:fs'
import crypto from 'node:crypto'
import { spawn } from 'node:child_process'
import readline from 'node:readline'
import solc from 'solc'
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
const sp = spawn('python3', ['lms_signer6.py'], { stdio: ['pipe', 'pipe', 'inherit'] })
const rl = readline.createInterface({ input: sp.stdout }), Q = []
rl.on('line', (l) => Q.shift()(JSON.parse(l)))
const call = (r) => new Promise((res) => { Q.push(res); sp.stdin.write(JSON.stringify(r) + '\n') })

const files = ['PQAnchor5.sol', 'PQAnchor6.sol', 'LMSVerifier2.sol', 'LMSVerifier3.sol']
const out = JSON.parse(solc.compile(JSON.stringify({ language: 'Solidity', sources: Object.fromEntries(files.map(f => [f, { content: fs.readFileSync(f, 'utf8') }])),
  settings: { optimizer: { enabled: true, runs: 200 }, viaIR: true, evmVersion: 'cancun', outputSelection: { '*': { '*': ['abi', 'evm.bytecode.object'] } } } })))
if ((out.errors || []).some(e => e.severity === 'error')) { console.error(out.errors); process.exit(1) }
const C5 = out.contracts['PQAnchor5.sol'].PQAnchor5, C6 = out.contracts['PQAnchor6.sol'].PQAnchor6
const V2 = out.contracts['LMSVerifier2.sol'].LMSVerifier2, V3 = out.contracts['LMSVerifier3.sol'].LMSVerifier3
const i5 = new Interface(C5.abi), i6 = new Interface(C6.abi)
const common = new Common({ chain: Mainnet, hardfork: Hardfork.Osaka })
const block = createBlock({ header: { number: 23_000_000n, gasLimit: 60_000_000n, baseFeePerGas: 1n, timestamp: 1_780_000_000n } }, { common })
const key = hexToBytes('0x' + '55'.repeat(32)), from = new Address(privateToAddress(key))
const REJ = hex(keccak_256(new TextEncoder().encode('DeviceRejected(uint32,uint64)')))
async function mkChain() { const vm = await createVM({ common }); await vm.stateManager.putAccount(from, new Account(0n, 10n ** 30n)); return vm }
async function send(vm, to, data) {
  const nonce = (await vm.stateManager.getAccount(from)).nonce
  const tx = createFeeMarket1559Tx({ nonce, to, data: hexToBytes(data), gasLimit: 16_777_216n, maxFeePerGas: 10n ** 10n, maxPriorityFeePerGas: 1n }, { common }).sign(key)
  const r = await runTx(vm, { tx, block, skipBlockGasLimitValidation: true, skipHardForkValidation: true })
  return { ok: r.execResult.exceptionError === undefined, gas: Number(r.totalGasSpent), addr: r.createdAddress, rej: (r.receipt?.logs || []).filter(l => hex(l[1][0]) === REJ).length }
}
const vm5 = await mkChain(), vm6 = await mkChain()
const raPk = '0x' + (await call({ key: 'HSS-n32-H10-W4', pk: true })).pk
const both = async (d5, d6, to) => [await send(vm5, to, d5), await send(vm6, to, d6 ?? d5)]
const [v2a] = await both('0x' + V2.evm.bytecode.object, undefined, undefined)
const [v3a] = await both('0x' + V3.evm.bytecode.object, undefined, undefined)
const anchors = {}
for (const [name, v] of [['V2', v2a.addr], ['V3', v3a.addr]]) {
  const [a5, a6] = await both('0x' + C5.evm.bytecode.object + abi.encode(['address', 'bool'], [v.toString(), true]).slice(2),
                              '0x' + C6.evm.bytecode.object + abi.encode(['address', 'bool', 'bool', 'bytes'], [v.toString(), true, true, raPk]).slice(2), undefined)
  if (a5.addr.toString() !== a6.addr.toString()) throw new Error('address mismatch')
  anchors[name] = a5.addr
}
const SCHEMES = [['LMS-H10-W4, n = 32', 'LMS-n32-H10-W4', 'V2'], ['LMS-H10-W4, n = 24', 'LMS-n24-H10-W4', 'V3'], ['HSS (H10-W4)^2, n = 32', 'HSS-n32-H10-W4', 'V2'], ['HSS (H10-W4)^2, n = 24', 'HSS-n24-H10-W4', 'V3']]
const M = 10, rows = []
let nextIdx = 1
for (const [label, kname, vn] of SCHEMES) {
  const A = anchors[vn], pk = '0x' + (await call({ key: kname, pk: true })).pk, c = kec(pk)
  for (const [design, leaves, onchain] of [['DR-0 (root only, key in calldata)', false, false], ['DR-0C (root only, key on-chain)', false, true], ['DR-L (leaves posted, key in calldata)', true, false]]) {
    const ds = []
    for (let j = 0; j < M; j++) { const idx = nextIdx++; await both(i5.encodeFunctionData(onchain ? 'registerDeviceCode' : 'registerDevice', [idx, pk]), i6.encodeFunctionData(onchain ? 'registerDeviceCode' : 'registerDevice', [idx, pk]), A); ds.push(idx) }
    const g5 = [], g6 = []
    for (let b = 0; b < 4; b++) {                       // batch 0 is the warm-up (epoch slots become non-zero)
      const k = 100, entries = []
      for (const idx of ds) {
        await call({ key: kname, snap: 's' }); const q = BigInt((await call({ key: kname, msg: '00'.repeat(32) })).q); await call({ key: kname, restore: 's' })
        const e = q + 1n, lv = leaves ? Array.from({ length: k }, () => rnd(32)) : []
        let root = rnd(32)
        if (leaves) { let l = lv.slice(); while (l.length > 1) { const n = []; for (let i = 0; i < l.length; i += 2) n.push(i + 1 < l.length ? kec('0x01' + l[i].slice(2) + l[i + 1].slice(2)) : l[i]); l = n } root = l[0] }
        const m = kec(abi.encode(['uint256', 'address', 'bytes32', 'uint32', 'uint64', 'bytes32', 'uint32'], [1n, A.toString(), c, idx, e, root, k]))
        const s = await call({ key: kname, msg: m.slice(2) }); if (BigInt(s.q) !== q) throw new Error('leaf')
        entries.push([idx, onchain ? '0x' : pk, '0x' + s.sig, e, root, k, lv])
      }
      const d = i5.encodeFunctionData('submit', [entries])           // identical ABI in both contracts
      const [r5, r6] = await both(d, d, A)
      if (!r5.ok || !r6.ok || r5.rej || r6.rej) throw new Error(`${label} ${design}: rejected ${r5.rej}/${r6.rej}`)
      if (b > 0) { g5.push(r5.gas); g6.push(r6.gas) }
    }
    const diffs = g6.map((g, i) => g - g5[i]), mean = (a) => a.reduce((x, y) => x + y, 0) / a.length
    rows.push({ scheme: label, design, devices: M, k: 100, batches: g5.length, tx_gas_pqanchor5: g5, tx_gas_pqanchor6: g6, diff_per_tx: diffs,
      diff_per_device: Math.round(mean(diffs) / M), per_record_pqanchor5: Math.round(mean(g5) / (M * 100)), per_record_pqanchor6: Math.round(mean(g6) / (M * 100)), diff_per_record: +(mean(diffs) / (M * 100)).toFixed(2) })
    console.log(label, '|', design, '| +', Math.round(mean(diffs) / M), 'gas/device |', rows.at(-1).per_record_pqanchor5, '->', rows.at(-1).per_record_pqanchor6, 'gas/record')
  }
}
sp.stdin.end()
fs.writeFileSync(`${OUT}/pq13_m6_overhead.json`, JSON.stringify({ environment: { evm: '@ethereumjs/vm 10.1.3', hardfork: 'osaka', solc: solc.version() }, rows }, null, 2))
process.exit(0)
