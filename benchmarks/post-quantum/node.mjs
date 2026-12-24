// Node entry: native ed25519-blake2b for the baseline and for Winternitz's Blake2b,
// plus the same schemes under pure-JS Blake2b so the browser path is comparable.
//
//   node benchmarks/post-quantum/node.mjs [--budget-ms 2000] [--only name,name] > results.json

import { createRequire } from 'node:module'
import os from 'node:os'

import {
  create_schemes,
  noble_blake2b,
  noble_ed25519_blake2b
} from './schemes.mjs'
import { measure_all } from './measure.mjs'

const native = createRequire(import.meta.url)('../../index.js')

const argument = (name, fallback) => {
  const index = process.argv.indexOf(name)
  return index === -1 ? fallback : process.argv[index + 1]
}
const budget_ms = Number(argument('--budget-ms', 2000))
const only = argument('--only', null)?.split(',')

const as_buffer = (bytes) =>
  Buffer.from(bytes.buffer, bytes.byteOffset, bytes.length)

const native_schemes = create_schemes({
  hash: (bytes, length) => native.hash(as_buffer(bytes), length),
  ed25519_blake2b: {
    name: 'ed25519-blake2b',
    public_key: (secret_key) => native.publicKey(as_buffer(secret_key)),
    sign: (message, secret_key, public_key) =>
      native.sign(
        as_buffer(message),
        as_buffer(secret_key),
        as_buffer(public_key)
      ),
    verify: (signature, message, public_key) =>
      native.verify(
        as_buffer(signature),
        as_buffer(message),
        as_buffer(public_key)
      )
  }
})

// Pure-JS baselines: what a browser wallet or nano-node-light without the binding pays.
const pure_js_schemes = create_schemes({
  hash: noble_blake2b,
  ed25519_blake2b: {
    name: 'ed25519-blake2b-js',
    public_key: (secret_key) => noble_ed25519_blake2b.getPublicKey(secret_key),
    sign: (message, secret_key) =>
      noble_ed25519_blake2b.sign(message, secret_key),
    verify: (signature, message, public_key) =>
      noble_ed25519_blake2b.verify(signature, message, public_key)
  }
})
  .filter(
    (scheme) =>
      scheme.name === 'ed25519-blake2b-js' || scheme.name.startsWith('wots')
  )
  .map((scheme) =>
    scheme.name.startsWith('wots')
      ? { ...scheme, name: `${scheme.name}-js` }
      : scheme
  )

const schemes = [...native_schemes, ...pure_js_schemes].filter(
  (scheme) => !only || only.includes(scheme.name)
)

const results = measure_all(schemes, { budget_ms }, (result) =>
  process.stderr.write(
    `${result.scheme.padEnd(22)} sign ${String(result.sign.median_us).padStart(10)} us  verify ${String(result.verify.median_us).padStart(9)} us\n`
  )
)

const cpus = os.cpus()
console.log(
  JSON.stringify(
    {
      runtime: `node ${process.version}`,
      host: os.hostname(),
      platform: `${os.platform()} ${os.arch()}`,
      cpu: cpus[0]?.model,
      logical_cpu_count: cpus.length,
      measured_at: new Date().toISOString(),
      budget_ms,
      results
    },
    null,
    2
  )
)
