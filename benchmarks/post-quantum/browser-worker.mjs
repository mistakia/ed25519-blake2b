// Browser entry, run as a Web Worker so the page stays responsive. Pure-JS
// implementations only: noble Ed25519-Blake2b, noble post-quantum, Winternitz over
// noble Blake2b. The SHAKE variants of SLH-DSA are left out because each signature
// takes seconds on a phone; the native run covers them.

import {
  create_schemes,
  noble_blake2b,
  noble_ed25519_blake2b
} from './schemes.mjs'
import { measure_scheme } from './measure.mjs'

const BROWSER_SCHEMES = [
  'ed25519-blake2b-js',
  'ml-dsa-44',
  'falcon-512',
  'slh-dsa-sha2-128s',
  'slh-dsa-sha2-128f',
  'wots-w16',
  'wots-w256-grind'
]

const schemes = create_schemes({
  hash: noble_blake2b,
  ed25519_blake2b: {
    name: 'ed25519-blake2b-js',
    public_key: (secret_key) => noble_ed25519_blake2b.getPublicKey(secret_key),
    sign: (message, secret_key) =>
      noble_ed25519_blake2b.sign(message, secret_key),
    verify: (signature, message, public_key) =>
      noble_ed25519_blake2b.verify(signature, message, public_key)
  }
}).filter((scheme) => BROWSER_SCHEMES.includes(scheme.name))

globalThis.onmessage = ({ data: { budget_ms } }) => {
  const results = []
  for (const [index, scheme] of schemes.entries()) {
    globalThis.postMessage({
      type: 'progress',
      scheme: scheme.name,
      index,
      total: schemes.length
    })
    try {
      results.push(measure_scheme(scheme, { budget_ms }))
    } catch (error) {
      results.push({ scheme: scheme.name, error: String(error) })
    }
  }
  globalThis.postMessage({ type: 'done', results })
}
