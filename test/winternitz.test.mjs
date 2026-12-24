/* global describe, it */
import { createRequire } from 'node:module'
import { expect } from 'chai'
import { blake2b } from '@noble/hashes/blake2.js'

import {
  create_winternitz,
  PARAMETERS
} from '../benchmarks/post-quantum/winternitz.mjs'

const ed25519 = createRequire(import.meta.url)('../index.js')

const native_hash = (bytes, length) =>
  ed25519.hash(
    Buffer.from(bytes.buffer, bytes.byteOffset, bytes.length),
    length
  )
const noble_hash = (bytes, length) => blake2b(bytes, { dkLen: length })

const seed = new Uint8Array(32).fill(7)
const message = new Uint8Array(32).fill(9)

describe('winternitz', function () {
  for (const [label, expected_length] of [
    ['w16', 560],
    ['w256c', 272]
  ]) {
    describe(label, function () {
      const native = create_winternitz(native_hash, PARAMETERS[label])
      const noble = create_winternitz(noble_hash, PARAMETERS[label])
      const { public_key } = native.keygen(seed)
      const signature = native.sign(message, seed)

      it('produces a 32-byte public key and the expected signature length', function () {
        expect(public_key.length).to.equal(32)
        expect(signature.length).to.equal(expected_length)
      })

      it('verifies under both Blake2b implementations', function () {
        expect(
          Buffer.from(noble.keygen(seed).public_key).equals(
            Buffer.from(public_key)
          )
        ).to.equal(true)
        expect(native.verify(signature, message, public_key)).to.equal(true)
        expect(noble.verify(signature, message, public_key)).to.equal(true)
      })

      it('rejects a tampered signature or message', function () {
        const tampered_signature = new Uint8Array(signature)
        tampered_signature[signature.length - 1] ^= 1
        const other_message = new Uint8Array(message)
        other_message[0] ^= 1
        expect(native.verify(tampered_signature, message, public_key)).to.equal(
          false
        )
        expect(native.verify(signature, other_message, public_key)).to.equal(
          false
        )
      })
    })
  }
})
