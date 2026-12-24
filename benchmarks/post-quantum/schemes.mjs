// The signature schemes under test, behind one interface:
//   { name, public_key_length, signature_length, keygen() -> { secret_key, public_key },
//     sign(message, secret_key) -> signature, verify(signature, message, public_key) -> bool }
//
// The caller injects the Blake2b and Ed25519-Blake2b implementations, so the same
// list runs in Node (native binding) and in a browser (noble).

import { ml_dsa44 } from '@noble/post-quantum/ml-dsa.js'
import { falcon512, falcon512padded } from '@noble/post-quantum/falcon.js'
import {
  slh_dsa_sha2_128s,
  slh_dsa_sha2_128f,
  slh_dsa_shake_128s,
  slh_dsa_shake_128f
} from '@noble/post-quantum/slh-dsa.js'
import { ed25519 } from '@noble/curves/ed25519.js'
import { eddsa } from '@noble/curves/abstract/edwards.js'
import { blake2b } from '@noble/hashes/blake2.js'

import { create_winternitz, PARAMETERS } from './winternitz.mjs'

// Ed25519 with Blake2b-512 in place of SHA-512, as Nano uses it.
export const noble_ed25519_blake2b = eddsa(
  ed25519.Point,
  (message) => blake2b(message, { dkLen: 64 }),
  {
    adjustScalarBytes: (bytes) => {
      bytes[0] &= 248
      bytes[31] &= 127
      bytes[31] |= 64
      return bytes
    }
  }
)

export const noble_blake2b = (bytes, length) =>
  blake2b(bytes, { dkLen: length })

function random_bytes(length) {
  return globalThis.crypto.getRandomValues(new Uint8Array(length))
}

function from_noble(name, scheme, signature_length) {
  return {
    name,
    public_key_length: scheme.lengths.publicKey,
    signature_length: signature_length ?? scheme.lengths.signature,
    keygen: () => {
      const { secretKey, publicKey } = scheme.keygen()
      return { secret_key: secretKey, public_key: publicKey }
    },
    sign: (message, secret_key) => scheme.sign(message, secret_key),
    verify: (signature, message, public_key) =>
      scheme.verify(signature, message, public_key)
  }
}

function from_winternitz(hash, parameters) {
  const scheme = create_winternitz(hash, parameters)
  return {
    name: scheme.name,
    public_key_length: scheme.public_key_length,
    signature_length: scheme.signature_length,
    keygen: () => scheme.keygen(random_bytes(32)),
    sign: scheme.sign,
    verify: scheme.verify
  }
}

// `ed25519_blake2b` is { name, sign(message, secret_key, public_key), verify, public_key(secret_key) }.
export function create_schemes({ hash, ed25519_blake2b }) {
  return [
    {
      name: ed25519_blake2b.name,
      public_key_length: 32,
      signature_length: 64,
      keygen: () => {
        const secret_key = random_bytes(32)
        return {
          secret_key,
          public_key: ed25519_blake2b.public_key(secret_key)
        }
      },
      sign: (message, secret_key) => {
        // Nano wallets cache the public key, so it is not part of the signing cost.
        const public_key = ed25519_blake2b.public_key(secret_key)
        return ed25519_blake2b.sign(message, secret_key, public_key)
      },
      verify: ed25519_blake2b.verify
    },
    from_noble('ml-dsa-44', ml_dsa44),
    // Falcon signatures are variable length; 666 B is the padded, fixed-size form a
    // fixed-layout block would carry.
    from_noble('falcon-512', falcon512, 666),
    from_noble('falcon-512-padded', falcon512padded, 666),
    from_noble('slh-dsa-sha2-128s', slh_dsa_sha2_128s),
    from_noble('slh-dsa-sha2-128f', slh_dsa_sha2_128f),
    from_noble('slh-dsa-shake-128s', slh_dsa_shake_128s),
    from_noble('slh-dsa-shake-128f', slh_dsa_shake_128f),
    from_winternitz(hash, PARAMETERS.w16),
    from_winternitz(hash, PARAMETERS.w256c)
  ]
}
