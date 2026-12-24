// Winternitz one-time signatures over Blake2b, sized for Nano.
//
// Chains are 16 bytes, the SLH-DSA-128 security level. The public key is
// 32 bytes, pub_seed (16) followed by a 16-byte commitment to the chain ends,
// so it fits the existing account field.
//
// w=16:  32 message digits + 3 checksum digits = 35 chains, 560-byte signature.
// w=256 with checksum grinding (WOTS+C): the signer grinds a 16-byte counter
// until the 16 message digits sum to a fixed target, which replaces the
// checksum. 16 chains + counter = 272-byte signature.
//
// `hash(bytes, length)` is any Blake2b returning `length` bytes: the native
// ed25519-blake2b binding in Node, @noble/hashes in a browser.

const N = 16

export const PARAMETERS = {
  w16: {
    name: 'wots-w16',
    w: 16,
    log_w: 4,
    message_digit_count: 32,
    checksum_digit_count: 3,
    grind: false
  },
  w256c: {
    name: 'wots-w256-grind',
    w: 256,
    log_w: 8,
    message_digit_count: 16,
    checksum_digit_count: 0,
    grind: true
  }
}

const GRIND_TARGET_SUM = (digit_count, w) => (digit_count * (w - 1)) / 2

function concat(...parts) {
  const total = parts.reduce((sum, part) => sum + part.length, 0)
  const out = new Uint8Array(total)
  let offset = 0
  for (const part of parts) {
    out.set(part, offset)
    offset += part.length
  }
  return out
}

function digits_of(bytes, log_w, count) {
  const digits = new Array(count)
  if (log_w === 8) {
    for (let i = 0; i < count; i++) digits[i] = bytes[i]
  } else {
    for (let i = 0; i < count; i++) {
      const byte = bytes[i >> 1]
      digits[i] = i & 1 ? byte & 0x0f : byte >> 4
    }
  }
  return digits
}

function checksum_digits(message_digits, p) {
  let checksum = 0
  for (const digit of message_digits) checksum += p.w - 1 - digit
  const digits = []
  for (let i = p.checksum_digit_count - 1; i >= 0; i--) {
    digits.push((checksum >> (i * p.log_w)) & (p.w - 1))
  }
  return digits
}

export function create_winternitz(hash, p) {
  const chain_count = p.message_digit_count + p.checksum_digit_count
  const signature_length = chain_count * N + (p.grind ? N : 0)

  // One chain step: F(pub_seed || chain || step || x), truncated to N bytes.
  const step_input = new Uint8Array(N + 2 + N)
  function chain(x, chain_index, start, steps, pub_seed) {
    step_input.set(pub_seed, 0)
    step_input[N] = chain_index
    let value = x
    for (let step = start; step < start + steps; step++) {
      step_input[N + 1] = step
      step_input.set(value, N + 2)
      value = hash(step_input, N)
    }
    return value
  }

  function chain_secret(seed, chain_index) {
    return hash(concat(seed, Uint8Array.of(0x73, chain_index)), N)
  }

  function commit(pub_seed, ends) {
    return hash(concat(pub_seed, ...ends), N)
  }

  function message_digits(pub_seed, message, counter) {
    const digest = hash(
      counter ? concat(pub_seed, counter, message) : concat(pub_seed, message),
      N
    )
    return digits_of(digest, p.log_w, p.message_digit_count)
  }

  function all_digits(pub_seed, message, counter) {
    const digits = message_digits(pub_seed, message, counter)
    return p.checksum_digit_count
      ? digits.concat(checksum_digits(digits, p))
      : digits
  }

  function keygen(seed) {
    const pub_seed = hash(concat(seed, Uint8Array.of(0x70)), N)
    const ends = []
    for (let i = 0; i < chain_count; i++) {
      ends.push(chain(chain_secret(seed, i), i, 0, p.w - 1, pub_seed))
    }
    return {
      secret_key: seed,
      public_key: concat(pub_seed, commit(pub_seed, ends))
    }
  }

  function grind(pub_seed, message) {
    const target = GRIND_TARGET_SUM(p.message_digit_count, p.w)
    const counter = new Uint8Array(N)
    const view = new DataView(counter.buffer)
    for (let attempt = 0; ; attempt++) {
      view.setUint32(0, attempt, true)
      const digits = message_digits(pub_seed, message, counter)
      if (digits.reduce((sum, digit) => sum + digit, 0) === target)
        return { counter, digits }
    }
  }

  function sign(message, seed) {
    const pub_seed = hash(concat(seed, Uint8Array.of(0x70)), N)
    let digits
    let counter = null
    if (p.grind) ({ counter, digits } = grind(pub_seed, message))
    else digits = all_digits(pub_seed, message, null)
    const parts = digits.map((digit, i) =>
      chain(chain_secret(seed, i), i, 0, digit, pub_seed)
    )
    return counter ? concat(counter, ...parts) : concat(...parts)
  }

  function verify(signature, message, public_key) {
    if (signature.length !== signature_length || public_key.length !== 2 * N)
      return false
    const pub_seed = public_key.subarray(0, N)
    let offset = 0
    let digits
    if (p.grind) {
      const counter = signature.subarray(0, N)
      offset = N
      digits = message_digits(pub_seed, message, counter)
      if (
        digits.reduce((sum, digit) => sum + digit, 0) !==
        GRIND_TARGET_SUM(p.message_digit_count, p.w)
      )
        return false
    } else {
      digits = all_digits(pub_seed, message, null)
    }
    const ends = digits.map((digit, i) =>
      chain(
        signature.subarray(offset + i * N, offset + (i + 1) * N),
        i,
        digit,
        p.w - 1 - digit,
        pub_seed
      )
    )
    const expected = public_key.subarray(N)
    const actual = commit(pub_seed, ends)
    let difference = 0
    for (let i = 0; i < N; i++) difference |= expected[i] ^ actual[i]
    return difference === 0
  }

  return {
    name: p.name,
    chain_count,
    signature_length,
    public_key_length: 2 * N,
    keygen,
    sign,
    verify
  }
}
