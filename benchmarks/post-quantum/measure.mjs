// Time-boxed sign and verify measurement, single-threaded.
//
// Each operation runs for at least `budget_ms` and at least `minimum_count` times
// after a warm-up, so slow schemes (SLH-DSA-128s signing) still get several samples.
// Fast operations are timed in batches of at least BATCH_MS, because browsers round
// performance.now() to 100 us (Chrome) or 1 ms (Safari).
// The message is a 32-byte hash, which is what both a block and a vote sign.

const now = () => globalThis.performance.now()

// Signing the pool up front costs MESSAGE_COUNT signatures, about 16 s for SLH-DSA-128s in JS.
const MESSAGE_COUNT = 8
const BATCH_MS = 20

function median(values) {
  const sorted = [...values].sort((a, b) => a - b)
  const middle = sorted.length >> 1
  return sorted.length % 2
    ? sorted[middle]
    : (sorted[middle - 1] + sorted[middle]) / 2
}

function time_operation(operation, { budget_ms, minimum_count, warmup_count }) {
  let calls = 0
  for (let i = 0; i < warmup_count; i++) operation(calls++)

  // Double the batch until one batch takes at least BATCH_MS.
  let batch_size = 1
  for (;;) {
    const before = now()
    for (let i = 0; i < batch_size; i++) operation(calls++)
    if (now() - before >= BATCH_MS) break
    batch_size *= 2
  }

  const per_call_samples = []
  let measured_calls = 0
  let total_ms = 0
  while (measured_calls < minimum_count || total_ms < budget_ms) {
    const before = now()
    for (let i = 0; i < batch_size; i++) operation(calls++)
    const elapsed = now() - before
    per_call_samples.push(elapsed / batch_size)
    measured_calls += batch_size
    total_ms += elapsed
  }
  return {
    count: measured_calls,
    batch_size,
    median_us: Math.round(median(per_call_samples) * 1000 * 10) / 10,
    mean_us: Math.round((total_ms / measured_calls) * 1000 * 10) / 10,
    per_second: Math.round(measured_calls / (total_ms / 1000))
  }
}

export function measure_scheme(
  scheme,
  { budget_ms = 2000, minimum_count = 5 } = {}
) {
  const messages = Array.from({ length: MESSAGE_COUNT }, () =>
    globalThis.crypto.getRandomValues(new Uint8Array(32))
  )
  const { secret_key, public_key } = scheme.keygen()
  const signatures = messages.map((message) => scheme.sign(message, secret_key))
  signatures.forEach((signature, i) => {
    if (!scheme.verify(signature, messages[i], public_key)) {
      throw new Error(`${scheme.name}: a fresh signature failed to verify`)
    }
  })
  const tampered = new Uint8Array(signatures[0])
  tampered[tampered.length >> 1] ^= 1
  if (scheme.verify(tampered, messages[0], public_key)) {
    throw new Error(`${scheme.name}: a tampered signature verified`)
  }

  const options = { budget_ms, minimum_count, warmup_count: 3 }
  const sign = time_operation(
    (i) => scheme.sign(messages[i % MESSAGE_COUNT], secret_key),
    options
  )
  const verify = time_operation(
    (i) =>
      scheme.verify(
        signatures[i % MESSAGE_COUNT],
        messages[i % MESSAGE_COUNT],
        public_key
      ),
    options
  )
  const observed_signature_lengths = signatures.map(
    (signature) => signature.length
  )
  return {
    scheme: scheme.name,
    public_key_bytes: scheme.public_key_length,
    signature_bytes: scheme.signature_length,
    observed_signature_bytes: {
      minimum: Math.min(...observed_signature_lengths),
      maximum: Math.max(...observed_signature_lengths)
    },
    sign,
    verify
  }
}

export function measure_all(schemes, options, on_result = () => {}) {
  return schemes.map((scheme) => {
    const result = measure_scheme(scheme, options)
    on_result(result)
    return result
  })
}
