// Derive Nano block and vote sizes, verification CPU per confirmed block and the
// bandwidth ceiling from measured results. Prints markdown.
//
//   node benchmarks/post-quantum/derive.mjs --native results/base-storage-native.json \
//     [--voters 63] [--rounds 2] [--fanout 6] [--bandwidth-bytes 10485760]
//
// Wire formats, from nano-node develop (2026-12):
//   - Message header: 8 bytes.
//   - State block: account, previous, representative, link (32 each), balance (16),
//     signature (64), work (8) = 216 bytes, so 152 bytes without the signature.
//   - Vote body (nano/secure/vote.cpp body_size): account 32 + signature + packed
//     timestamp 8, then per hash 32 bytes in version 1, or 65 in version 2 (hash plus a
//     33-byte compact root). Up to 255 hashes.
//   - bandwidth_limit defaults to 10 MiB/s of outbound traffic (nano/node/nodeconfig.hpp).
//   - fanout(1.0) = ceil(max(2, ln(peer count))) (nano/node/network.cpp); 154 peers gives 6.
// Voters: representatives_online on a live node, 2026-12-24, gave 63 voting representatives.
//
// Key layout: the 32-byte account field is Blake2b-256(algorithm || public key), and the
// key is revealed once on the first block and kept in the account record. Votes look up the
// representative's registered key, so no key travels in a vote. Winternitz and SLH-DSA keys
// are 32 bytes and need no reveal. A Winternitz key signs once, so each Winternitz block
// also commits the next key: 32 more bytes per block.

import fs from 'node:fs'

const argument = (name, fallback) => {
  const index = process.argv.indexOf(name)
  return index === -1 ? fallback : process.argv[index + 1]
}

const native = JSON.parse(fs.readFileSync(argument('--native'), 'utf8'))
const voter_count = Number(argument('--voters', 63))
const round_count = Number(argument('--rounds', 2))
const fanout = Number(argument('--fanout', 6))
const bandwidth_bytes = Number(argument('--bandwidth-bytes', 10 * 1024 * 1024))

const HEADER = 8
const BLOCK_WITHOUT_SIGNATURE = 152
const VOTE_WITHOUT_SIGNATURE = 32 + 8
const HASH_BYTES = { v1: 32, v2: 65 }
const HASHES_PER_VOTE = [1, 16, 255]
const votes_per_block = voter_count * round_count

const by_scheme = Object.fromEntries(
  native.results.map((result) => [result.scheme, result])
)
const batch_64 = native.ed25519_batch_verify.find(
  (entry) => entry.batch_size === 64
)

const SCHEMES = [
  {
    scheme: 'ed25519-blake2b',
    label: 'Ed25519',
    reveal: false,
    next_key: 0,
    votes: true
  },
  {
    scheme: 'falcon-512-padded',
    label: 'Falcon-512 (padded)',
    reveal: true,
    next_key: 0,
    votes: true
  },
  {
    scheme: 'ml-dsa-44',
    label: 'ML-DSA-44',
    reveal: true,
    next_key: 0,
    votes: true
  },
  {
    scheme: 'slh-dsa-sha2-128s',
    label: 'SLH-DSA-SHA2-128s',
    reveal: false,
    next_key: 0,
    votes: false
  },
  {
    scheme: 'slh-dsa-sha2-128f',
    label: 'SLH-DSA-SHA2-128f',
    reveal: false,
    next_key: 0,
    votes: false
  },
  {
    scheme: 'wots-w16',
    label: 'Winternitz w=16',
    reveal: false,
    next_key: 32,
    votes: false
  },
  {
    scheme: 'wots-w256-grind',
    label: 'Winternitz w=256, ground',
    reveal: false,
    next_key: 32,
    votes: false
  }
].map((entry) => ({ ...entry, ...by_scheme[entry.scheme] }))

const block_bytes = (s) =>
  BLOCK_WITHOUT_SIGNATURE + s.signature_bytes + s.next_key
const first_block_bytes = (s) =>
  block_bytes(s) + (s.reveal ? s.public_key_bytes : 0)
const vote_bytes = (s, n, version) =>
  VOTE_WITHOUT_SIGNATURE + s.signature_bytes + n * HASH_BYTES[version]
const vote_bytes_per_block = (s, n, version) =>
  (votes_per_block / n) * (HEADER + vote_bytes(s, n, version))
const block_verify_us = (s) => s.verify_us
// Ed25519 is batch-verified in nano-node; the post-quantum libraries have no batch mode.
const vote_verify_us = (s) =>
  s.scheme === 'ed25519-blake2b' ? batch_64.per_signature_us : s.verify_us

const format = (value) => Math.round(value).toLocaleString('en-US')
const format_us = (value) => (value < 100 ? value.toFixed(1) : format(value))
const table = (header, rows) =>
  [
    `| ${header.join(' | ')} |`,
    `|${header.map(() => '---').join('|')}|`,
    ...rows.map((row) => `| ${row.join(' | ')} |`)
  ].join('\n')

const output = []
output.push(
  `Native measurements from ${native.host} (${native.cpu}), ${native.measured_at}.`
)
output.push(
  `Votes per block: ${voter_count} voters x ${round_count} rounds = ${votes_per_block}. Fanout ${fanout}. Bandwidth limit ${format(bandwidth_bytes)} B/s.`
)

output.push('\n### Sizes\n')
output.push(
  table(
    [
      'Scheme',
      'Public key',
      'Signature',
      'Block',
      'First block',
      ...HASHES_PER_VOTE.map((n) => `Vote, ${n} hash${n > 1 ? 'es' : ''}`)
    ],
    SCHEMES.map((s) => [
      s.label,
      `${format(s.public_key_bytes)} B`,
      `${format(s.signature_bytes)} B`,
      `${format(block_bytes(s))} B`,
      `${format(first_block_bytes(s))} B`,
      ...HASHES_PER_VOTE.map((n) =>
        s.votes ? `${format(vote_bytes(s, n, 'v1'))} B` : 'n/a'
      )
    ])
  )
)

output.push(
  `\n### Vote bytes per confirmed block (${votes_per_block} votes, message header included)\n`
)
output.push(
  table(
    [
      'Vote scheme',
      ...HASHES_PER_VOTE.flatMap((n) => [`v1, ${n}/vote`, `v2, ${n}/vote`])
    ],
    SCHEMES.filter((s) => s.votes).map((s) => [
      s.label,
      ...HASHES_PER_VOTE.flatMap((n) => [
        `${format(vote_bytes_per_block(s, n, 'v1'))} B`,
        `${format(vote_bytes_per_block(s, n, 'v2'))} B`
      ])
    ])
  )
)

// Blocks and votes signed by the same scheme; Winternitz and SLH-DSA cannot sign votes
// (one-time keys, and seconds-long signing), so those rows pair with Falcon-512 votes.
const falcon = {
  ...by_scheme['falcon-512-padded'],
  label: 'Falcon-512 (padded)'
}
const pairings = SCHEMES.map((s) => ({
  label: s.votes ? s.label : `${s.label} / Falcon-512`,
  block: s,
  vote: s.votes ? s : falcon
}))
const cpu_us = ({ block, vote }, n) =>
  block_verify_us(block) + (votes_per_block / n) * vote_verify_us(vote)
const outbound_bytes = ({ block, vote }, n) =>
  fanout * (HEADER + block_bytes(block) + vote_bytes_per_block(vote, n, 'v1'))

output.push(
  '\n### Per confirmed block: verification CPU and bandwidth ceiling\n'
)
output.push(
  [
    `- CPU is one block verify plus ${votes_per_block}/n vote verifies on one core. Ed25519 votes use batch verify at 64 (${batch_64.per_signature_us} us per signature); the post-quantum libraries have no batch mode. Divide 1,000,000 by it for confirmed blocks per second per core.`,
    `- The bandwidth ceiling is the limit divided by fanout x (block message + vote bytes per block), version 1 votes: the confirmed blocks per second at which a node relaying every block and vote to ${fanout} peers hits the default limit.`,
    '- Winternitz and SLH-DSA blocks are paired with Falcon-512 votes.\n'
  ].join('\n')
)
output.push(
  table(
    [
      'Block / vote scheme',
      ...HASHES_PER_VOTE.map((n) => `CPU, ${n}/vote`),
      ...HASHES_PER_VOTE.map((n) => `Ceiling, ${n}/vote`)
    ],
    pairings.map((pairing) => [
      pairing.label,
      ...HASHES_PER_VOTE.map((n) => `${format_us(cpu_us(pairing, n))} us`),
      ...HASHES_PER_VOTE.map(
        (n) =>
          `${format(bandwidth_bytes / outbound_bytes(pairing, n))} blocks/s`
      )
    ])
  )
)

console.log(output.join('\n'))
