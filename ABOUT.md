---
title: ed25519-blake2b Repository Graph Entry
type: text
description: >-
  Graph entry for ed25519-blake2b, Node.js N-API bindings for ed25519 signing with BLAKE2b used
  across the nano ecosystem; maps consumer repos and the nano-cryptocurrency task umbrella.
base_uri: user:repository/active/ed25519-blake2b/ABOUT.md
created_at: '2026-05-13T18:07:57.780Z'
entity_id: e3e58578-cd17-4810-a305-ba2ebb4881fe
observations:
  - >-
    [gotcha] Signing is hedged: ed25519-donna mixes random bytes into the nonce
    (ed25519-donna/ed25519.c:72), so signing the same digest twice gives two different valid
    signatures; never dedupe or identify content by signature, use the message digest.
  - >-
    [gotcha] verify accepts S >= L and accepts forged signatures for small-order public keys,
    including the burn account (public key zero); a verifier that must be strict checks S < L and
    rejects small-order keys before calling it, as nano-signed-message does (measured 2026-10-09).
owner_identity_uri: user:identity/trashman.md
public_read: false
relations:
  - follows [[user:guideline/directory-markdown-standards.md]]
tags:
  - user:tag/nano-cryptocurrency.md
updated_at: '2026-10-10T03:35:11.272Z'
---

## Purpose

Node.js native bindings for ed25519 signing using BLAKE2b (instead of SHA-512) as the hash function. Wraps `ed25519-donna` and `blake2` C libraries via N-API. Used across the nano cryptocurrency ecosystem.

For public overview and install, see [[README.md]].

## Context

This package is the cryptographic primitive layer for nano. `nano-node-light` and other nano consumers depend on it directly. Changes here affect signing and verification behavior across the entire ecosystem.

Side-channel protections track upstream nano-node patches (see nano-node PR #1368 for context).

## Notable Context

**Tag**: [[user:tag/nano-cryptocurrency.md]] — broader nano domain.

**Task directory**: [[user:task/nano-cryptocurrency/]] — umbrella tasks.

**Consumers (sibling repositories)**:

- [[user:repository/active/nano-node-light/ABOUT.md]] — direct dependency
- [[user:repository/active/nanodb/ABOUT.md]] — uses for signature operations on imported ledger data
- [[user:repository/active/nano-community/ABOUT.md]] — depends transitively

**Build essentials**:

```bash
npm run rebuild              # node-gyp rebuild
npm run test                 # Mocha
npm run prebuild             # Cross-platform prebuilds
```

**Releasing**: read `README.md` § Release before bumping the version. A publish has operator-side steps on npmjs.com and GitHub that the workflow cannot do.

The vendored `ed25519-donna/` and `blake2/` C sources are committed directly in this repo, not as submodules.

**Governing guidelines**:

- [[user:guideline/directory-markdown-standards.md]] — structure for this file

## Scope

**Belongs in this repo**: N-API bindings, vendored C libraries (`ed25519-donna`, `blake2`), build configuration, benchmarks, tests.

**Belongs elsewhere**:

- Protocol code → `nano-node-light/`
- Ledger work → `nanodb/`
- Community site → `nano-community/`
