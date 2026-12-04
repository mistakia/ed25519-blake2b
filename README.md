# ed25519-blake2b

Node.js bindings for C++/C implementations of ed25519 using BLAKE2b instead of SHA512 as the hash algorithm. The [ed25519-donna](https://github.com/floodyberry/ed25519-donna) and [blake2](https://github.com/BLAKE2/BLAKE2) implementations are used with [a change](https://github.com/nanocurrency/nano-node/pull/1368/files) made to signing by [plasmapower](https://github.com/plasmaPower) to protect the generation of the random scalar from [side channel power attacks](https://eprint.iacr.org/2017/985.pdf).

# Installation

```
yarn add @trashman/ed25519-blake2b
```

```
npm install @trashman/ed25519-blake2b
```

The package ships a prebuilt N-API binary for linux-x64, so it installs there without a compiler. On other platforms it builds from source with node-gyp at install.

# Usage

```js
const ed25519 = require('@trashman/ed25519-blake2b')

const privateKey = crypto.randomBytes(32)
const publicKey = ed25519.publicKey(privateKey)

const msg = ed25519.hash('kitties')
const signature = ed25519.sign(msg, privateKey, publicKey)
const isValid = ed25519.verify(signature, msg, publicKey)
```

# Release

`.github/workflows/publish-npm.yml` publishes to npm by Trusted Publishing (OIDC), so no npm token is involved.

- Bump `version` in `package.json` and push to `main`. The workflow publishes only a version npm does not have yet.
- If the package has never published through the workflow, first add the trusted publisher on npmjs.com: package Settings, Trusted Publisher, GitHub Actions, repository `mistakia/ed25519-blake2b`, workflow `publish-npm.yml`, environment `npm-release`. A new trusted publisher expires unless a publish succeeds through it within 2 days.
- Approve the `npm-release` deployment on GitHub.
