#!/usr/bin/env bash
# Native (C) measurements: liboqs for ML-DSA-44, Falcon-512 and SLH-DSA, and native.c
# for Ed25519-Blake2b (single and batch verify) and Winternitz over the vendored Blake2b.
#
#   benchmarks/post-quantum/native.sh [work-dir] > native.json
#
# Needs cmake, a C compiler, git and node. Builds with at most 8 jobs.
# BUDGET_SECONDS (whole seconds, default 2) sets the time per operation.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../.." && pwd)
work=${1:-${TMPDIR:-/tmp}/pq-bench}
budget_seconds=${BUDGET_SECONDS:-2}
liboqs_version=0.17.0
algorithms=(ML-DSA-44 Falcon-512 Falcon-padded-512 SLH_DSA_PURE_SHA2_128S SLH_DSA_PURE_SHA2_128F SLH_DSA_PURE_SHAKE_128S SLH_DSA_PURE_SHAKE_128F)
minimal_build="KEM_ml_kem_512;SIG_ml_dsa_44;SIG_falcon_512;SIG_falcon_padded_512;SIG_slh_dsa_pure_sha2_128s;SIG_slh_dsa_pure_sha2_128f;SIG_slh_dsa_pure_shake_128s;SIG_slh_dsa_pure_shake_128f"

mkdir -p "$work"
if [ ! -x "$work/liboqs/build/tests/speed_sig" ]; then
  rm -rf "$work/liboqs"
  git clone -q --depth 1 --branch "$liboqs_version" https://github.com/open-quantum-safe/liboqs.git "$work/liboqs" 2>/dev/null
  cmake -S "$work/liboqs" -B "$work/liboqs/build" -DCMAKE_BUILD_TYPE=Release -DOQS_DIST_BUILD=ON \
    -DOQS_USE_OPENSSL=OFF -DOQS_MINIMAL_BUILD="$minimal_build" >"$work/cmake.log" 2>&1
  cmake --build "$work/liboqs/build" -j8 --target speed_sig >"$work/build.log" 2>&1
fi

# Compile native.c against the vendored sources, the same way binding.gyp does.
case "$(uname -m)" in
  x86_64 | i386 | i686) blake2_dir="$repo/blake2/sse"; blake2_flags=(-DBLAKE2_USE_SSE) ;;
  *) blake2_dir="$repo/blake2/ref"; blake2_flags=() ;;
esac
blake2_source=$(ls "$blake2_dir"/blake2b*.c | grep -E 'blake2b(-ref)?\.c$')
cc -O3 -DED25519_CUSTOMRANDOM "${blake2_flags[@]}" -I"$blake2_dir" \
  -o "$work/native" "$here/native.c" "$repo/ed25519-donna/ed25519.c" "$blake2_source"

liboqs_lines=$(for algorithm in "${algorithms[@]}"; do
  "$work/liboqs/build/tests/speed_sig" -d "$budget_seconds" "$algorithm" |
    awk -v a="$algorithm" -F'|' '$1 ~ /^(sign|verify) / { gsub(/ /, "", $1); gsub(/ /, "", $4); print a, $1, $4 }'
done)
native_json=$("$work/native" --budget-seconds "$budget_seconds")

LIBOQS_LINES="$liboqs_lines" NATIVE_JSON="$native_json" LIBOQS_VERSION="$liboqs_version" \
  BUDGET_SECONDS="$budget_seconds" node --input-type=module -e '
import os from "node:os"
const native = JSON.parse(process.env.NATIVE_JSON)
const sizes = {
  "ML-DSA-44": ["ml-dsa-44", 1312, 2420],
  "Falcon-512": ["falcon-512", 897, 666],
  "Falcon-padded-512": ["falcon-512-padded", 897, 666],
  "SLH_DSA_PURE_SHA2_128S": ["slh-dsa-sha2-128s", 32, 7856],
  "SLH_DSA_PURE_SHA2_128F": ["slh-dsa-sha2-128f", 32, 17088],
  "SLH_DSA_PURE_SHAKE_128S": ["slh-dsa-shake-128s", 32, 7856],
  "SLH_DSA_PURE_SHAKE_128F": ["slh-dsa-shake-128f", 32, 17088]
}
const liboqs = {}
for (const line of process.env.LIBOQS_LINES.trim().split("\n")) {
  const [algorithm, operation, mean_us] = line.split(" ")
  const [scheme, public_key_bytes, signature_bytes] = sizes[algorithm]
  liboqs[scheme] ??= { scheme, public_key_bytes, signature_bytes, implementation: `liboqs ${process.env.LIBOQS_VERSION}` }
  liboqs[scheme][`${operation}_us`] = Number(mean_us)
}
const results = [
  ...native.results.map((result) => ({ ...result, implementation: "ed25519-donna / vendored blake2" })),
  ...Object.values(liboqs)
]
console.log(JSON.stringify({
  runtime: "native",
  host: os.hostname(),
  platform: `${os.platform()} ${os.arch()}`,
  cpu: os.cpus()[0]?.model,
  logical_cpu_count: os.cpus().length,
  measured_at: new Date().toISOString(),
  budget_seconds: Number(process.env.BUDGET_SECONDS),
  results,
  ed25519_batch_verify: native.ed25519_batch_verify
}, null, 2))
'
