// Native measurements the JS runner cannot make: Ed25519-Blake2b batch verification
// (ed25519_sign_open_batch, which the binding does not expose) and Winternitz over the
// vendored C Blake2b, byte-compatible with winternitz.mjs.
//
// Build and run with native.sh. Prints JSON on stdout.
//   native                                    run the benchmarks
//   native verify-wots <w16|w256c> <signature-hex> <message-hex> <public-key-hex>
//                                             exit 0 if the signature verifies

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#if defined(__APPLE__)
#include <stdlib.h>
#define fill_random(p, n) arc4random_buf((p), (n))
#else
#include <sys/random.h>
static void fill_random(void *p, size_t n) {
  if (getrandom(p, n, 0) != (ssize_t)n) abort();
}
#endif

#include "../../ed25519-donna/ed25519.h"
#include "blake2.h"

void ed25519_randombytes_unsafe(void *out, size_t outlen) { fill_random(out, outlen); }

static double now_seconds(void) {
  struct timespec t;
  clock_gettime(CLOCK_MONOTONIC, &t);
  return t.tv_sec + t.tv_nsec / 1e9;
}

static double budget_seconds = 2.0;

// Runs operation(i, context) for at least budget_seconds and 16 calls; returns mean seconds per call.
static double time_operation(void (*operation)(size_t, void *), void *context) {
  for (size_t i = 0; i < 3; i++) operation(i, context);
  size_t count = 0;
  double started = now_seconds(), elapsed;
  do {
    for (size_t j = 0; j < 16; j++) operation(count++, context);
    elapsed = now_seconds() - started;
  } while (elapsed < budget_seconds);
  return elapsed / count;
}

// ---- Winternitz, mirroring winternitz.mjs ----

#define N 16

typedef struct {
  const char *name;
  int w, log_w, message_digit_count, checksum_digit_count, grind;
} wots_parameters;

static const wots_parameters WOTS_W16 = {"wots-w16", 16, 4, 32, 3, 0};
static const wots_parameters WOTS_W256C = {"wots-w256-grind", 256, 8, 16, 0, 1};

static int chain_count(const wots_parameters *p) {
  return p->message_digit_count + p->checksum_digit_count;
}
static size_t signature_length(const wots_parameters *p) {
  return chain_count(p) * N + (p->grind ? N : 0);
}

static void hash(uint8_t *out, size_t out_length, const uint8_t *in, size_t in_length) {
  blake2b(out, out_length, in, in_length, NULL, 0);
}

static void chain(uint8_t out[N], const uint8_t x[N], int chain_index, int start, int steps,
                  const uint8_t pub_seed[N]) {
  uint8_t input[N + 2 + N];
  memcpy(input, pub_seed, N);
  input[N] = (uint8_t)chain_index;
  memcpy(input + N + 2, x, N);
  for (int step = start; step < start + steps; step++) {
    input[N + 1] = (uint8_t)step;
    hash(input + N + 2, N, input, sizeof input);
  }
  memcpy(out, input + N + 2, N);
}

static void derive(uint8_t out[N], const uint8_t seed[32], uint8_t tag, int has_index, int index) {
  uint8_t input[34];
  memcpy(input, seed, 32);
  input[32] = tag;
  input[33] = (uint8_t)index;
  hash(out, N, input, has_index ? 34 : 33);
}

static void message_digits(int *digits, const wots_parameters *p, const uint8_t pub_seed[N],
                           const uint8_t *counter, const uint8_t message[32]) {
  uint8_t input[N + N + 32], digest[N];
  size_t length = 0;
  memcpy(input, pub_seed, N);
  length += N;
  if (counter) {
    memcpy(input + length, counter, N);
    length += N;
  }
  memcpy(input + length, message, 32);
  length += 32;
  hash(digest, N, input, length);
  for (int i = 0; i < p->message_digit_count; i++) {
    digits[i] = p->log_w == 8 ? digest[i] : (i & 1 ? digest[i >> 1] & 0x0f : digest[i >> 1] >> 4);
  }
  if (p->checksum_digit_count) {
    int checksum = 0;
    for (int i = 0; i < p->message_digit_count; i++) checksum += p->w - 1 - digits[i];
    for (int i = 0; i < p->checksum_digit_count; i++) {
      int shift = (p->checksum_digit_count - 1 - i) * p->log_w;
      digits[p->message_digit_count + i] = (checksum >> shift) & (p->w - 1);
    }
  }
}

static int digit_sum(const int *digits, int count) {
  int sum = 0;
  for (int i = 0; i < count; i++) sum += digits[i];
  return sum;
}

static int grind_target(const wots_parameters *p) {
  return p->message_digit_count * (p->w - 1) / 2;
}

static void wots_keygen(uint8_t public_key[2 * N], const wots_parameters *p, const uint8_t seed[32]) {
  uint8_t pub_seed[N], secret[N], commit_input[N + 35 * N];
  derive(pub_seed, seed, 0x70, 0, 0);
  memcpy(commit_input, pub_seed, N);
  for (int i = 0; i < chain_count(p); i++) {
    derive(secret, seed, 0x73, 1, i);
    chain(commit_input + N + i * N, secret, i, 0, p->w - 1, pub_seed);
  }
  memcpy(public_key, pub_seed, N);
  hash(public_key + N, N, commit_input, N + chain_count(p) * N);
}

static void wots_sign(uint8_t *signature, const wots_parameters *p, const uint8_t message[32],
                      const uint8_t seed[32]) {
  uint8_t pub_seed[N], secret[N];
  int digits[35];
  size_t offset = 0;
  derive(pub_seed, seed, 0x70, 0, 0);
  if (p->grind) {
    uint8_t counter[N] = {0};
    for (uint32_t attempt = 0;; attempt++) {
      counter[0] = attempt;
      counter[1] = attempt >> 8;
      counter[2] = attempt >> 16;
      counter[3] = attempt >> 24;
      message_digits(digits, p, pub_seed, counter, message);
      if (digit_sum(digits, p->message_digit_count) == grind_target(p)) break;
    }
    memcpy(signature, counter, N);
    offset = N;
  } else {
    message_digits(digits, p, pub_seed, NULL, message);
  }
  for (int i = 0; i < chain_count(p); i++) {
    derive(secret, seed, 0x73, 1, i);
    chain(signature + offset + i * N, secret, i, 0, digits[i], pub_seed);
  }
}

static int wots_verify(const uint8_t *signature, const wots_parameters *p, const uint8_t message[32],
                       const uint8_t public_key[2 * N]) {
  const uint8_t *pub_seed = public_key;
  uint8_t commit_input[N + 35 * N], commit[N];
  int digits[35];
  size_t offset = 0;
  if (p->grind) {
    message_digits(digits, p, pub_seed, signature, message);
    if (digit_sum(digits, p->message_digit_count) != grind_target(p)) return 0;
    offset = N;
  } else {
    message_digits(digits, p, pub_seed, NULL, message);
  }
  memcpy(commit_input, pub_seed, N);
  for (int i = 0; i < chain_count(p); i++) {
    chain(commit_input + N + i * N, signature + offset + i * N, i, digits[i], p->w - 1 - digits[i],
          pub_seed);
  }
  hash(commit, N, commit_input, N + chain_count(p) * N);
  uint8_t difference = 0;
  for (int i = 0; i < N; i++) difference |= commit[i] ^ public_key[N + i];
  return difference == 0;
}

// ---- benchmark operations ----

#define MESSAGE_COUNT 256

typedef struct {
  uint8_t messages[MESSAGE_COUNT][32];
  ed25519_secret_key secret_key;
  ed25519_public_key public_key;
  ed25519_signature signatures[MESSAGE_COUNT];
  const unsigned char *message_pointers[MESSAGE_COUNT], *key_pointers[MESSAGE_COUNT],
      *signature_pointers[MESSAGE_COUNT];
  size_t message_lengths[MESSAGE_COUNT];
  int valid[MESSAGE_COUNT];
  size_t batch_size;
} ed25519_context;

static void ed25519_sign_operation(size_t i, void *c) {
  ed25519_context *x = c;
  ed25519_signature signature;
  ed25519_sign(x->messages[i % MESSAGE_COUNT], 32, x->secret_key, x->public_key, signature);
}

static void ed25519_verify_operation(size_t i, void *c) {
  ed25519_context *x = c;
  size_t k = i % MESSAGE_COUNT;
  if (ed25519_sign_open(x->messages[k], 32, x->public_key, x->signatures[k]) != 0) abort();
}

static void ed25519_batch_operation(size_t i, void *c) {
  ed25519_context *x = c;
  size_t start = (i * x->batch_size) % (MESSAGE_COUNT - x->batch_size + 1);
  if (ed25519_sign_open_batch(x->message_pointers + start, x->message_lengths + start,
                              x->key_pointers + start, x->signature_pointers + start, x->batch_size,
                              x->valid + start) != 0)
    abort();
}

typedef struct {
  const wots_parameters *p;
  uint8_t seed[32], public_key[2 * N];
  uint8_t messages[MESSAGE_COUNT][32];
  uint8_t signatures[MESSAGE_COUNT][35 * N + N];
} wots_context;

static void wots_sign_operation(size_t i, void *c) {
  wots_context *x = c;
  uint8_t signature[35 * N + N];
  wots_sign(signature, x->p, x->messages[i % MESSAGE_COUNT], x->seed);
}

static void wots_verify_operation(size_t i, void *c) {
  wots_context *x = c;
  size_t k = i % MESSAGE_COUNT;
  if (!wots_verify(x->signatures[k], x->p, x->messages[k], x->public_key)) abort();
}

static void print_result(const char *scheme, size_t public_key_bytes, size_t signature_bytes,
                         double sign_seconds, double verify_seconds, int last) {
  printf("    {\"scheme\": \"%s\", \"public_key_bytes\": %zu, \"signature_bytes\": %zu, "
         "\"sign_us\": %.2f, \"verify_us\": %.2f}%s\n",
         scheme, public_key_bytes, signature_bytes, sign_seconds * 1e6, verify_seconds * 1e6,
         last ? "" : ",");
}

static int hex_decode(uint8_t *out, size_t out_length, const char *hex) {
  if (strlen(hex) != out_length * 2) return 0;
  for (size_t i = 0; i < out_length; i++) {
    unsigned value;
    if (sscanf(hex + 2 * i, "%2x", &value) != 1) return 0;
    out[i] = (uint8_t)value;
  }
  return 1;
}

int main(int argc, char **argv) {
  if (argc == 6 && strcmp(argv[1], "verify-wots") == 0) {
    const wots_parameters *p = strcmp(argv[2], "w16") == 0 ? &WOTS_W16 : &WOTS_W256C;
    uint8_t signature[35 * N + N], message[32], public_key[2 * N];
    if (!hex_decode(signature, signature_length(p), argv[3]) || !hex_decode(message, 32, argv[4]) ||
        !hex_decode(public_key, 2 * N, argv[5]))
      return 2;
    return wots_verify(signature, p, message, public_key) ? 0 : 1;
  }
  if (argc == 3 && strcmp(argv[1], "--budget-seconds") == 0) budget_seconds = atof(argv[2]);

  static ed25519_context e;
  fill_random(e.secret_key, sizeof e.secret_key);
  ed25519_publickey(e.secret_key, e.public_key);
  for (size_t i = 0; i < MESSAGE_COUNT; i++) {
    fill_random(e.messages[i], 32);
    ed25519_sign(e.messages[i], 32, e.secret_key, e.public_key, e.signatures[i]);
    e.message_pointers[i] = e.messages[i];
    e.key_pointers[i] = e.public_key;
    e.signature_pointers[i] = e.signatures[i];
    e.message_lengths[i] = 32;
  }

  printf("{\n  \"results\": [\n");
  print_result("ed25519-blake2b", 32, 64, time_operation(ed25519_sign_operation, &e),
               time_operation(ed25519_verify_operation, &e), 0);

  static wots_context w16, w256c;
  wots_context *wots[] = {&w16, &w256c};
  const wots_parameters *wots_parameter_sets[] = {&WOTS_W16, &WOTS_W256C};
  for (int s = 0; s < 2; s++) {
    wots_context *x = wots[s];
    x->p = wots_parameter_sets[s];
    fill_random(x->seed, 32);
    wots_keygen(x->public_key, x->p, x->seed);
    for (size_t i = 0; i < MESSAGE_COUNT; i++) {
      fill_random(x->messages[i], 32);
      wots_sign(x->signatures[i], x->p, x->messages[i], x->seed);
    }
    print_result(x->p->name, 2 * N, signature_length(x->p), time_operation(wots_sign_operation, x),
                 time_operation(wots_verify_operation, x), s == 1);
  }

  printf("  ],\n  \"ed25519_batch_verify\": [\n");
  const size_t batch_sizes[] = {1, 2, 4, 8, 16, 32, 64, 128, 256};
  const size_t batch_size_count = sizeof batch_sizes / sizeof batch_sizes[0];
  for (size_t b = 0; b < batch_size_count; b++) {
    e.batch_size = batch_sizes[b];
    double seconds = time_operation(ed25519_batch_operation, &e);
    printf("    {\"batch_size\": %zu, \"per_signature_us\": %.2f}%s\n", e.batch_size,
           seconds * 1e6 / e.batch_size, b + 1 == batch_size_count ? "" : ",");
  }
  printf("  ]\n}\n");
  return 0;
}
