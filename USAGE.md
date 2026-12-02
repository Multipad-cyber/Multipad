# Multi-Pad Encryption - Cross-Computer Usage Guide

## Overview

Encrypt a file on one computer and decrypt it on another, using a shared pool of one-time pads.
Each message is XORed with 5 pads chosen at random from a pool of 10,000. The metadata names 4 of them, and the receiver searches for the 5th.
Every message also replaces pad material in the pool on both sides, so **the pool changes with every message**.

---

## Setup

### 1. Build (both computers)
```bash
cargo build --release
```

### 2. Generate the pool (once, on one computer)
```bash
./target/release/multipad generate-pads --output pads
```

This creates:
- `pads/pool.bin`: 10,000 pads × 128 KiB = 1.25 GB of random data
- `pads/pool.json`: pool size, pad size and the refresh state (cursor and message count)

Options: `--count N` (number of pads), `--pad-size BYTES` (also the size of every encrypted message), `--force` (overwrite an existing pool).

**Copy the whole `pads/` folder to the receiver before any message is sent.** Both sides must start from identical copies.

### 3. One pool per direction

Every encrypt and decrypt changes the pool. If both sides sent from one shared pool, two messages encrypted at the same time would refresh the same pool bytes differently, and the pools would drift apart. Use two pools:

```bash
./target/release/multipad generate-pads --output pads_alice_to_bob
./target/release/multipad generate-pads --output pads_bob_to_alice
```

---

## Encrypting
```bash
./target/release/multipad encrypt --pads pads --input secret.txt --output msg
```

This creates `msg.encrypted` (always exactly one pad long, 128 KiB) and `msg.meta.json`. Send both.
Encrypting also refreshes the sender's pool.

The input is compressed first. The compressed size must fit in 131,020 bytes (128 KiB minus the 52-byte header). Text usually compresses 3–5×.

## Decrypting
```bash
./target/release/multipad decrypt --pads pads --input msg.encrypted --output secret.txt
```

**Rules:**
- **Decrypt every message exactly once, in the order it was sent.** Decrypting refreshes the receiver's pool to match the sender's.
- **A message decrypted out of order or twice is rejected.** The pool is left untouched, and the error says which message number was expected.
- **A lost message blocks everything after it.** The following messages can't be decrypted. Generate a new pool out-of-band.
- **Old messages can't be decrypted again later.** Their pad bytes have been overwritten. Keep the plaintext if you need it.

---

## Quick test (same computer)

Sender and receiver need separate copies of the pool:

```bash
./target/release/multipad generate-pads --output test_alice
cp -r test_alice test_bob

echo "Secret message!" > message.txt
./target/release/multipad encrypt --pads test_alice --input message.txt --output msg
./target/release/multipad decrypt --pads test_bob --input msg.encrypted --output decrypted.txt
diff message.txt decrypted.txt && cmp test_alice/pool.bin test_bob/pool.bin && echo "Success, pools in sync"
```

---

## Technical details

### Message block (one pad long, before XOR)

| Bytes | Field |
|---|---|
| 0–7 | tag: first 8 bytes of SHA-256("multipad-v2-tag" ‖ bytes 8–51) |
| 8–39 | body hash: SHA-256("multipad-v2-body" ‖ bytes 52–end) |
| 40–47 | sequence number (messages this pool had processed before this one) |
| 48–51 | compressed payload length |
| 52– | raw-deflate compressed payload, then fresh random bytes (refresh material) |

### Encryption
1. Compress the file (raw deflate, no fixed header bytes).
2. Pick 5 random pads. Reveal 4 in the metadata.
3. Fill the rest of the block after the payload with fresh random bytes.
4. Compute the body hash and the header tag, then XOR the block with the 5 pads.
5. Write the message, then write the random bytes into the pool at the refresh cursor, advance the cursor, and count the message.

### Decryption
1. Read the first 52 bytes of every pad (520 KB for 10,000 pads).
2. Try each of the 9,996 candidates for the hidden pad. Keep the one whose decrypted header has a valid 64-bit tag. This takes milliseconds.
3. Decrypt the whole block and check the body hash, which covers the payload and the refresh material.
4. Check the sequence number against the pool's message count.
5. Decompress and write the output. Then apply the same refresh as the sender.

### Why no fixed header
The old version put 12 zero bytes at the start of every message. That is 96 bits of known plaintext per message, which is enough for a ciphertext-only attack on a 100-pad pool. The tag and the hash leave only a few predictable bits: the bounded length field, the sequence number and the deflate block header.

### Refresh
Each message carries `pad_size − 52 − compressed length` bytes of new pad material, close to one full pad for short texts. The refresh cursor walks through `pool.bin` and wraps at the end. After about 10,000 short messages, every byte of the pool has been replaced once.

Caveat: refresh material travels encrypted under the old pads. An attacker who ever recovers those 5 pads learns the new material too.

### Parameters
```rust
const DEFAULT_NUM_PADS: usize = 10_000;
const DEFAULT_PAD_SIZE: usize = 128 * 1024;
const NUM_ENCRYPT_PADS: usize = 5;
const NUM_REVEAL: usize = 4;      // 1 hidden pad → 9,996 candidates
```

---

## File formats

### `.meta.json` (sent in the clear)
```json
{
  "format": 2,
  "revealed_pad_ids": [2485, 8664, 4383, 3114],
  "num_pads_used": 5,
  "pool_size": 10000,
  "pad_size": 131072
}
```
The message size is not in the metadata. It's inside the encrypted header.

### `pool.json` (local state, never send it)
```json
{
  "format": "multipad-pool-v2",
  "num_pads": 10000,
  "pad_size": 131072,
  "refresh_cursor": 0,
  "messages_processed": 0
}
```

---

## Troubleshooting

### "This is message #N … this pool has processed M messages"
Messages arrived out of order, one was skipped, or one is being decrypted a second time. Decrypt the missing messages in order. If a message is lost, generate a new pool.

### "DECRYPTION FAILED - no valid pad combination found"
The pool doesn't match the sender's. Possible causes: a different pool, a mismatched `.encrypted`/`.meta.json` pair, or pools that drifted apart (for example, both sides sent with the same pool).

### "File too large"
The compressed file exceeds the block capacity. Split it, or generate a pool with a bigger `--pad-size`.

### Old 100-pad pools (`pad_000.bin` …)
These aren't supported any more. Generate a new pool.
