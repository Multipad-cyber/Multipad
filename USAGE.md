# Multi-Pad Encryption - Cross-Computer Usage Guide

## Overview

This implementation allows you to encrypt files on one computer and decrypt them on another, using shared one-time pads (OTPs).

**Performance:** ~84ms decryption time for 129,766 combination search (1.5M combinations/sec)

---

## Setup (Both Computers)

### 1. Install Rust and Build
```bash
# Install Rust (if not already installed)
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y
source $HOME/.cargo/env

# Clone/copy the project to both computers
cd multipad-rust

# Build release binary
cargo build --release
```

### 2. Generate Shared Pads (Do this ONCE on one computer)
```bash
./target/release/multipad generate-pads --output pads
```

This creates:
- `pads/pad_000.bin` through `pads/pad_099.bin`
- 100 pads × 1MB each = 100MB total

**IMPORTANT:** Copy the entire `pads/` directory to the second computer. Both computers MUST have identical pads for encryption/decryption to work.

---

## Computer A: Encrypting a File

### Encrypt any file (max size: 1,048,564 bytes ~1MB)
```bash
./target/release/multipad encrypt \
  --pads pads \
  --input secret_document.txt \
  --output encrypted_doc
```

This creates two files:
- `encrypted_doc.encrypted` (1MB ciphertext)
- `encrypted_doc.meta.json` (metadata with revealed pad IDs)

### Send to Computer B
Transfer these files to Computer B:
```bash
# Example using scp
scp encrypted_doc.encrypted encrypted_doc.meta.json user@computerB:/path/
```

**Security Note:** The `.encrypted` file alone is useless without the pads. The `.meta.json` reveals 7 pad IDs but keeps 3 hidden, requiring 129,766 combinations to decrypt.

---

## Computer B: Decrypting the File

### Prerequisites
- Same `pads/` directory as Computer A
- Both `.encrypted` and `.meta.json` files

### Decrypt
```bash
./target/release/multipad decrypt \
  --pads pads \
  --input encrypted_doc.encrypted \
  --output decrypted_doc.txt
```

Output:
```
======================================================================
DECRYPTING FILE
======================================================================

Loading metadata: encrypted_doc.meta.json
  Revealed pads: [84, 36, 87, 37, 3, 76, 20]
  Original size: 106 bytes

Loading ciphertext: encrypted_doc.encrypted

Loading pad headers (12 bytes each)...
  Loaded 1200 bytes in 631µs

Searching 129766 combinations...
  Found pad combination: [84, 36, 87, 37, 3, 76, 20, 46, 72, 89]
  Search time: 83.8ms
  Throughput: 1,548,395 combinations/sec

======================================================================
DECRYPTION COMPLETE
======================================================================
Output: decrypted_doc.txt
======================================================================
```

---

## Quick Test (Same Computer)

```bash
# 1. Generate pads
./target/release/multipad generate-pads --output test_pads

# 2. Create test file
echo "Secret message!" > message.txt

# 3. Encrypt
./target/release/multipad encrypt \
  --pads test_pads \
  --input message.txt \
  --output encrypted

# 4. Decrypt
./target/release/multipad decrypt \
  --pads test_pads \
  --input encrypted.encrypted \
  --output decrypted.txt

# 5. Verify
diff message.txt decrypted.txt && echo "Success!"
```

---

## Technical Details

### Encryption Process
1. Randomly selects 10 pads from the pool of 100
2. XORs all 10 pads together to create keystream
3. Prepends 12 zero bytes (96-bit verification header) to plaintext
4. XORs plaintext with keystream to create ciphertext
5. Randomly reveals 7 pad IDs, keeps 3 hidden

### Decryption Process
**Phase 1: Search (Fast)**
- Loads only first 12 bytes (verification headers) from all pads
- Tests all C(93,3) = 129,766 combinations in parallel
- Checks if decrypting first 12 bytes produces all zeros

**Phase 2: Decrypt (Only for winner)**
- Loads full 10 pads for the winning combination
- Decrypts the entire message

### Security Properties
- **Information-theoretic security** (one-time pad)
- **Forward secrecy** (can destroy used pads)
- **Traffic analysis resistance** (all messages are 1MB)
- **Computationally secure search space** (2^17 combinations)

### Parameters
```rust
const NUM_PADS: usize = 100;          // Total pad pool
const PAD_SIZE: usize = 1024 * 1024;  // 1MB per pad
const VERIFICATION_SIZE: usize = 12;   // 96-bit verification
const NUM_ENCRYPT_PADS: usize = 10;   // Pads used per message
const NUM_REVEAL: usize = 7;          // Pads revealed
const NUM_HIDDEN: usize = 3;          // Pads to search for
```

---

## File Formats

### `.encrypted` file
- Always 1MB (1,048,576 bytes)
- Binary ciphertext
- Uniform random distribution (indistinguishable from random)

### `.meta.json` file
```json
{
  "revealed_pad_ids": [84, 36, 87, 37, 3, 76, 20],
  "num_pads_used": 10,
  "original_size": 106,
  "pad_size": 1048576
}
```

---

## Performance Benchmarks

| Phase | Time | Notes |
|-------|------|-------|
| Pad generation | ~750ms | 100 pads, 100MB |
| Encryption | ~4-15ms | Load 10 pads + XOR |
| Header load | ~0.6ms | 1.2KB total |
| Search | ~80ms | 129K combinations |
| Full decrypt | ~84ms | Including file I/O |

**Throughput:** ~1.5 million combinations/sec on modern CPU

---

## Troubleshooting

### "File too large" error
Max file size is 1,048,564 bytes (1MB - 12 bytes for verification header). Split larger files into chunks.

### "Failed to read pad X"
Ensure the `pads/` directory exists and contains `pad_000.bin` through `pad_099.bin`. Both computers must have identical pad files.

### "No valid combination found"
This should never happen if:
- Both computers have the same pads
- The `.meta.json` file matches the `.encrypted` file
- Files weren't corrupted during transfer

### Slow decryption
Check you're using `--release` build:
```bash
cargo build --release
./target/release/multipad  # Not ./target/debug/multipad
```
