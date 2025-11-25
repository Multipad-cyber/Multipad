# Multi-Pad Encryption System

## Concept

A cryptographic system that uses combinations of one-time pads to create forward secrecy and traffic analysis resistance.

## How It Works

### Core Mechanism

1. **Initialize**: Generate 100 one-time pads (OTPs), each 1MB in size
2. **Encrypt**: Select 10 random pads, XOR them together to create a keystream
3. **Optimize Search**: Reveal 7 pad IDs to receiver, hide the other 3
4. **Decrypt**: Receiver brute-forces the remaining 3 pads using verification bits

### Key Space

- **Total combinations**: C(100,10) = 17.3 trillion
- **Search space** (with 7 revealed): C(93,3) = ~127,000
- **Expected decryption time**: < 0.1 second on modern CPU

## Security Properties

### Strengths

1. **Forward Secrecy**: Replace used pads → old messages become permanently undecryptable
2. **Traffic Analysis Resistance**: All messages look identical (attacker can't tell data from new OTPs)
3. **No Metadata**: Which pads were used is hidden (found via verification bits)
4. **Key Evolution**: Can transport new OTPs encrypted with current pad combinations

### Weaknesses

1. **Initial Key Distribution**: Need to securely share initial 100MB of pad material
2. **Synchronization**: Both parties must stay in sync when replacing pads
3. **Computational Cost**: Receiver needs to search ~127,000 combinations
4. **Not Information-Theoretically Secure**: Reuses base pad material (unlike true OTP)

## Message Format

**Current implementation: 1MB encrypted block (stored with metadata in separate JSON file)**

```
┌──────────────────────────────────────┐
│   Encrypted Block (1MB = 1,048,576)  │
│  [12 zero bytes][message][padding]   │
└──────────────────────────────────────┘
```

**Metadata file** (.meta.json) contains:
- 7 revealed pad IDs
- Number of pads used (10)
- Original message size

### Inside Encrypted Block (after decryption)

```
┌──────────────┬───────────────────────────────────────┐
│ Verification │         Message + Padding             │
│  (12 bytes)  │        (1,048,564 bytes)              │
└──────────────┴───────────────────────────────────────┘
```

**Structure:**
```
[12 ZERO bytes - verification header]
[message data]
[random padding to fill to 1MB]
```

**Verification header**: 12 zero bytes (96 bits of zeros)
- With C(93,3) ≈ 127,000 search combinations and 2^96 possible bit patterns
- Expected valid combinations: 127K ÷ 2^96 ≈ **1.6 × 10^-24**
- Result: **Mathematically guaranteed unique match** (no false positives)

## Traffic Uniformity

Every encrypted block is **exactly 1MB (1,048,576 bytes)**:
- All messages padded with random data to fill 1MB
- Metadata stored separately (not transmitted as part of ciphertext)
- Constant size provides traffic analysis resistance

## Implementation Plan

### Language: Rust

**Why Rust?**
- Near-C performance for crypto operations
- Memory safety prevents implementation bugs
- Excellent parallelization (rayon crate)
- Strong crypto ecosystem
- Cross-platform

### Core Components

```
1. Pad Manager
   - Generate 100 × 1MB random pads
   - Store pads securely on disk
   - Replace individual pads
   - Validate pad integrity

2. Encryptor
   - Select 10 random pad indices
   - XOR pads together to create keystream
   - Add 12-byte (96-bit) verification header
   - Pad message to exactly 1MB with random data
   - Output: 1MB ciphertext + metadata JSON

3. Decryptor (Parallel)
   - Load 7 revealed pads from metadata
   - Multi-threaded search of C(93,3) ≈ 127K combinations
   - Check 96 verification bits (all zeros)
   - Return plaintext when unique match found

4. Message Protocol
   - Fixed 1MB block size
   - Metadata stored separately in JSON file
```

## Workflow

### Encryption
```
1. Pick 10 random pad indices from available pads
2. Load those 10 × 1MB pads from storage
3. XOR all 10 together: keystream = pad1 ⊕ pad2 ⊕ ... ⊕ pad10
4. Prepare plaintext block (1MB):
   [12 zero bytes][message][random padding to fill 1MB]

5. Encrypt: ciphertext = plaintext ⊕ keystream
6. Select 7 random pads from the 10 to reveal
7. Output:
   - Ciphertext file: 1MB encrypted block
   - Metadata JSON: revealed pad IDs, original size
```

### Decryption
```
1. Read metadata JSON to get 7 revealed pad IDs
2. Load those 7 pads from storage
3. Parallel search through C(93,3) ≈ 127,000 combinations:
   - For each combination of 3 from remaining 93 pads:
     a. XOR revealed 7 + candidate 3 together to form keystream
     b. Decrypt first 12 bytes with keystream
     c. Check if all 96 bits are zero
4. Found match → decrypt full 1MB block
5. Extract message using original size from metadata
```

### OTP Replacement (Future Enhancement)
```
Not yet implemented. Planned feature:
- Encrypt new pad data as regular message
- Use out-of-band signaling to indicate pad replacement
- Both parties synchronize pad updates
```

## Performance Targets

- **Encryption**: < 100ms (mostly I/O, loading 10MB of pads)
- **Decryption**: < 0.1 second on multi-core CPU (127K combinations)
- **Pad generation**: ~1 second per 1MB pad (limited by /dev/urandom)
- **Storage**: 100MB for pad set

## Security Considerations

1. **Pad Storage**: Store pads in encrypted form at rest
2. **Pad Generation**: Use cryptographically secure RNG (not pseudo-random)
3. **Pad Deletion**: Securely wipe replaced pads (overwrite before delete)
4. **Timing Attacks**: Constant-time comparison for verification bits
5. **Side Channels**: Be careful with cache timing during search

## Open Questions / TODOs

- [x] Decide on padding strategy → **Fixed 1MB size for all messages**
- [x] Determine optimal verification bit length → **96 bits (12 bytes) for guaranteed uniqueness**
- [x] Optimize pad reveal/hide ratio → **7 revealed, 3 hidden for fast decryption**
- [ ] Define synchronization protocol for pad replacement
- [ ] Design key derivation for initial pad distribution
- [ ] Error handling when decryption fails (no valid combination found)
- [ ] Resynchronization protocol if parties get out of sync
- [ ] Implement secure pad deletion (overwrite before removing from disk)

## Future Enhancements

- **Adaptive pad selection**: Use some pads more frequently to enable faster replacement
- **Compression**: Compress data before encryption to reduce padding waste
- **Authentication**: Add HMAC or similar to prevent tampering
- **Multi-message mode**: Encrypt multiple small messages in one 1MB block
