# Multi-Pad Encryption System

## Concept

A cryptographic system that uses combinations of one-time pads to create forward secrecy and traffic analysis resistance.

## How It Works

### Core Mechanism

1. **Initialize**: Generate 100 one-time pads (OTPs), each 1MB in size
2. **Encrypt**: Select 10 random pads, XOR them together to create a keystream
3. **Optimize Search**: Reveal 5 pad IDs to receiver, hide the other 5
4. **Decrypt**: Receiver brute-forces the remaining 5 pads using verification bits

### Key Space

- **Total combinations**: C(100,10) = 17.3 trillion
- **Search space** (with 5 revealed): C(95,5) = ~68 million
- **Expected decryption time**: < 1 second on modern CPU

## Security Properties

### Strengths

1. **Forward Secrecy**: Replace used pads → old messages become permanently undecryptable
2. **Traffic Analysis Resistance**: All messages look identical (attacker can't tell data from new OTPs)
3. **No Metadata**: Which pads were used is hidden (found via verification bits)
4. **Key Evolution**: Can transport new OTPs encrypted with current pad combinations

### Weaknesses

1. **Initial Key Distribution**: Need to securely share initial 100MB of pad material
2. **Synchronization**: Both parties must stay in sync when replacing pads
3. **Computational Cost**: Receiver needs to search ~68 million combinations
4. **Not Information-Theoretically Secure**: Reuses base pad material (unlike true OTP)

## Message Format

**All messages are exactly the same size: 1MB + 13 bytes + 5 bytes header = 1,048,594 bytes**

```
┌────────────────┬──────────────────────────────────────┐
│  5 Pad IDs     │   Encrypted Block (1MB + 13 bytes)   │
│   (5 bytes)    │      (1,048,589 bytes)                │
└────────────────┴──────────────────────────────────────┘
```

### Inside Encrypted Block (after decryption)

```
┌──────────────┬────────┬───────────────────────────────────────┐
│ Verification │  Type  │         Payload Area                  │
│  (100 bits)  │(1 bit) │  (1MB + 3 padding bits)               │
└──────────────┴────────┴───────────────────────────────────────┘
```

**For Regular Messages:**
```
[100 ZERO bits - verification]
[1 bit - type = 0]
[3 bits - padding to byte boundary]
[message data]
[random padding to fill space]
[100 RANDOM bits - filler to match OTP message size]
```

**For New OTP Messages:**
```
[100 ZERO bits - verification]
[1 bit - type = 1]
[3 bits - padding to byte boundary]
[8 bits - pad_id to replace]
[full 1MB (8,388,608 bits) of new OTP data]
```

**Verification bits**: Set to `0x00000000000000000000000000` (100 zero bits)
- With C(95,5) ≈ 68 million search combinations and 2^100 possible bit patterns
- Expected valid combinations: 68M ÷ 2^100 ≈ **1.36 × 10^-23**
- Result: **Mathematically guaranteed unique match** (no false positives)

**Type bit**:
- `0` = Regular message (includes 100 random bits at end as filler)
- `1` = New OTP replacement (includes full 1MB new OTP)

## Traffic Uniformity (Solved)

Every transmission is **exactly 1,048,594 bytes**:
- Regular messages: padded with random data + **100 random bits filler** at end
- OTP replacement messages: contain full 1MB new OTP
- Both message types are identical in size
- Attacker cannot distinguish message types by size
- Perfect traffic analysis resistance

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
   - Add 100-bit verification header + type bit
   - Pad message to exactly 1MB with random data
   - Output: [5 pad IDs][1MB ciphertext]

3. Decryptor (Parallel)
   - Load 5 revealed pads
   - Multi-threaded search of C(95,5) ≈ 68M combinations
   - Check 100 verification bits (all zeros)
   - Return plaintext when unique match found

4. Message Protocol
   - Fixed 1MB block size (perfect traffic uniformity)
   - Type bit distinguishes data vs OTP replacement
   - Synchronization protocol for pad replacement
```

## Workflow

### Encryption
```
1. Pick 10 random pad indices from available pads
2. Load those 10 × 1MB pads from storage
3. XOR all 10 together: keystream = pad1 ⊕ pad2 ⊕ ... ⊕ pad10
4. Prepare plaintext block (1MB + 13 bytes):

   For regular message:
   [100 zero bits][type bit=0][3 padding bits][message][random padding][100 random bits filler]

   For OTP replacement:
   [100 zero bits][type bit=1][3 padding bits][pad_id: 8 bits][new 1MB OTP data]

5. Encrypt: ciphertext = plaintext ⊕ keystream
6. Output: [5 revealed pad IDs][encrypted block]
   Total: exactly 1,048,594 bytes
```

### Decryption
```
1. Read 5 revealed pad IDs from message header (5 bytes)
2. Load those 5 pads from storage
3. Parallel search through C(95,5) ≈ 68 million combinations:
   - For each combination of 5 from remaining 95 pads:
     a. XOR revealed 5 + candidate 5 together to form keystream
     b. Decrypt first 100 bits with keystream
     c. Check if all 100 bits are zero
4. Found match → decrypt full block (1MB + 13 bytes)
5. Check type bit (bit 101):
   - 0: extract message data (strip padding and 100 random filler bits at end)
   - 1: extract pad_id and new OTP data
```

### OTP Replacement
```
Sender:
1. Generate new 1MB random OTP data
2. Prepare block:
   [100 zero bits][type=1][3 padding bits][pad_id: 8 bits][new 1MB OTP data]
   Total: 1MB + 13 bytes
3. Encrypt with 10 pads (reveal 5 IDs)
4. Send encrypted message
5. Replace local pad #X with new data

Receiver:
1. Decrypt message (finds correct combination via 100-bit verification)
2. Read type bit = 1
3. Extract pad_id (next 8 bits after padding)
4. Extract new 1MB OTP data
5. Replace local pad #pad_id with received data
6. Both sides now synchronized with new pad
```

## Performance Targets

- **Encryption**: < 100ms (mostly I/O, loading 10MB of pads)
- **Decryption**: < 1 second on multi-core CPU, < 0.1s on GPU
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
- [x] Determine optimal verification bit length → **100 bits for guaranteed uniqueness**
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
