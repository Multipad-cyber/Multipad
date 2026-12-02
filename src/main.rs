use clap::{Parser, Subcommand};
use flate2::Compression;
use flate2::read::DeflateDecoder;
use flate2::write::DeflateEncoder;
use rand::{RngCore, thread_rng};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions};
use std::io::{BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

// ---------------------------------------------------------------- parameters

const DEFAULT_NUM_PADS: usize = 10_000;
const DEFAULT_PAD_SIZE: usize = 128 * 1024; // 128 KiB per pad
const NUM_ENCRYPT_PADS: usize = 5; // pads XORed into each message
const NUM_REVEAL: usize = 4; // pad ids named in the metadata; the rest are searched
const MAX_HIDDEN: usize = 3; // refuse metadata that would need a bigger search
const MIN_PAD_SIZE: usize = 1024;
const MAX_DECOMPRESSED: u64 = 256 * 1024 * 1024; // guard against decompression bombs

// Block layout (before XOR with the keystream), one block = one pad length:
//
//   [0..8)    tag       first 8 bytes of SHA-256("multipad-v2-tag" || block[8..52])
//   [8..40)   body hash SHA-256("multipad-v2-body" || block[52..])
//   [40..48)  sequence  number of messages this pool had processed before this one (u64 LE)
//   [48..52)  length    compressed payload length (u32 LE)
//   [52..)    body      compressed payload, then fresh random bytes
//
// The random bytes after the payload are the refresh material: after the
// message is encrypted (sender) or decrypted (receiver), both sides write them
// into the pool at the shared refresh cursor, replacing old pad bytes.
const TAG_LEN: usize = 8;
const HASH_LEN: usize = 32;
const SEQ_OFFSET: usize = TAG_LEN + HASH_LEN;
const LEN_OFFSET: usize = SEQ_OFFSET + 8;
const HEADER_SIZE: usize = LEN_OFFSET + 4;

const POOL_FORMAT: &str = "multipad-pool-v2";
const MESSAGE_FORMAT: u32 = 2;
const POOL_BIN: &str = "pool.bin";
const POOL_STATE: &str = "pool.json";

type Result<T> = std::result::Result<T, String>;
type Header = [u8; HEADER_SIZE];

// ---------------------------------------------------------------- CLI

#[derive(Parser)]
#[command(name = "multipad")]
#[command(about = "Multi-Pad Encryption System", long_about = None)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Generate a pad pool (pool.bin + pool.json) in a directory
    GeneratePads {
        /// Directory to save the pool in
        #[arg(short, long, default_value = "pads")]
        output: PathBuf,
        /// Number of pads in the pool
        #[arg(long, default_value_t = DEFAULT_NUM_PADS)]
        count: usize,
        /// Size of each pad in bytes (also the size of every encrypted message)
        #[arg(long, default_value_t = DEFAULT_PAD_SIZE)]
        pad_size: usize,
        /// Overwrite a pool that already exists in the directory
        #[arg(long)]
        force: bool,
    },
    /// Encrypt a file (advances the pool: refreshes pad bytes)
    Encrypt {
        /// Directory containing the pool
        #[arg(short, long, default_value = "pads")]
        pads: PathBuf,
        /// Input file to encrypt
        #[arg(short, long)]
        input: PathBuf,
        /// Output file (without extension)
        #[arg(short, long)]
        output: PathBuf,
    },
    /// Decrypt a file (advances the pool: messages must be decrypted once, in order)
    Decrypt {
        /// Directory containing the pool
        #[arg(short, long, default_value = "pads")]
        pads: PathBuf,
        /// Encrypted file (.encrypted)
        #[arg(short, long)]
        input: PathBuf,
        /// Output decrypted file
        #[arg(short, long)]
        output: PathBuf,
    },
}

/// Sent in the clear next to the ciphertext.
#[derive(Serialize, Deserialize)]
struct EncryptionMetadata {
    format: u32,
    revealed_pad_ids: Vec<usize>,
    num_pads_used: usize,
    pool_size: usize,
    pad_size: usize,
}

fn main() -> ExitCode {
    let cli = Cli::parse();

    let result = match cli.command {
        Commands::GeneratePads {
            output,
            count,
            pad_size,
            force,
        } => generate_pads_command(&output, count, pad_size, force),
        Commands::Encrypt {
            pads,
            input,
            output,
        } => encrypt_command(&pads, &input, &output),
        Commands::Decrypt {
            pads,
            input,
            output,
        } => decrypt_command(&pads, &input, &output),
    };

    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("\n✗ Error: {err}");
            ExitCode::FAILURE
        }
    }
}

// ---------------------------------------------------------------- pool

#[derive(Serialize, Deserialize)]
struct PoolState {
    format: String,
    num_pads: usize,
    pad_size: usize,
    /// Byte offset in pool.bin where the next refresh material is written.
    refresh_cursor: u64,
    /// Messages encrypted or decrypted with this pool so far.
    messages_processed: u64,
}

struct Pool {
    dir: PathBuf,
    state: PoolState,
}

impl Pool {
    fn bin_path(dir: &Path) -> PathBuf {
        dir.join(POOL_BIN)
    }

    fn state_path(dir: &Path) -> PathBuf {
        dir.join(POOL_STATE)
    }

    fn total_bytes(&self) -> u64 {
        (self.state.num_pads * self.state.pad_size) as u64
    }

    fn open(dir: &Path) -> Result<Pool> {
        let state_path = Self::state_path(dir);
        let json = fs::read_to_string(&state_path).map_err(|e| {
            let legacy = if dir.join("pad_000.bin").exists() {
                " This looks like an old 100-pad pool; generate a new one with generate-pads."
            } else {
                ""
            };
            format!("Failed to read {}: {e}.{legacy}", state_path.display())
        })?;
        let state: PoolState = serde_json::from_str(&json)
            .map_err(|e| format!("Invalid pool state in {}: {e}", state_path.display()))?;
        if state.format != POOL_FORMAT {
            return Err(format!(
                "{} has format '{}', expected '{POOL_FORMAT}'",
                state_path.display(),
                state.format
            ));
        }
        let pool = Pool {
            dir: dir.to_path_buf(),
            state,
        };
        let bin = Self::bin_path(dir);
        let len = fs::metadata(&bin)
            .map_err(|e| format!("Failed to read {}: {e}", bin.display()))?
            .len();
        if len != pool.total_bytes() {
            return Err(format!(
                "{} is {len} bytes, expected {} ({} pads × {} bytes)",
                bin.display(),
                pool.total_bytes(),
                pool.state.num_pads,
                pool.state.pad_size
            ));
        }
        Ok(pool)
    }

    fn open_bin(&self) -> Result<File> {
        let path = Self::bin_path(&self.dir);
        File::open(&path).map_err(|e| format!("Failed to open {}: {e}", path.display()))
    }

    fn read_at(file: &mut File, offset: u64, buf: &mut [u8]) -> Result<()> {
        file.seek(SeekFrom::Start(offset))
            .and_then(|_| file.read_exact(buf))
            .map_err(|e| format!("Failed to read pool at byte {offset}: {e}"))
    }

    /// The first HEADER_SIZE bytes of every pad, for the search.
    fn headers(&self) -> Result<Vec<Header>> {
        let mut file = self.open_bin()?;
        (0..self.state.num_pads)
            .map(|id| {
                let mut header = [0u8; HEADER_SIZE];
                Self::read_at(&mut file, (id * self.state.pad_size) as u64, &mut header)?;
                Ok(header)
            })
            .collect()
    }

    /// XOR of the full pads `pad_ids`.
    fn keystream(&self, pad_ids: &[usize]) -> Result<Vec<u8>> {
        let mut file = self.open_bin()?;
        let mut keystream = vec![0u8; self.state.pad_size];
        let mut pad = vec![0u8; self.state.pad_size];
        for &id in pad_ids {
            Self::read_at(&mut file, (id * self.state.pad_size) as u64, &mut pad)?;
            xor_into(&mut keystream, &pad);
        }
        Ok(keystream)
    }

    /// Writes `material` over the pool at the refresh cursor (wrapping at the
    /// end), advances the cursor and counts the message as processed.
    fn refresh(&mut self, material: &[u8]) -> Result<()> {
        let path = Self::bin_path(&self.dir);
        let mut file = OpenOptions::new()
            .write(true)
            .open(&path)
            .map_err(|e| format!("Failed to open {} for writing: {e}", path.display()))?;
        let total = self.total_bytes();
        let mut pos = self.state.refresh_cursor % total;
        let mut rest = material;
        while !rest.is_empty() {
            let n = rest.len().min((total - pos) as usize);
            file.seek(SeekFrom::Start(pos))
                .and_then(|_| file.write_all(&rest[..n]))
                .map_err(|e| format!("Failed to write pool at byte {pos}: {e}"))?;
            rest = &rest[n..];
            pos = (pos + n as u64) % total;
        }
        file.sync_data()
            .map_err(|e| format!("Failed to flush {}: {e}", path.display()))?;
        self.state.refresh_cursor = pos;
        self.state.messages_processed += 1;
        self.save_state()
    }

    fn save_state(&self) -> Result<()> {
        write_state(&self.dir, &self.state)
    }
}

/// Writes pool.json atomically (temp file + rename) so a crash can't leave it half-written.
fn write_state(dir: &Path, state: &PoolState) -> Result<()> {
    let path = Pool::state_path(dir);
    let tmp = dir.join(format!("{POOL_STATE}.tmp"));
    let json = serde_json::to_string_pretty(state).expect("pool state is serializable");
    fs::write(&tmp, json)
        .and_then(|_| fs::rename(&tmp, &path))
        .map_err(|e| format!("Failed to write {}: {e}", path.display()))
}

fn generate_pads_command(
    output_dir: &Path,
    num_pads: usize,
    pad_size: usize,
    force: bool,
) -> Result<()> {
    if num_pads < NUM_ENCRYPT_PADS * 2 {
        return Err(format!("--count must be at least {}", NUM_ENCRYPT_PADS * 2));
    }
    if pad_size < MIN_PAD_SIZE || pad_size > u32::MAX as usize {
        return Err(format!(
            "--pad-size must be between {MIN_PAD_SIZE} and {} bytes",
            u32::MAX
        ));
    }
    let total = num_pads
        .checked_mul(pad_size)
        .ok_or("--count × --pad-size is too large")?;

    // Regenerating replaces the shared secret: everything encrypted with the
    // old pool becomes undecryptable and the pool no longer matches the peer's.
    let existing = [POOL_BIN, POOL_STATE, "pad_000.bin"]
        .iter()
        .any(|name| output_dir.join(name).exists());
    if existing && !force {
        return Err(format!(
            "{} already contains a pad pool. Regenerating would replace it and make \
             everything encrypted with it undecryptable. Use --force to overwrite.",
            output_dir.display()
        ));
    }

    println!(
        "Generating {num_pads} pads of {pad_size} bytes each ({:.2} MB)...",
        total as f64 / (1024.0 * 1024.0)
    );
    fs::create_dir_all(output_dir)
        .map_err(|e| format!("Failed to create {}: {e}", output_dir.display()))?;
    // Drop the old state first so a half-written pool.bin is never paired with it.
    let _ = fs::remove_file(Pool::state_path(output_dir));

    let start = Instant::now();
    let bin = Pool::bin_path(output_dir);
    let file = File::create(&bin).map_err(|e| format!("Failed to create {}: {e}", bin.display()))?;
    let mut writer = BufWriter::with_capacity(4 * 1024 * 1024, file);
    let mut pad = vec![0u8; pad_size];
    let mut rng = thread_rng();
    let step = (num_pads / 10).max(1);
    for i in 0..num_pads {
        rng.fill_bytes(&mut pad);
        writer
            .write_all(&pad)
            .map_err(|e| format!("Failed to write {}: {e}", bin.display()))?;
        if (i + 1) % step == 0 {
            println!("  Generated {}/{} pads", i + 1, num_pads);
        }
    }
    writer
        .into_inner()
        .map_err(|e| e.to_string())
        .and_then(|f| f.sync_all().map_err(|e| e.to_string()))
        .map_err(|e| format!("Failed to write {}: {e}", bin.display()))?;

    write_state(
        output_dir,
        &PoolState {
            format: POOL_FORMAT.to_string(),
            num_pads,
            pad_size,
            refresh_cursor: 0,
            messages_processed: 0,
        },
    )?;

    println!("\nPad generation complete!");
    println!("  Location: {}", output_dir.display());
    println!("  Time: {:?}", start.elapsed());
    println!(
        "\nCopy the whole folder to the receiver before any message is sent. \
         Every message changes the pool, so use one pool per direction \
         (Alice→Bob and Bob→Alice)."
    );
    Ok(())
}

// ---------------------------------------------------------------- helpers

fn xor_into(dst: &mut [u8], src: &[u8]) {
    for (d, s) in dst.iter_mut().zip(src) {
        *d ^= s;
    }
}

fn header_tag(header_rest: &[u8]) -> [u8; TAG_LEN] {
    let digest = Sha256::new()
        .chain_update(b"multipad-v2-tag")
        .chain_update(header_rest)
        .finalize();
    digest[..TAG_LEN].try_into().unwrap()
}

fn header_is_valid(header: &Header) -> bool {
    header_tag(&header[TAG_LEN..]) == header[..TAG_LEN]
}

fn body_hash(body: &[u8]) -> [u8; HASH_LEN] {
    Sha256::new()
        .chain_update(b"multipad-v2-body")
        .chain_update(body)
        .finalize()
        .into()
}

fn compress(data: &[u8]) -> Result<Vec<u8>> {
    // Raw deflate: no zlib/gzip header, so no fixed bytes at the start of the payload.
    let mut encoder = DeflateEncoder::new(Vec::new(), Compression::best());
    encoder
        .write_all(data)
        .and_then(|_| encoder.finish())
        .map_err(|e| format!("Compression failed: {e}"))
}

fn decompress(data: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    DeflateDecoder::new(data)
        .take(MAX_DECOMPRESSED + 1)
        .read_to_end(&mut out)
        .map_err(|e| format!("Decompression failed: {e}"))?;
    if out.len() as u64 > MAX_DECOMPRESSED {
        return Err(format!("Decompressed message exceeds {MAX_DECOMPRESSED} bytes"));
    }
    Ok(out)
}

/// Appends `suffix` to the full file name (unlike `with_extension`, which
/// would turn `report.v2` into `report.encrypted`).
fn with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(suffix);
    PathBuf::from(name)
}

fn strip_encrypted_ext(path: &Path) -> PathBuf {
    if path.extension().is_some_and(|ext| ext == "encrypted") {
        path.with_extension("")
    } else {
        path.to_path_buf()
    }
}

/// `out` -> (`out.encrypted`, `out.meta.json`).
fn output_paths(output_base: &Path) -> (PathBuf, PathBuf) {
    let base = strip_encrypted_ext(output_base);
    (
        with_suffix(&base, ".encrypted"),
        with_suffix(&base, ".meta.json"),
    )
}

/// `msg.encrypted` -> `msg.meta.json`.
fn metadata_path_for(encrypted_file: &Path) -> PathBuf {
    with_suffix(&strip_encrypted_ext(encrypted_file), ".meta.json")
}

// ---------------------------------------------------------------- encrypt

fn encrypt_command(pad_dir: &Path, input_file: &Path, output_base: &Path) -> Result<()> {
    println!("\n{}", "=".repeat(70));
    println!("ENCRYPTING FILE");
    println!("{}", "=".repeat(70));

    let mut pool = Pool::open(pad_dir)?;
    let pad_size = pool.state.pad_size;
    let num_pads = pool.state.num_pads;
    println!(
        "\nPool: {num_pads} pads × {pad_size} bytes, message #{}",
        pool.state.messages_processed
    );

    println!("\nReading input file: {}", input_file.display());
    let plaintext = fs::read(input_file)
        .map_err(|e| format!("Failed to read input file {}: {e}", input_file.display()))?;
    let payload = compress(&plaintext)?;
    println!(
        "  File size: {} bytes, compressed: {} bytes",
        plaintext.len(),
        payload.len()
    );
    let capacity = pad_size - HEADER_SIZE;
    if payload.len() > capacity {
        return Err(format!(
            "File too large: {} bytes compressed, a message holds at most {capacity}",
            payload.len()
        ));
    }

    // Random pads; `sample` returns them in random order, so the first
    // NUM_REVEAL are a random subset to reveal.
    let mut rng = thread_rng();
    let selected = rand::seq::index::sample(&mut rng, num_pads, NUM_ENCRYPT_PADS).into_vec();
    let revealed_ids = selected[..NUM_REVEAL].to_vec();

    // Build the block: header, payload, then fresh random refresh material.
    let mut block = vec![0u8; pad_size];
    let payload_end = HEADER_SIZE + payload.len();
    block[HEADER_SIZE..payload_end].copy_from_slice(&payload);
    rng.fill_bytes(&mut block[payload_end..]);
    let refresh_material = block[payload_end..].to_vec();
    block[SEQ_OFFSET..LEN_OFFSET].copy_from_slice(&pool.state.messages_processed.to_le_bytes());
    block[LEN_OFFSET..HEADER_SIZE].copy_from_slice(&(payload.len() as u32).to_le_bytes());
    let hash = body_hash(&block[HEADER_SIZE..]);
    block[TAG_LEN..SEQ_OFFSET].copy_from_slice(&hash);
    let tag = header_tag(&block[TAG_LEN..HEADER_SIZE]);
    block[..TAG_LEN].copy_from_slice(&tag);

    println!("\nEncrypting with {NUM_ENCRYPT_PADS} pads...");
    let start = Instant::now();
    let mut ciphertext = block;
    xor_into(&mut ciphertext, &pool.keystream(&selected)?);
    println!("  Done in {:?}", start.elapsed());
    println!("  Revealed pad IDs: {:?}", revealed_ids);
    println!("  Hidden pad count: {}", NUM_ENCRYPT_PADS - NUM_REVEAL);

    let (ciphertext_path, meta_path) = output_paths(output_base);
    fs::write(&ciphertext_path, &ciphertext)
        .map_err(|e| format!("Failed to write {}: {e}", ciphertext_path.display()))?;
    let metadata = EncryptionMetadata {
        format: MESSAGE_FORMAT,
        revealed_pad_ids: revealed_ids,
        num_pads_used: NUM_ENCRYPT_PADS,
        pool_size: num_pads,
        pad_size,
    };
    let meta_json = serde_json::to_string_pretty(&metadata).expect("metadata is serializable");
    fs::write(&meta_path, meta_json)
        .map_err(|e| format!("Failed to write {}: {e}", meta_path.display()))?;

    // Only after the message is safely written: refresh the sender's pool the
    // same way the receiver will after decrypting.
    pool.refresh(&refresh_material)?;
    println!("  Refreshed {} pool bytes", refresh_material.len());

    println!("\n{}", "=".repeat(70));
    println!("ENCRYPTION COMPLETE");
    println!("{}", "=".repeat(70));
    println!("Ciphertext: {}", ciphertext_path.display());
    println!("Metadata:   {}", meta_path.display());
    println!("{}", "=".repeat(70));
    Ok(())
}

// ---------------------------------------------------------------- decrypt

fn validate_metadata(metadata: &EncryptionMetadata, pool: &PoolState) -> Result<()> {
    if metadata.format != MESSAGE_FORMAT {
        return Err(format!(
            "Message format {} is not supported (expected {MESSAGE_FORMAT})",
            metadata.format
        ));
    }
    if metadata.pad_size != pool.pad_size || metadata.pool_size != pool.num_pads {
        return Err(format!(
            "Message was made with {} pads × {} bytes, this pool has {} × {}",
            metadata.pool_size, metadata.pad_size, pool.num_pads, pool.pad_size
        ));
    }
    let revealed = metadata.revealed_pad_ids.len();
    if metadata.num_pads_used > pool.num_pads
        || revealed > metadata.num_pads_used
        || metadata.num_pads_used - revealed > MAX_HIDDEN
    {
        return Err(format!(
            "Metadata is inconsistent: {revealed} revealed of {} used (pool has {} pads, \
             at most {MAX_HIDDEN} hidden supported)",
            metadata.num_pads_used, pool.num_pads
        ));
    }
    for (i, &id) in metadata.revealed_pad_ids.iter().enumerate() {
        if id >= pool.num_pads {
            return Err(format!(
                "Metadata reveals pad {id}, but the pool only has 0..{}",
                pool.num_pads
            ));
        }
        if metadata.revealed_pad_ids[..i].contains(&id) {
            return Err(format!("Metadata reveals pad {id} twice"));
        }
    }
    Ok(())
}

fn decrypt_command(pad_dir: &Path, encrypted_file: &Path, output_file: &Path) -> Result<()> {
    println!("\n{}", "=".repeat(70));
    println!("DECRYPTING FILE");
    println!("{}", "=".repeat(70));

    let mut pool = Pool::open(pad_dir)?;
    let pad_size = pool.state.pad_size;

    let meta_path = metadata_path_for(encrypted_file);
    println!("\nLoading metadata: {}", meta_path.display());
    let meta_json = fs::read_to_string(&meta_path)
        .map_err(|e| format!("Failed to read metadata {}: {e}", meta_path.display()))?;
    let metadata: EncryptionMetadata = serde_json::from_str(&meta_json)
        .map_err(|e| format!("Invalid metadata in {}: {e}", meta_path.display()))?;
    validate_metadata(&metadata, &pool.state)?;
    println!("  Revealed pads: {:?}", metadata.revealed_pad_ids);

    println!("\nLoading ciphertext: {}", encrypted_file.display());
    let ciphertext = fs::read(encrypted_file).map_err(|e| {
        format!(
            "Failed to read ciphertext {}: {e}",
            encrypted_file.display()
        )
    })?;
    if ciphertext.len() != pad_size {
        return Err(format!(
            "Ciphertext is {} bytes, expected {pad_size} (truncated or not a multipad file?)",
            ciphertext.len()
        ));
    }

    println!("\nLoading pad headers ({HEADER_SIZE} bytes each)...");
    let header_start = Instant::now();
    let pad_headers = pool.headers()?;
    println!(
        "  Loaded {} bytes in {:?}",
        pad_headers.len() * HEADER_SIZE,
        header_start.elapsed()
    );

    let revealed = &metadata.revealed_pad_ids;
    let num_hidden = metadata.num_pads_used - revealed.len();
    let search_space = binomial(pool.state.num_pads - revealed.len(), num_hidden);
    println!("\nSearching {search_space} combinations...");

    // PHASE 1: parallel search over the headers only.
    let start = Instant::now();
    let ciphertext_header: Header = ciphertext[..HEADER_SIZE].try_into().unwrap();
    let (hidden, tried) = find_hidden_pads(&pad_headers, revealed, num_hidden, &ciphertext_header);
    let search_time = start.elapsed();

    let Some(hidden) = hidden else {
        return Err(format!(
            "DECRYPTION FAILED - no valid pad combination found after {tried} tries. \
             Either {} doesn't hold the sender's pool, the .encrypted/.meta.json pair \
             don't belong together, or the pools are out of sync (a message was skipped, \
             decrypted twice, or decrypted out of order).",
            pad_dir.display()
        ));
    };

    let mut found_pads = revealed.clone();
    found_pads.extend_from_slice(&hidden);
    println!("  Found pad combination: {:?}", found_pads);
    println!("  Search time: {search_time:?} ({tried} of {search_space} combinations tried)");
    let throughput = tried as f64 / search_time.as_secs_f64().max(1e-9);
    println!("  Throughput: {throughput:.0} combinations/sec");

    // PHASE 2: full decrypt and verification of the whole block.
    let mut block = ciphertext;
    xor_into(&mut block, &pool.keystream(&found_pads)?);
    if body_hash(&block[HEADER_SIZE..])[..] != block[TAG_LEN..SEQ_OFFSET] {
        return Err("DECRYPTION FAILED - the message body doesn't match its hash \
                    (ciphertext corrupted in transit?). The pool was not changed."
            .to_string());
    }
    let sequence = u64::from_le_bytes(block[SEQ_OFFSET..LEN_OFFSET].try_into().unwrap());
    if sequence != pool.state.messages_processed {
        return Err(format!(
            "This is message #{sequence} of the sender's pool, but this pool has processed \
             {} messages. Messages must be decrypted exactly once, in the order they were \
             sent. The pool was not changed.",
            pool.state.messages_processed
        ));
    }
    let payload_len = u32::from_le_bytes(block[LEN_OFFSET..HEADER_SIZE].try_into().unwrap()) as usize;
    if payload_len > pad_size - HEADER_SIZE {
        return Err(format!("Message claims a payload of {payload_len} bytes, which doesn't fit"));
    }
    let payload_end = HEADER_SIZE + payload_len;
    let message = decompress(&block[HEADER_SIZE..payload_end])?;
    println!("  Message #{sequence}: {} bytes ({payload_len} compressed)", message.len());

    fs::write(output_file, &message)
        .map_err(|e| format!("Failed to write {}: {e}", output_file.display()))?;

    pool.refresh(&block[payload_end..])?;
    println!("  Refreshed {} pool bytes", pad_size - payload_end);

    println!("\n{}", "=".repeat(70));
    println!("DECRYPTION COMPLETE");
    println!("{}", "=".repeat(70));
    println!("Output: {}", output_file.display());
    println!("{}", "=".repeat(70));
    Ok(())
}

/// Searches for the hidden pads whose headers, XORed with the revealed pads'
/// headers and the ciphertext header, give a header with a valid tag.
/// Returns the hidden pad ids (if found) and roughly how many combinations were tried.
fn find_hidden_pads(
    pad_headers: &[Header],
    revealed_ids: &[usize],
    num_hidden: usize,
    ciphertext_header: &Header,
) -> (Option<Vec<usize>>, usize) {
    // Fold the revealed pads in once; what remains is removed by the hidden pads.
    let mut target = *ciphertext_header;
    for &pad_id in revealed_ids {
        xor_into(&mut target, &pad_headers[pad_id]);
    }
    if num_hidden == 0 {
        return (header_is_valid(&target).then(Vec::new), 1);
    }

    let candidates: Vec<usize> = (0..pad_headers.len())
        .filter(|id| !revealed_ids.contains(id))
        .collect();
    let n = candidates.len();
    let tried = AtomicUsize::new(0);

    // Parallel over the first hidden pad; the rest are enumerated in order.
    let found = (0..n).into_par_iter().find_map_any(|first| {
        let mut header = target;
        xor_into(&mut header, &pad_headers[candidates[first]]);
        let mut chosen = vec![candidates[first]];
        let hit = search_rest(
            pad_headers,
            &candidates,
            first + 1,
            num_hidden - 1,
            &header,
            &mut chosen,
        );
        tried.fetch_add(binomial(n - first - 1, num_hidden - 1), Ordering::Relaxed);
        hit
    });
    (found, tried.into_inner())
}

fn search_rest(
    pad_headers: &[Header],
    candidates: &[usize],
    start: usize,
    remaining: usize,
    header: &Header,
    chosen: &mut Vec<usize>,
) -> Option<Vec<usize>> {
    if remaining == 0 {
        return header_is_valid(header).then(|| chosen.clone());
    }
    for i in start..candidates.len() {
        let mut next = *header;
        xor_into(&mut next, &pad_headers[candidates[i]]);
        chosen.push(candidates[i]);
        if let Some(hit) = search_rest(pad_headers, candidates, i + 1, remaining - 1, &next, chosen)
        {
            return Some(hit);
        }
        chosen.pop();
    }
    None
}

fn binomial(n: usize, k: usize) -> usize {
    if k > n {
        return 0;
    }
    let k = k.min(n - k);
    let mut result: u128 = 1;
    for i in 0..k {
        result = result * (n - i) as u128 / (i + 1) as u128;
    }
    result.min(usize::MAX as u128) as usize
}

// ---------------------------------------------------------------- tests

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("multipad-test-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn copy_pool(from: &Path, to: &Path) {
        fs::create_dir_all(to).unwrap();
        for name in [POOL_BIN, POOL_STATE] {
            fs::copy(from.join(name), to.join(name)).unwrap();
        }
    }

    #[test]
    fn output_names_keep_dots() {
        assert_eq!(
            output_paths(Path::new("out/report.v2")),
            (
                PathBuf::from("out/report.v2.encrypted"),
                PathBuf::from("out/report.v2.meta.json")
            )
        );
        assert_eq!(
            metadata_path_for(Path::new("a/msg.encrypted")),
            PathBuf::from("a/msg.meta.json")
        );
    }

    #[test]
    fn binomial_values() {
        assert_eq!(binomial(93, 3), 129_766);
        assert_eq!(binomial(9_996, 1), 9_996);
        assert_eq!(binomial(9_997, 2), 49_965_006);
    }

    #[test]
    fn messages_roundtrip_in_order_and_keep_pools_in_sync() {
        let dir = temp_dir("roundtrip");
        let alice = dir.join("alice");
        let bob = dir.join("bob");
        generate_pads_command(&alice, 200, 4096, false).unwrap();
        assert!(
            generate_pads_command(&alice, 200, 4096, false).is_err(),
            "must not overwrite a pool silently"
        );
        copy_pool(&alice, &bob);

        let messages: [&[u8]; 3] = [b"first message\n", b"second", &[7u8; 3000]];
        for (i, msg) in messages.iter().enumerate() {
            let input = dir.join(format!("in{i}"));
            fs::write(&input, msg).unwrap();
            encrypt_command(&alice, &input, &dir.join(format!("m{i}"))).unwrap();
        }

        // Out of order: message 1 before message 0 must fail and leave Bob's pool alone.
        let out = dir.join("out");
        let before = fs::read(bob.join(POOL_BIN)).unwrap();
        assert!(decrypt_command(&bob, &dir.join("m1.encrypted"), &out).is_err());
        assert_eq!(fs::read(bob.join(POOL_BIN)).unwrap(), before);

        for (i, msg) in messages.iter().enumerate() {
            decrypt_command(&bob, &dir.join(format!("m{i}.encrypted")), &out).unwrap();
            assert_eq!(&fs::read(&out).unwrap()[..], *msg);
        }
        assert_eq!(
            fs::read(alice.join(POOL_BIN)).unwrap(),
            fs::read(bob.join(POOL_BIN)).unwrap(),
            "pools must match after every message is processed"
        );
        assert_ne!(fs::read(bob.join(POOL_BIN)).unwrap(), before);

        // Decrypting the same message twice must fail.
        assert!(decrypt_command(&bob, &dir.join("m0.encrypted"), &out).is_err());

        // A different pool must fail.
        let other = dir.join("other");
        generate_pads_command(&other, 200, 4096, false).unwrap();
        let input = dir.join("in_x");
        fs::write(&input, b"x").unwrap();
        encrypt_command(&alice, &input, &dir.join("mx")).unwrap();
        assert!(decrypt_command(&other, &dir.join("mx.encrypted"), &out).is_err());

        fs::remove_dir_all(&dir).unwrap();
    }
}
