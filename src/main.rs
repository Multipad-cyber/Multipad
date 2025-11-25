use clap::{Parser, Subcommand};
use rand::{Rng, thread_rng};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::Instant;

const NUM_PADS: usize = 100;
const PAD_SIZE: usize = 1024 * 1024; // 1MB pads
const VERIFICATION_SIZE: usize = 12; // 96 bits = 12 bytes
const NUM_ENCRYPT_PADS: usize = 10;
const NUM_REVEAL: usize = 7;
const NUM_HIDDEN: usize = 3;

#[derive(Parser)]
#[command(name = "multipad")]
#[command(about = "Multi-Pad Encryption System", long_about = None)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Generate and save OTP pads to disk
    GeneratePads {
        /// Directory to save pads
        #[arg(short, long, default_value = "pads")]
        output: PathBuf,
    },
    /// Encrypt a file
    Encrypt {
        /// Directory containing pads
        #[arg(short, long, default_value = "pads")]
        pads: PathBuf,
        /// Input file to encrypt
        #[arg(short, long)]
        input: PathBuf,
        /// Output file (without extension)
        #[arg(short, long)]
        output: PathBuf,
    },
    /// Decrypt a file
    Decrypt {
        /// Directory containing pads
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

#[derive(Serialize, Deserialize)]
struct EncryptionMetadata {
    revealed_pad_ids: Vec<usize>,
    num_pads_used: usize,
    original_size: usize,
    pad_size: usize,
}

fn main() {
    let cli = Cli::parse();

    match cli.command {
        Commands::GeneratePads { output } => {
            generate_pads_command(&output);
        }
        Commands::Encrypt { pads, input, output } => {
            encrypt_command(&pads, &input, &output);
        }
        Commands::Decrypt { pads, input, output } => {
            decrypt_command(&pads, &input, &output);
        }
    }
}

fn generate_pads_command(output_dir: &Path) {
    println!("Generating {} pads of {} bytes each...", NUM_PADS, PAD_SIZE);

    // Create output directory
    fs::create_dir_all(output_dir).expect("Failed to create output directory");

    let start = Instant::now();

    // Generate and save each pad
    for i in 0..NUM_PADS {
        let pad = generate_single_pad();
        let pad_path = output_dir.join(format!("pad_{:03}.bin", i));
        fs::write(&pad_path, &pad).expect("Failed to write pad");

        if (i + 1) % 10 == 0 {
            println!("  Generated {}/{} pads", i + 1, NUM_PADS);
        }
    }

    let elapsed = start.elapsed();
    let total_size = NUM_PADS * PAD_SIZE;

    println!("\nPad generation complete!");
    println!("  Location: {}", output_dir.display());
    println!("  Total size: {:.2} MB", total_size as f64 / (1024.0 * 1024.0));
    println!("  Time: {:?}", elapsed);
}

fn generate_single_pad() -> Vec<u8> {
    let mut rng = thread_rng();
    (0..PAD_SIZE).map(|_| rng.r#gen::<u8>()).collect()
}

fn load_pad(pad_dir: &Path, pad_id: usize) -> Vec<u8> {
    let pad_path = pad_dir.join(format!("pad_{:03}.bin", pad_id));
    fs::read(&pad_path).expect(&format!("Failed to read pad {}", pad_id))
}

fn load_pad_header(pad_dir: &Path, pad_id: usize) -> Vec<u8> {
    let pad_path = pad_dir.join(format!("pad_{:03}.bin", pad_id));
    let mut file = File::open(&pad_path).expect(&format!("Failed to open pad {}", pad_id));
    let mut header = vec![0u8; VERIFICATION_SIZE];
    file.read_exact(&mut header).expect("Failed to read pad header");
    header
}

fn encrypt_command(pad_dir: &Path, input_file: &Path, output_base: &Path) {
    println!("\n{}", "=".repeat(70));
    println!("ENCRYPTING FILE");
    println!("{}", "=".repeat(70));

    // Read input file
    println!("\nReading input file: {}", input_file.display());
    let plaintext = fs::read(input_file).expect("Failed to read input file");
    let original_size = plaintext.len();
    println!("  File size: {} bytes", original_size);

    if original_size > PAD_SIZE - VERIFICATION_SIZE {
        panic!("File too large! Max size: {} bytes", PAD_SIZE - VERIFICATION_SIZE);
    }

    // Select random pads
    println!("\nSelecting {} random pads...", NUM_ENCRYPT_PADS);
    let mut rng = thread_rng();
    let mut selected_pads: Vec<usize> = (0..NUM_PADS).collect();
    for i in 0..NUM_ENCRYPT_PADS {
        let j = rng.gen_range(i..NUM_PADS);
        selected_pads.swap(i, j);
    }
    let selected_pads: Vec<usize> = selected_pads[..NUM_ENCRYPT_PADS].to_vec();

    // Load selected pads and create keystream
    println!("Loading pads and creating keystream...");
    let start = Instant::now();
    let mut keystream = vec![0u8; PAD_SIZE];
    for &pad_id in &selected_pads {
        let pad = load_pad(pad_dir, pad_id);
        for i in 0..PAD_SIZE {
            keystream[i] ^= pad[i];
        }
    }
    println!("  Done in {:?}", start.elapsed());

    // Prepare plaintext: [12 zero bytes] + [message] + [padding]
    let mut plaintext_padded = vec![0u8; PAD_SIZE];
    for (i, &byte) in plaintext.iter().enumerate() {
        plaintext_padded[VERIFICATION_SIZE + i] = byte;
    }

    // Encrypt
    println!("\nEncrypting...");
    let ciphertext: Vec<u8> = plaintext_padded.iter()
        .zip(keystream.iter())
        .map(|(p, k)| p ^ k)
        .collect();

    // Select revealed pads
    let mut revealed = selected_pads.clone();
    for i in 0..NUM_REVEAL {
        let j = rng.gen_range(i..NUM_ENCRYPT_PADS);
        revealed.swap(i, j);
    }
    let revealed_ids = revealed[..NUM_REVEAL].to_vec();

    println!("  Revealed pad IDs: {:?}", revealed_ids);
    println!("  Hidden pad count: {}", NUM_HIDDEN);

    // Save ciphertext
    let ciphertext_path = output_base.with_extension("encrypted");
    fs::write(&ciphertext_path, &ciphertext).expect("Failed to write ciphertext");

    // Save metadata
    let metadata = EncryptionMetadata {
        revealed_pad_ids: revealed_ids,
        num_pads_used: NUM_ENCRYPT_PADS,
        original_size,
        pad_size: PAD_SIZE,
    };
    let meta_path = output_base.with_extension("meta.json");
    let meta_json = serde_json::to_string_pretty(&metadata).unwrap();
    fs::write(&meta_path, meta_json).expect("Failed to write metadata");

    println!("\n{}", "=".repeat(70));
    println!("ENCRYPTION COMPLETE");
    println!("{}", "=".repeat(70));
    println!("Ciphertext: {}", ciphertext_path.display());
    println!("Metadata:   {}", meta_path.display());
    println!("{}", "=".repeat(70));
}

fn decrypt_command(pad_dir: &Path, encrypted_file: &Path, output_file: &Path) {
    println!("\n{}", "=".repeat(70));
    println!("DECRYPTING FILE");
    println!("{}", "=".repeat(70));

    // Load metadata
    let meta_path = encrypted_file.with_extension("meta.json");
    println!("\nLoading metadata: {}", meta_path.display());
    let meta_json = fs::read_to_string(&meta_path).expect("Failed to read metadata");
    let metadata: EncryptionMetadata = serde_json::from_str(&meta_json).unwrap();

    println!("  Revealed pads: {:?}", metadata.revealed_pad_ids);
    println!("  Original size: {} bytes", metadata.original_size);

    // Load ciphertext
    println!("\nLoading ciphertext: {}", encrypted_file.display());
    let ciphertext = fs::read(encrypted_file).expect("Failed to read ciphertext");

    // Load pad headers (first 12 bytes only) for fast search
    println!("\nLoading pad headers (12 bytes each)...");
    let header_start = Instant::now();
    let pad_headers: Vec<Vec<u8>> = (0..NUM_PADS)
        .map(|i| load_pad_header(pad_dir, i))
        .collect();
    println!("  Loaded {} bytes in {:?}", NUM_PADS * VERIFICATION_SIZE, header_start.elapsed());

    // Calculate search space
    let remaining = NUM_PADS - NUM_REVEAL;
    let search_space = binomial(remaining, NUM_HIDDEN);
    println!("\nSearching {} combinations...", search_space);

    // Decrypt (parallel search)
    let start = Instant::now();
    let result = decrypt_parallel(pad_dir, &pad_headers, &metadata.revealed_pad_ids, &ciphertext);
    let elapsed = start.elapsed();

    match result {
        Some((found_pads, plaintext)) => {
            println!("  Found pad combination: {:?}", found_pads);
            println!("  Search time: {:?}", elapsed);

            let throughput = search_space as f64 / elapsed.as_secs_f64();
            println!("  Throughput: {:.0} combinations/sec", throughput);

            // Extract original message
            let message = &plaintext[..metadata.original_size];

            // Save decrypted file
            fs::write(output_file, message).expect("Failed to write decrypted file");

            println!("\n{}", "=".repeat(70));
            println!("DECRYPTION COMPLETE");
            println!("{}", "=".repeat(70));
            println!("Output: {}", output_file.display());
            println!("{}", "=".repeat(70));
        }
        None => {
            println!("\n✗ DECRYPTION FAILED - No valid pad combination found!");
        }
    }
}

fn decrypt_parallel(
    pad_dir: &Path,
    pad_headers: &[Vec<u8>],
    revealed_ids: &[usize],
    ciphertext: &[u8],
) -> Option<(Vec<usize>, Vec<u8>)> {
    // Get candidate pads (all except revealed)
    let candidates: Vec<usize> = (0..NUM_PADS)
        .filter(|id| !revealed_ids.contains(id))
        .collect();

    // Generate all combinations of hidden pads
    let combinations: Vec<Vec<usize>> = generate_combinations(&candidates, NUM_HIDDEN);

    // PHASE 1: Parallel search using verification bits only (12 bytes from headers)
    combinations.par_iter()
        .find_map_any(|hidden_pads| {
            // Combine revealed + hidden pads
            let mut all_pads = revealed_ids.to_vec();
            all_pads.extend_from_slice(hidden_pads);

            // Create keystream for verification using headers (12 bytes only!)
            let mut keystream_verify = vec![0u8; VERIFICATION_SIZE];
            for &pad_id in &all_pads {
                for i in 0..VERIFICATION_SIZE {
                    keystream_verify[i] ^= pad_headers[pad_id][i];
                }
            }

            // Decrypt verification bytes
            let mut verification = vec![0u8; VERIFICATION_SIZE];
            for i in 0..VERIFICATION_SIZE {
                verification[i] = ciphertext[i] ^ keystream_verify[i];
            }

            // Check if all 96 bits are zero
            if verification != vec![0u8; 12] {
                return None;
            }

            // PHASE 2: Found valid combination! Now load full pads and decrypt message
            let mut keystream_full = vec![0u8; PAD_SIZE];
            for &pad_id in &all_pads {
                let pad = load_pad(pad_dir, pad_id);
                for i in 0..PAD_SIZE {
                    keystream_full[i] ^= pad[i];
                }
            }

            // Decrypt full plaintext
            let plaintext: Vec<u8> = ciphertext.iter()
                .zip(keystream_full.iter())
                .map(|(c, k)| c ^ k)
                .collect();

            // Extract message (skip 12-byte verification header)
            let message = plaintext[VERIFICATION_SIZE..].to_vec();

            Some((all_pads, message))
        })
}

fn generate_combinations(items: &[usize], k: usize) -> Vec<Vec<usize>> {
    if k == 0 {
        return vec![vec![]];
    }
    if items.is_empty() {
        return vec![];
    }

    let mut result = Vec::new();

    fn backtrack(
        items: &[usize],
        k: usize,
        start: usize,
        current: &mut Vec<usize>,
        result: &mut Vec<Vec<usize>>,
    ) {
        if current.len() == k {
            result.push(current.clone());
            return;
        }

        for i in start..items.len() {
            current.push(items[i]);
            backtrack(items, k, i + 1, current, result);
            current.pop();
        }
    }

    backtrack(items, k, 0, &mut Vec::new(), &mut result);
    result
}

fn binomial(n: usize, k: usize) -> usize {
    if k > n {
        return 0;
    }
    if k == 0 || k == n {
        return 1;
    }

    let k = k.min(n - k);
    let mut result = 1;
    for i in 0..k {
        result = result * (n - i) / (i + 1);
    }
    result
}
