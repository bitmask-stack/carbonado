//! BIP39 mnemonic persistence and Carbonado master-key derivation for the CLI.
//!
//! Stored mnemonics live at [`mnemonic_path`] (override with `CARBONADO_MNEMONIC_PATH`).
//! Plaintext on disk with mode `0600` on Unix — no encryption in this layer.
//!
//! First encrypted encode without `--master` auto-generates a 24-word mnemonic here unless one
//! already exists (`ensure_mnemonic`).

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use carbonado::crypto::derive_subkey;
use rand::rngs::SysRng;
use rand_core::TryRng;
use talents_bip39::{English, Entropy, Mnemonic};

const BIP39_MASTER_LABEL: &str = "bip39-master";

/// Default config-relative filename for the persisted English BIP39 mnemonic.
pub const MNEMONIC_FILENAME: &str = "mnemonic";

/// Default word count for auto-generated mnemonics.
pub const DEFAULT_AUTO_MNEMONIC_WORDS: usize = 24;

/// Result of first-time mnemonic creation during an encrypt operation.
pub struct MnemonicInitNotice {
    pub path: PathBuf,
    pub mnemonic: Mnemonic<English>,
}

/// Resolve the on-disk path for the persisted mnemonic.
///
/// Precedence: `CARBONADO_MNEMONIC_PATH` → XDG-style config dir (`directories` crate).
/// Returns `Err` when no home/config dir is available and the env override is unset
/// (no `.expect` in production paths).
pub fn mnemonic_path() -> Result<PathBuf, String> {
    if let Ok(p) = std::env::var("CARBONADO_MNEMONIC_PATH") {
        return Ok(PathBuf::from(p));
    }
    let proj =
        directories::ProjectDirs::from("com", "bitmask-stack", "carbonado").ok_or_else(|| {
            "home directory required for default mnemonic path; set CARBONADO_MNEMONIC_PATH"
                .to_string()
        })?;
    Ok(proj.config_dir().join(MNEMONIC_FILENAME))
}

pub fn mnemonic_exists() -> bool {
    mnemonic_path().map(|p| p.is_file()).unwrap_or(false)
}

/// Generate a new English BIP39 mnemonic (`word_count` must be 12, 15, 18, 21, or 24).
///
/// Entropy is 16, 20, 24, 28, or 32 bytes from `SysRng` (rand 0.10.4, getrandom 0.4).
/// `SysRng` implements `TryRng`, not infallible `Rng`; `try_fill_bytes` is the fallible fill.
pub fn generate_mnemonic(word_count: usize) -> Result<Mnemonic<English>, String> {
    let len = entropy_len(word_count)?;
    let mut entropy = [0u8; 32];
    SysRng
        .try_fill_bytes(&mut entropy[..len])
        .map_err(|e| e.to_string())?;
    let entropy = Entropy::from_slice(&entropy[..len]).map_err(|e| e.to_string())?;
    Ok(Mnemonic::<English>::new_from_entropy(entropy))
}

/// Parse and validate an English BIP39 mnemonic phrase.
pub fn parse_mnemonic(words: &[String]) -> Result<Mnemonic<English>, String> {
    if words.is_empty() {
        return Err("mnemonic must contain at least one word".into());
    }
    let phrase = words.join(" ");
    Mnemonic::<English>::new_from_phrase(&phrase).map_err(|e| e.to_string())
}

/// Create and persist a mnemonic when none exists (used before first encrypted encode).
pub fn ensure_mnemonic() -> Result<Option<MnemonicInitNotice>, String> {
    if mnemonic_exists() {
        return Ok(None);
    }
    let mnemonic = generate_mnemonic(DEFAULT_AUTO_MNEMONIC_WORDS)?;
    let path = save_mnemonic(&mnemonic, false)?;
    Ok(Some(MnemonicInitNotice { path, mnemonic }))
}

/// Write mnemonic to [`mnemonic_path`] (fails if file exists unless `force`).
pub fn save_mnemonic(mnemonic: &Mnemonic<English>, force: bool) -> Result<PathBuf, String> {
    let path = mnemonic_path()?;
    if path.exists() && !force {
        return Err(format!(
            "mnemonic already exists at {}; use --force to overwrite or `carbonado key import`",
            path.display()
        ));
    }
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let phrase = mnemonic.to_phrase();
    write_mnemonic_file(&path, phrase.as_str())?;
    Ok(path)
}

/// Load persisted mnemonic from disk.
pub fn load_mnemonic() -> Result<Mnemonic<English>, String> {
    let path = mnemonic_path()?;
    let raw = fs::read_to_string(&path)
        .map_err(|e| format!("failed to read mnemonic at {}: {e}", path.display()))?;
    let phrase = raw.trim();
    if phrase.is_empty() {
        return Err(format!("mnemonic file at {} is empty", path.display()));
    }
    Mnemonic::<English>::new_from_phrase(phrase)
        .map_err(|e| format!("invalid mnemonic in {}: {e}", path.display()))
}

/// Derive the 32-byte Carbonado master key from a BIP39 mnemonic (empty BIP39 passphrase).
pub fn master_from_mnemonic(mnemonic: &Mnemonic<English>) -> Result<[u8; 32], String> {
    let seed = mnemonic.to_seed(None).map_err(|e| e.to_string())?;
    master_from_bip39_seed(seed.as_slice())
}

/// Derive master from stored mnemonic file.
pub fn master_from_stored_mnemonic() -> Result<[u8; 32], String> {
    master_from_mnemonic(&load_mnemonic()?)
}

/// Domain-separated derivation: `HMAC-SHA512(bip39_seed, "carbonado-v2/bip39-master")` → first 32 bytes.
fn master_from_bip39_seed(seed: &[u8]) -> Result<[u8; 32], String> {
    let derived = derive_subkey(seed, BIP39_MASTER_LABEL).map_err(|e| e.to_string())?;
    let mut master = [0u8; 32];
    master.copy_from_slice(&derived[..32]);
    Ok(master)
}

fn validate_word_count(count: usize) -> Result<(), String> {
    match count {
        12 | 15 | 18 | 21 | 24 => Ok(()),
        _ => Err("word count must be 12, 15, 18, 21, or 24".into()),
    }
}

/// BIP39 entropy length for an accepted word count. Any other count or length is an error.
fn entropy_len(word_count: usize) -> Result<usize, String> {
    validate_word_count(word_count)?;
    match word_count {
        12 => Ok(16),
        15 => Ok(20),
        18 => Ok(24),
        21 => Ok(28),
        24 => Ok(32),
        _ => Err("word count must be 12, 15, 18, 21, or 24".into()),
    }
}

fn write_mnemonic_file(path: &Path, phrase: &str) -> Result<(), String> {
    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(path)
        .map_err(|e| e.to_string())?;
    file.write_all(phrase.as_bytes())
        .and_then(|_| file.write_all(b"\n"))
        .map_err(|e| e.to_string())?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).map_err(|e| e.to_string())?;
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn master_derivation_is_deterministic() {
        let mnemonic = Mnemonic::<English>::new_from_phrase(
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
        )
        .unwrap();
        let a = master_from_mnemonic(&mnemonic).unwrap();
        let b = master_from_mnemonic(&mnemonic).unwrap();
        assert_eq!(a, b);
        assert_ne!(a, [0u8; 32]);
    }

    #[test]
    fn generate_mnemonic_accepts_standard_word_counts() {
        for words in [12_usize, 15, 18, 21, 24] {
            let mnemonic = generate_mnemonic(words).unwrap();
            assert_eq!(mnemonic.word_count().words(), words);
            let entropy_len = mnemonic.entropy().as_bytes().len();
            assert!(
                matches!(entropy_len, 16 | 20 | 24 | 28 | 32),
                "entropy length {entropy_len} for {words} words"
            );
            let phrase = mnemonic.to_phrase();
            let parsed = parse_mnemonic(
                &phrase
                    .split_whitespace()
                    .map(str::to_string)
                    .collect::<Vec<_>>(),
            )
            .unwrap();
            assert_eq!(parsed.word_count().words(), words);
            assert_eq!(parsed.to_phrase().as_str(), phrase.as_str());
        }
    }

    #[test]
    fn generate_mnemonic_rejects_other_word_counts() {
        for words in [0_usize, 1, 11, 13, 16, 23, 25, 27, 33] {
            let err = generate_mnemonic(words).unwrap_err();
            assert_eq!(err, "word count must be 12, 15, 18, 21, or 24");
        }
    }
}
