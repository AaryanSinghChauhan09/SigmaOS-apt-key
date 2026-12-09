//! SigmaOS-apt-key — GPG keyring fingerprint management.
//!
//! SigmaOS-native component's `apt-key`: manages the trusted keyring used to verify
//! package signatures — adding, listing, and removing keys by fingerprint or
//! key id. This is the mechanism layer: it stores key records and validates
//! fingerprint shapes; actual cryptographic verification is delegated to the
//! caller (separation of mechanism and policy).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::collections::BTreeMap;
use std::fmt;

/// Errors raised by this component.
#[derive(Debug, thiserror::Error)]
pub enum ComponentError {
    /// The fingerprint/key-id was not well-formed.
    #[error("invalid fingerprint: {0}")]
    InvalidFingerprint(String),
    /// The key is already present in the keyring.
    #[error("key already present: {0}")]
    Duplicate(String),
    /// The key was not found in the keyring.
    #[error("key not found: {0}")]
    NotFound(String),
    /// A short key id matched more than one key.
    #[error("ambiguous key id: {0}")]
    Ambiguous(String),
    /// Filesystem failure during persistence.
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    /// A malformed line in the keyring file (1-based line number).
    #[error("corrupt keyring line {0}")]
    CorruptLine(usize),
}

/// Result alias for component operations.
pub type ComponentResult<T> = Result<T, ComponentError>;

/// Trust level assigned to a key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Trust {
    /// Never trusted / revoked (lowest).
    Never,
    /// Marginal trust.
    Marginal,
    /// Fully trusted.
    Full,
    /// Ultimately trusted (root of trust, highest).
    Ultimate,
}

impl fmt::Display for Trust {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Trust::Ultimate => "ultimate",
            Trust::Full => "full",
            Trust::Marginal => "marginal",
            Trust::Never => "never",
        })
    }
}

impl std::str::FromStr for Trust {
    type Err = ();
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_ascii_lowercase().as_str() {
            "ultimate" => Ok(Trust::Ultimate),
            "full" => Ok(Trust::Full),
            "marginal" => Ok(Trust::Marginal),
            "never" => Ok(Trust::Never),
            _ => Err(()),
        }
    }
}

/// One keyring entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Key {
    /// 40-hex-char primary fingerprint (lowercased).
    pub fingerprint: String,
    /// Optional 16-hex-char long key id (last 16 of fingerprint).
    pub key_id: Option<String>,
    /// Trust level.
    pub trust: Trust,
    /// Free-form comment (e.g. key owner / source).
    pub comment: String,
}

/// A keyring: fingerprint → Key. `BTreeMap` keeps listing deterministic.
#[derive(Debug, Default)]
pub struct Keyring {
    keys: BTreeMap<String, Key>,
}

impl Keyring {
    /// Empty keyring.
    pub fn new() -> Self {
        Self::default()
    }

    /// Strip `0x`, whitespace and colons, lowercase — the shared
    /// normalisation for fingerprints and key ids.
    fn normalize_hex(raw: &str) -> String {
        raw.trim()
            .trim_start_matches("0x")
            .chars()
            .filter(|c| !c.is_whitespace() && *c != ':')
            .collect::<String>()
            .to_lowercase()
    }

    /// Validate and normalise a fingerprint to lowercase 40-hex.
    /// Accepts optional `0x` prefix and spaces/colons between groups.
    pub fn normalize_fingerprint(raw: &str) -> ComponentResult<String> {
        let lower = Self::normalize_hex(raw);
        if lower.len() == 40 && lower.chars().all(|c| c.is_ascii_hexdigit()) {
            Ok(lower)
        } else {
            Err(ComponentError::InvalidFingerprint(raw.to_string()))
        }
    }

    /// Resolve a fingerprint *or* key id to a canonical fingerprint,
    /// like gpg/apt-key: a 40-hex fingerprint matches exactly; a shorter
    /// hex string (4–39 chars, e.g. the 16-hex long key id) matches the
    /// fingerprint suffix and must be unique.
    pub fn resolve(&self, raw: &str) -> ComponentResult<String> {
        let hex = Self::normalize_hex(raw);
        if hex.is_empty() || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(ComponentError::InvalidFingerprint(raw.to_string()));
        }
        if hex.len() == 40 {
            return if self.keys.contains_key(&hex) {
                Ok(hex)
            } else {
                Err(ComponentError::NotFound(hex))
            };
        }
        if hex.len() < 4 {
            return Err(ComponentError::InvalidFingerprint(raw.to_string()));
        }
        let matches: Vec<&String> = self.keys.keys().filter(|fp| fp.ends_with(&hex)).collect();
        match matches.as_slice() {
            [] => Err(ComponentError::NotFound(hex)),
            [fp] => Ok((*fp).clone()),
            _ => Err(ComponentError::Ambiguous(hex)),
        }
    }

    /// Derive the 16-char long key id from a 40-char fingerprint.
    pub fn key_id_of(fingerprint: &str) -> String {
        fingerprint
            .chars()
            .rev()
            .take(16)
            .collect::<String>()
            .chars()
            .rev()
            .collect()
    }

    /// Add a key. `fingerprint` may be in any accepted form.
    pub fn add(
        &mut self,
        fingerprint: &str,
        trust: Trust,
        comment: &str,
    ) -> ComponentResult<String> {
        let fp = Self::normalize_fingerprint(fingerprint)?;
        if self.keys.contains_key(&fp) {
            return Err(ComponentError::Duplicate(fp));
        }
        let kid = Some(Self::key_id_of(&fp));
        self.keys.insert(
            fp.clone(),
            Key {
                fingerprint: fp.clone(),
                key_id: kid,
                trust,
                comment: comment.to_string(),
            },
        );
        Ok(fp)
    }

    /// Remove a key by fingerprint or key id (any accepted form).
    pub fn remove(&mut self, fingerprint: &str) -> ComponentResult<()> {
        let fp = self.resolve(fingerprint)?;
        self.keys
            .remove(&fp)
            .map(|_| ())
            .ok_or(ComponentError::NotFound(fp))
    }

    /// Look up a key by fingerprint or key id.
    pub fn get(&self, fingerprint: &str) -> Option<&Key> {
        let fp = self.resolve(fingerprint).ok()?;
        self.keys.get(&fp)
    }

    /// Update a key's trust level by fingerprint or key id.
    pub fn set_trust(&mut self, fingerprint: &str, trust: Trust) -> ComponentResult<()> {
        let fp = self.resolve(fingerprint)?;
        let k = self
            .keys
            .get_mut(&fp)
            .ok_or(ComponentError::NotFound(fp.clone()))?;
        k.trust = trust;
        Ok(())
    }

    /// All keys sorted by fingerprint.
    pub fn list(&self) -> Vec<&Key> {
        self.keys.values().collect()
    }

    /// Keys at or above a trust level.
    pub fn trusted(&self, min: Trust) -> Vec<&Key> {
        self.keys.values().filter(|k| k.trust >= min).collect()
    }

    /// Number of keys.
    pub fn len(&self) -> usize {
        self.keys.len()
    }

    /// Whether empty.
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    /// Persist the keyring to `path` (one `fingerprint<TAB>trust<TAB>comment`
    /// line per key, comments flattened to spaces).
    pub fn save_to(&self, path: &std::path::Path) -> std::io::Result<()> {
        let mut out = String::new();
        for k in self.list() {
            let comment = k.comment.replace(['\t', '\n', '\r'], " ");
            out.push_str(&format!("{}\t{}\t{}\n", k.fingerprint, k.trust, comment));
        }
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(path, out)
    }

    /// Load a keyring written by [`Keyring::save_to`]. A missing file
    /// yields an empty keyring; malformed lines are rejected.
    pub fn load_from(path: &std::path::Path) -> Result<Self, ComponentError> {
        let mut ring = Keyring::new();
        let text = match std::fs::read_to_string(path) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(ring),
            Err(e) => return Err(ComponentError::Io(e)),
        };
        for (lineno, line) in text.lines().enumerate() {
            let bad = || ComponentError::CorruptLine(lineno + 1);
            let fields: Vec<&str> = line.split('\t').collect();
            let [fp, trust, comment @ ..] = fields.as_slice() else {
                return Err(bad());
            };
            if fp.is_empty() {
                return Err(bad());
            }
            let trust: Trust = trust.parse().map_err(|_| bad())?;
            ring.keys.insert(
                (*fp).to_string(),
                Key {
                    fingerprint: (*fp).to_string(),
                    key_id: Some(Keyring::key_id_of(fp)),
                    trust,
                    comment: comment.join(" "),
                },
            );
        }
        Ok(ring)
    }
}

// ---------- trusted.gpg.d directory layout ----------

/// On-disk format of a keyring file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyFormat {
    /// ASCII-armored (`-----BEGIN PGP ...`).
    Armored,
    /// Binary OpenPGP packet stream.
    Binary,
    /// Empty or unrecognized content.
    Unknown,
}

/// A keyring file discovered in a `trusted.gpg.d`-style directory.
#[derive(Debug, Clone)]
pub struct KeyringFile {
    /// Full path.
    pub path: std::path::PathBuf,
    /// File name.
    pub name: String,
    /// Detected content format.
    pub format: KeyFormat,
    /// Extension was not `.gpg`/`.asc` — apt ignores these.
    pub unsupported_ext: bool,
}

/// Scans a Debian `trusted.gpg.d`-style directory for keyring files.
/// Recognized extensions are `.gpg` (binary) and `.asc` (armored);
/// anything else is reported with `unsupported_ext` set.
pub fn scan_keyring_dir(dir: &std::path::Path) -> std::io::Result<Vec<KeyringFile>> {
    let mut out = Vec::new();
    let rd = match std::fs::read_dir(dir) {
        Ok(r) => r,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(out),
        Err(e) => return Err(e),
    };
    for ent in rd.flatten() {
        let path = ent.path();
        if !path.is_file() {
            continue;
        }
        let name = ent.file_name().to_string_lossy().to_string();
        let ext = path
            .extension()
            .map(|e| e.to_string_lossy().to_lowercase())
            .unwrap_or_default();
        let unsupported_ext = !matches!(ext.as_str(), "gpg" | "asc");
        let head = std::fs::read(&path).unwrap_or_default();
        let format = if head.starts_with(b"-----BEGIN PGP") {
            KeyFormat::Armored
        } else if head.is_empty() {
            KeyFormat::Unknown
        } else {
            KeyFormat::Binary
        };
        out.push(KeyringFile {
            path,
            name,
            format,
            unsupported_ext,
        });
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(out)
}

/// Validates a keyring file base name per Debian convention
/// (`debian-archive-keyring`, `ubuntu-archive-keyring`, ...):
/// lowercase letters, digits, `-`, `_`, `.` — no path separators.
pub fn valid_keyring_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '-' | '_' | '.'))
        && !name.starts_with('.')
}

/// Installs key material into a `trusted.gpg.d`-style directory:
/// armored input gets `.asc`, binary gets `.gpg`. Writes via a temp
/// file + rename so apt never sees a partial keyring.
pub fn install_keyring(
    dir: &std::path::Path,
    name: &str,
    armored: bool,
    material: &[u8],
) -> Result<std::path::PathBuf, ComponentError> {
    if !valid_keyring_name(name) {
        return Err(ComponentError::InvalidFingerprint(name.to_string()));
    }
    if material.is_empty() {
        return Err(ComponentError::CorruptLine(0));
    }
    std::fs::create_dir_all(dir)?;
    let ext = if armored { "asc" } else { "gpg" };
    let final_path = dir.join(format!("{name}.{ext}"));
    let tmp = dir.join(format!(".{name}.{ext}.tmp"));
    std::fs::write(&tmp, material)?;
    std::fs::rename(&tmp, &final_path)?;
    Ok(final_path)
}

/// Removes a keyring file by base name, trying both `.asc` and `.gpg`.
pub fn remove_keyring(dir: &std::path::Path, name: &str) -> Result<bool, ComponentError> {
    if !valid_keyring_name(name) {
        return Err(ComponentError::InvalidFingerprint(name.to_string()));
    }
    let mut removed = false;
    for ext in ["asc", "gpg"] {
        let p = dir.join(format!("{name}.{ext}"));
        if p.exists() {
            std::fs::remove_file(&p)?;
            removed = true;
        }
    }
    Ok(removed)
}

#[cfg(test)]
mod tests {
    use super::*;

    const FP1: &str = "0x1234567890abcdef1234567890abcdef12345678";
    const FP2: &str = "abcdef1234567890abcdef1234567890abcdef12";

    #[test]
    fn normalizes_fingerprint() {
        assert_eq!(
            Keyring::normalize_fingerprint(FP1).unwrap(),
            "1234567890abcdef1234567890abcdef12345678"
        );
        // spaced/colon grouped form
        assert_eq!(
            Keyring::normalize_fingerprint("1234 5678 90ab cdef 1234 5678 90ab cdef 1234 5678")
                .unwrap(),
            "1234567890abcdef1234567890abcdef12345678"
        );
    }

    #[test]
    fn rejects_bad_fingerprint() {
        assert!(Keyring::normalize_fingerprint("xyz").is_err());
        assert!(Keyring::normalize_fingerprint("1234").is_err());
    }

    #[test]
    fn add_list_remove() {
        let mut kr = Keyring::new();
        kr.add(FP1, Trust::Full, "debian archive key").unwrap();
        kr.add(FP2, Trust::Ultimate, "sigmaos release key").unwrap();
        assert_eq!(kr.len(), 2);
        assert!(kr.get(FP1).is_some());
        assert_eq!(kr.get(FP1).unwrap().trust, Trust::Full);
        assert_eq!(kr.list().len(), 2);
        kr.remove(FP1).unwrap();
        assert_eq!(kr.len(), 1);
        assert!(kr.remove(FP1).is_err());
    }

    #[test]
    fn duplicate_rejected() {
        let mut kr = Keyring::new();
        kr.add(FP1, Trust::Full, "").unwrap();
        assert!(matches!(
            kr.add(FP1, Trust::Full, ""),
            Err(ComponentError::Duplicate(_))
        ));
    }

    #[test]
    fn trust_filter_and_update() {
        let mut kr = Keyring::new();
        kr.add(FP1, Trust::Marginal, "").unwrap();
        kr.add(FP2, Trust::Ultimate, "").unwrap();
        assert_eq!(kr.trusted(Trust::Full).len(), 1);
        kr.set_trust(FP1, Trust::Full).unwrap();
        assert_eq!(kr.trusted(Trust::Full).len(), 2);
    }

    #[test]
    fn key_id_derived() {
        let kid = Keyring::key_id_of("1234567890abcdef1234567890abcdef12345678");
        assert_eq!(kid.len(), 16);
        assert_eq!(kid, "90abcdef12345678");
    }

    #[test]
    fn persistence_roundtrip() {
        let path = std::env::temp_dir().join(format!("aptkey-{}", std::process::id()));
        let mut kr = Keyring::new();
        kr.add(FP1, Trust::Full, "release key").unwrap();
        kr.save_to(&path).unwrap();
        let loaded = Keyring::load_from(&path).unwrap();
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded.get(FP1).unwrap().trust, Trust::Full);
        assert_eq!(loaded.get(FP1).unwrap().comment, "release key");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn key_id_resolves_to_key() {
        let mut kr = Keyring::new();
        kr.add(FP1, Trust::Full, "").unwrap();
        // 16-hex long key id = last 16 of the fingerprint
        let kid = Keyring::key_id_of(&Keyring::normalize_fingerprint(FP1).unwrap());
        assert!(kr.get(&kid).is_some());
        assert!(kr.get(&kid[kid.len() - 8..]).is_some()); // short id = trailing hex
        assert!(kr.set_trust(&kid, Trust::Ultimate).is_ok());
        assert_eq!(kr.get(FP1).unwrap().trust, Trust::Ultimate);
        kr.remove(&kid).unwrap();
        assert!(kr.is_empty());
    }

    #[test]
    fn ambiguous_key_id_rejected() {
        let mut kr = Keyring::new();
        // two fingerprints sharing the 4-hex suffix "1234" but differing
        // at the 5th-from-last char
        kr.add("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa1234", Trust::Full, "")
            .unwrap();
        kr.add("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb1234", Trust::Full, "")
            .unwrap();
        // "1234" matches both → ambiguous; the longer "aa1234"/"bb1234"
        // suffixes are unique
        assert!(matches!(
            kr.remove("1234"),
            Err(ComponentError::Ambiguous(_))
        ));
        kr.remove("aa1234").unwrap();
        assert_eq!(kr.len(), 1);
        // with one key left, "1234" resolves uniquely again
        kr.remove("1234").unwrap();
        assert!(kr.is_empty());
    }

    #[test]
    fn load_missing_is_empty() {
        let path = std::env::temp_dir().join("aptkey-nonexistent-xyz.db");
        assert!(Keyring::load_from(&path).unwrap().is_empty());
    }

    #[test]
    fn keyring_dir_roundtrip() {
        let dir = std::env::temp_dir().join(format!("aptkey-dir-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);

        // empty/missing dir scans clean
        assert!(scan_keyring_dir(&dir.join("missing")).unwrap().is_empty());

        // armored install -> .asc
        let p = install_keyring(
            &dir,
            "test-repo",
            true,
            b"-----BEGIN PGP PUBLIC KEY BLOCK-----\nabc\n-----END PGP PUBLIC KEY BLOCK-----\n",
        )
        .unwrap();
        assert!(p.ends_with("test-repo.asc"));
        // binary install -> .gpg
        install_keyring(&dir, "bin-repo", false, &[0x99, 0x00, 0x01]).unwrap();
        // bogus extension is flagged, not fatal
        std::fs::write(dir.join("notes.txt"), b"hi").unwrap();

        let files = scan_keyring_dir(&dir).unwrap();
        assert_eq!(files.len(), 3);
        let by_name: std::collections::BTreeMap<_, _> =
            files.iter().map(|f| (f.name.as_str(), f)).collect();
        assert_eq!(by_name["test-repo.asc"].format, KeyFormat::Armored);
        assert_eq!(by_name["bin-repo.gpg"].format, KeyFormat::Binary);
        assert!(by_name["notes.txt"].unsupported_ext);
        assert!(!by_name["test-repo.asc"].unsupported_ext);

        // remove tries both extensions
        assert!(remove_keyring(&dir, "test-repo").unwrap());
        assert!(!remove_keyring(&dir, "test-repo").unwrap());
        assert!(remove_keyring(&dir, "bin-repo").unwrap());
        assert!(!remove_keyring(&dir, "nonexistent").unwrap());

        // name validation
        for bad in [
            "",
            ".hidden",
            "UPPER",
            "a/b",
            "a b",
            "x".repeat(200).as_str(),
        ] {
            assert!(!valid_keyring_name(bad), "{bad:?}");
        }
        assert!(valid_keyring_name("debian-archive-keyring"));
        assert!(valid_keyring_name("ubuntu-archive-keyring_2023"));

        // empty material rejected
        assert!(install_keyring(&dir, "empty", true, b"").is_err());
        assert!(install_keyring(&dir, "Bad Name", true, b"x").is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
