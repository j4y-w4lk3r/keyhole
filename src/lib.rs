//! Keyhole keeps a whole vault as one age ciphertext.
//! Decryption happens in this process. A future sync server only stores the file.

pub mod agebin;
pub mod ageio;
pub mod b64;
pub mod fido;
pub mod gpgbin;
pub mod harden;
pub mod highwater;
pub mod policy;
pub mod reveal;
pub mod session;
pub mod shelf;
pub mod state;
pub mod trust;
pub mod vault;

use std::fs;
use std::path::Path;

use zeroize::Zeroize;

/// Check the signature, then decrypt `vault_path` with an age identity.
pub fn load(
    identity: &Path,
    vault_path: &Path,
    trust: &trust::Trust,
) -> Result<vault::Vault, String> {
    harden::disable_core_dumps()?;
    let age_bytes =
        std::fs::read(vault_path).map_err(|e| format!("read {}: {e}", vault_path.display()))?;
    let signature = std::fs::read(trust::signature_path(vault_path))
        .map_err(|_| "vault has no signature".to_string())?;
    trust.verify_detached(&age_bytes, &signature)?;
    let mut bytes = ageio::decrypt_bytes(identity, &age_bytes)?;
    if let Err(err) = harden::lock_secret(&bytes) {
        bytes.zeroize();
        return Err(err);
    }
    let stanzas = ageio::x25519_stanza_count(&age_bytes)?;
    let parsed = vault::Vault::from_plaintext(&bytes);
    bytes.zeroize();
    let vault = parsed?;
    if stanzas != vault.recipients().len() {
        return Err(
            "age header has a different number of recipients than the vault lists. Refusing a possible hidden recipient."
                .into(),
        );
    }
    trust.check_recipients(vault.recipients())?;
    vault.lock_memory()?;
    Ok(vault)
}

/// Encrypt `vault` to its saved recipients and sign the ciphertext. The vault
/// and its signature are replaced only after signing works.
pub fn store(path: &Path, vault: &vault::Vault, trust: &trust::Trust) -> Result<(), String> {
    trust.check_recipients(vault.recipients())?;
    let mut bytes = vault.to_plaintext()?;
    let result = ageio::encrypt_beside(vault.recipients(), &bytes, path);
    bytes.zeroize();
    let tmp = result?;
    let tmp_sig = trust::signature_path(&tmp);
    let replaced = trust.sign_to(&tmp, &tmp_sig).and_then(|()| {
        // On the stick before the rename, and the renames themselves after it: a stick pulled out
        // right after keyhole returns must still hold both files (04/12/2026: an unflushed exFAT
        // stick ended up with the new vault and an empty signature, so it would not open).
        sync_file(&tmp)?;
        sync_file(&tmp_sig)?;
        let sig = trust::signature_path(path);
        fs::rename(&tmp_sig, &sig).map_err(|e| format!("replace {}: {e}", sig.display()))?;
        fs::rename(&tmp, path).map_err(|e| format!("replace {}: {e}", path.display()))?;
        sync_parent(path)
    });
    if replaced.is_err() {
        let _ = fs::remove_file(&tmp);
        let _ = fs::remove_file(&tmp_sig);
    }
    replaced
}

/// Flush a file's data to the device (on macOS Rust's sync_all is F_FULLFSYNC).
pub fn sync_file(path: &Path) -> Result<(), String> {
    fs::File::open(path)
        .and_then(|f| f.sync_all())
        .map_err(|e| format!("sync {}: {e}", path.display()))
}

/// Flush the folder that holds `path`, so a rename into it is on the device too.
pub fn sync_parent(path: &Path) -> Result<(), String> {
    let dir = match path.parent() {
        Some(d) if !d.as_os_str().is_empty() => d,
        _ => Path::new("."),
    };
    fs::File::open(dir)
        .and_then(|f| f.sync_all())
        .map_err(|e| format!("sync {}: {e}", dir.display()))
}
