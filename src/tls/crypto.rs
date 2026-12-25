use anyhow::{Context, Result};
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM, NONCE_LEN};
use ring::rand::{SecureRandom, SystemRandom};
use std::fs;
use std::path::Path;

const KEY_FILE: &str = "data/.master.key";

fn load_or_create_key() -> Result<[u8; 32]> {
    let path = Path::new(KEY_FILE);
    if path.exists() {
        let bytes = fs::read(path).context("Failed to read master key")?;
        if bytes.len() == 32 {
            let mut k = [0u8; 32];
            k.copy_from_slice(&bytes);
            return Ok(k);
        }
    }
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let rng = SystemRandom::new();
    let mut k = [0u8; 32];
    rng.fill(&mut k).map_err(|_| anyhow::anyhow!("CSPRNG failure"))?;
    fs::write(path, &k).context("Failed to write master key")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    Ok(k)
}

/// Encrypt sensitive TLS private key PEM bytes with AES-256-GCM.
/// Stored format: [12-byte random nonce][ciphertext + 16-byte tag].
pub fn encrypt_secret(plaintext: &[u8]) -> Result<Vec<u8>> {
    let key_bytes = load_or_create_key()?;
    let unbound = UnboundKey::new(&AES_256_GCM, &key_bytes)
        .map_err(|_| anyhow::anyhow!("Invalid AES-256-GCM key"))?;
    let key = LessSafeKey::new(unbound);

    let rng = SystemRandom::new();
    let mut nonce_bytes = [0u8; NONCE_LEN];
    rng.fill(&mut nonce_bytes)
        .map_err(|_| anyhow::anyhow!("CSPRNG failure"))?;
    let nonce = Nonce::assume_unique_for_key(nonce_bytes);

    let mut in_out = plaintext.to_vec();
    key.seal_in_place_append_tag(nonce, Aad::empty(), &mut in_out)
        .map_err(|_| anyhow::anyhow!("AES-256-GCM encryption failed"))?;

    let mut out = Vec::with_capacity(NONCE_LEN + in_out.len());
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&in_out);
    Ok(out)
}

/// Decrypt AES-256-GCM secret bytes produced by `encrypt_secret`.
pub fn decrypt_secret(blob: &[u8]) -> Result<Vec<u8>> {
    if blob.len() <= NONCE_LEN {
        anyhow::bail!("Encrypted secret blob too short");
    }
    let key_bytes = load_or_create_key()?;
    let unbound = UnboundKey::new(&AES_256_GCM, &key_bytes)
        .map_err(|_| anyhow::anyhow!("Invalid AES-256-GCM key"))?;
    let key = LessSafeKey::new(unbound);

    let mut nonce_bytes = [0u8; NONCE_LEN];
    nonce_bytes.copy_from_slice(&blob[..NONCE_LEN]);
    let nonce = Nonce::assume_unique_for_key(nonce_bytes);

    let mut in_out = blob[NONCE_LEN..].to_vec();
    let plain = key
        .open_in_place(nonce, Aad::empty(), &mut in_out)
        .map_err(|_| anyhow::anyhow!("AES-256-GCM decryption failed"))?;
    Ok(plain.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aes_gcm_encrypt_decrypt_round_trip() {
        let secret = b"-----BEGIN PRIVATE KEY-----\nTEST\n-----END PRIVATE KEY-----";
        let enc = encrypt_secret(secret).unwrap();
        assert_ne!(enc.as_slice(), secret.as_slice());
        let dec = decrypt_secret(&enc).unwrap();
        assert_eq!(dec.as_slice(), secret.as_slice());
    }
}
