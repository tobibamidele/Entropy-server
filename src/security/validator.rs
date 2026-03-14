use curve25519_dalek::montgomery::MontgomeryPoint;
use ed25519_dalek::{VerifyingKey, Signature, Verifier};
use base64::Engine;

pub struct InputValidator;

impl InputValidator {
    pub fn sanitize_field(input: &str, max_len: usize) -> String {
        let mut result = String::with_capacity(input.len().min(max_len));
        for c in input.chars().take(max_len) {
            if c.is_alphanumeric() || c == '_' || c == '-' || c == ' ' {
                result.push(c);
            } else {
                result.push(' ');
            }
        }
        result
    }

    pub fn is_valid_hex(input: &str, expected_len: Option<usize>) -> bool {
        if input.is_empty() { return false; }
        if let Some(len) = expected_len {
            if input.len() != len { return false; }
        }
        input.chars().all(|c| c.is_ascii_hexdigit())
    }

    pub fn is_valid_hash(input: &str) -> bool {
        Self::is_valid_hex(input, Some(64)) || Self::is_valid_hex(input, Some(66))
    }

    /// Attempt XEdDSA verification: converts an X25519 (Montgomery) public key to
    /// its Ed25519 (Edwards) equivalent and verifies the signature. Also tries
    /// direct Ed25519 in case the caller already has an Edwards key.
    ///
    /// # Security
    /// - Never falls back to a zeroed or synthetic key.
    /// - Both key and signature slices are length-checked before any conversion.
    /// - Uses `ed25519-dalek` for the actual verification, which is constant-time.
    pub fn verify_xeddsa(x25519_pubkey: &[u8], message: &[u8], signature: &[u8]) -> bool {
        if x25519_pubkey.len() != 32 || signature.len() != 64 { return false; }

        let mut variations: Vec<Vec<u8>> = vec![message.to_vec()];

        if let Ok(msg_str) = std::str::from_utf8(message) {
            if msg_str.starts_with("BURN_ACCOUNT:") {
                let hash_part = &msg_str[13..];

                // Case variants of hex hash
                variations.push(format!("BURN_ACCOUNT:{}", hash_part.to_uppercase()).into_bytes());
                variations.push(format!("BURN_ACCOUNT:{}", hash_part.to_lowercase()).into_bytes());

                // some client identify with the raw public key hex
                variations.push(format!("BURN_ACCOUNT:{}", hex::encode(x25519_pubkey)).into_bytes());
                variations.push(format!("BURN_ACCOUNT:05{}", hex::encode(x25519_pubkey)).into_bytes());

                // some signal derived clients use a base64 encoded hash
                if hash_part.len() == 64 {
                    if let Ok(hash_bytes) = hex::decode(hash_part) {
                        let h_b64 = base64::engine::general_purpose::STANDARD.encode(&hash_bytes);
                        variations.push(format!("BURN_ACCOUNT:{}", h_b64).into_bytes());

                        // raw binary prefix variants
                        let mut raw_v = b"BURN_ACCOUNT:".to_vec();
                        raw_v.extend_from_slice(&hash_bytes);
                        variations.push(raw_v);
                    }
                }
            }
        }

        // 1: Attempt to treat supplied bytes as a native Ed25519 key
        for var in &variations {
            if Self::verify_ed25519(x25519_pubkey, var, signature) { return true; }
        }

        // 2: XEdDSA Attempt convert Montgomery -> Edwards (two sign candidates)
        let mont_point = MontgomeryPoint(
            // SAFETY: length already verified to be 32 above.
            x25519_pubkey.try_into().expect("slice length 32 guaranteed"),
        );
        for sign_bit in 0u8..=1 {
            if let Some(ed_point) = mont_point.to_edwards(sign_bit) {
                let ed_bytes = ed_point.compress().to_bytes();
                for var in &variations {
                    if Self::verify_ed25519(&ed_bytes, var, signature) {
                        tracing::debug!(
                            "XEdDSA verified (sign_bit={}, var_len={})",
                            sign_bit,
                            var.len()
                        );
                        return true;
                    }
                }
            }
        }

        false
    }

    /// Verify an Ed25519 signature.
    ///
    /// # Security
    /// - Returns `false` (not panic) if the key or signature bytes are malformed.
    /// - Does NOT accept a zeroed fallback key — invalid slices are rejected.
    pub fn verify_ed25519(pubkey: &[u8], message: &[u8], signature: &[u8]) -> bool {
        // Reject incorrect lengths before any unsafe conversion.
        let key_arr: &[u8; 32] = match pubkey.try_into() {
            Ok(a) => a,
            Err(_) => return false,
        };
        let sig_arr: &[u8; 64] = match signature.try_into() {
            Ok(a) => a,
            Err(_) => return false,
        };
 
        let Ok(vk) = VerifyingKey::from_bytes(key_arr) else {
            return false;
        };
        let sig = Signature::from_bytes(sig_arr);
        vk.verify(message, &sig).is_ok()
    }
}
