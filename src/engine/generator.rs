use zeroize::Zeroizing;

use crate::kernel::{CharsetPreset, EngineError, SecretValue};

const ALPHANUMERIC: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
const ASCII_SYMBOLS: &[u8] =
    b"!#$%&()*+,-./0123456789:;<=>?@ABCDEFGHIJKLMNOPQRSTUVWXYZ[]^_abcdefghijklmnopqrstuvwxyz{|}~";
const HEX: &[u8] = b"0123456789abcdef";
const BASE64URL: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
const MIN_ENTROPY_BITS: f64 = 128.0;

pub fn alphabet(charset: CharsetPreset) -> &'static [u8] {
    match charset {
        CharsetPreset::Alphanumeric => ALPHANUMERIC,
        CharsetPreset::AsciiSymbols => ASCII_SYMBOLS,
        CharsetPreset::Hex => HEX,
        CharsetPreset::Base64url => BASE64URL,
    }
}

pub fn entropy_bits(charset: CharsetPreset, length: usize) -> f64 {
    (length as f64) * (alphabet(charset).len() as f64).log2()
}

pub fn validate_spec(charset: CharsetPreset, length: usize) -> Result<(), EngineError> {
    if length == 0 {
        return Err(EngineError::InvalidInput(
            "secret length must be positive".to_string(),
        ));
    }
    if entropy_bits(charset, length) < MIN_ENTROPY_BITS {
        return Err(EngineError::InvalidInput(format!(
            "requested charset '{}' with length {} yields under 128 bits of entropy",
            charset.as_str(),
            length
        )));
    }
    Ok(())
}

pub fn generate_secret(charset: CharsetPreset, length: usize) -> Result<SecretValue, EngineError> {
    validate_spec(charset, length)?;
    let chars = alphabet(charset);
    let n = chars.len();
    let limit = (256 / n) * n;

    let mut out = Zeroizing::new(String::with_capacity(length));
    let mut buf = Zeroizing::new([0u8; 64]);

    while out.len() < length {
        getrandom::fill(buf.as_mut())
            .map_err(|e| EngineError::Internal(format!("OS CSPRNG failure: {e}")))?;
        for &byte in buf.iter() {
            if (byte as usize) < limit {
                out.push(chars[(byte as usize) % n] as char);
                if out.len() == length {
                    break;
                }
            }
        }
    }

    Ok(SecretValue::new(out.as_str()))
}

#[cfg(test)]
mod tests {
    use super::{alphabet, entropy_bits, generate_secret};
    use crate::kernel::CharsetPreset;

    #[test]
    fn ascii_symbols_preset_has_expected_length() {
        assert_eq!(alphabet(CharsetPreset::AsciiSymbols).len(), 90);
        assert_eq!(alphabet(CharsetPreset::Alphanumeric).len(), 62);
        assert_eq!(alphabet(CharsetPreset::Hex).len(), 16);
        assert_eq!(alphabet(CharsetPreset::Base64url).len(), 64);
    }

    #[test]
    fn generates_valid_unique_secrets_within_charset() {
        for preset in [
            CharsetPreset::Alphanumeric,
            CharsetPreset::AsciiSymbols,
            CharsetPreset::Hex,
            CharsetPreset::Base64url,
        ] {
            let len = if preset == CharsetPreset::Hex { 32 } else { 24 };
            let s1 = generate_secret(preset, len).unwrap();
            let s2 = generate_secret(preset, len).unwrap();
            assert_eq!(s1.len(), len);
            assert_eq!(s2.len(), len);
            assert_ne!(s1.expose(), s2.expose());
            let allowed = alphabet(preset);
            assert!(s1.as_bytes().iter().all(|b| allowed.contains(b)));
            assert!(entropy_bits(preset, len) >= 128.0);
        }

        let default_secret = generate_secret(CharsetPreset::Base64url, 32).unwrap();
        assert_eq!(default_secret.len(), 32);
    }

    #[test]
    fn rejects_weak_entropy_requests() {
        assert!(generate_secret(CharsetPreset::Base64url, 21).is_err());
        assert!(generate_secret(CharsetPreset::Hex, 31).is_err());
        assert!(generate_secret(CharsetPreset::Alphanumeric, 16).is_err());
        assert!(generate_secret(CharsetPreset::AsciiSymbols, 0).is_err());
    }
}
