use crate::error::AppError;
use base64::{engine::general_purpose::STANDARD, Engine};

#[cfg(windows)]
mod win {
    use super::*;
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{
        CryptProtectData, CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };

    const ENTROPY: &[u8] = b"SingboxGUI-DPAPI-v1";

    pub fn protect(plaintext: &[u8]) -> Result<Vec<u8>, AppError> {
        let mut data_in = CRYPT_INTEGER_BLOB {
            cbData: u32::try_from(plaintext.len())
                .map_err(|_| AppError::Crypto("待加密数据过长".into()))?,
            pbData: plaintext.as_ptr() as *mut u8,
        };
        let entropy = CRYPT_INTEGER_BLOB {
            cbData: ENTROPY.len() as u32,
            pbData: ENTROPY.as_ptr() as *mut u8,
        };
        let mut data_out = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: null_mut(),
        };

        let ok = unsafe {
            CryptProtectData(
                &mut data_in,
                null(),
                &entropy,
                null(),
                null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut data_out,
            )
        };
        if ok == 0 || data_out.pbData.is_null() {
            return Err(AppError::Crypto(format!(
                "DPAPI 加密失败: {}",
                std::io::Error::last_os_error()
            )));
        }

        let slice = unsafe { std::slice::from_raw_parts(data_out.pbData, data_out.cbData as usize) };
        let result = slice.to_vec();
        unsafe {
            LocalFree(data_out.pbData as _);
        }
        Ok(result)
    }

    pub fn unprotect(ciphertext: &[u8]) -> Result<Vec<u8>, AppError> {
        let mut data_in = CRYPT_INTEGER_BLOB {
            cbData: u32::try_from(ciphertext.len())
                .map_err(|_| AppError::Crypto("密文数据过长".into()))?,
            pbData: ciphertext.as_ptr() as *mut u8,
        };
        let entropy = CRYPT_INTEGER_BLOB {
            cbData: ENTROPY.len() as u32,
            pbData: ENTROPY.as_ptr() as *mut u8,
        };
        let mut data_out = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: null_mut(),
        };

        let ok = unsafe {
            CryptUnprotectData(
                &mut data_in,
                null_mut(),
                &entropy,
                null(),
                null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut data_out,
            )
        };
        if ok == 0 || data_out.pbData.is_null() {
            return Err(AppError::Crypto(format!(
                "DPAPI 解密失败: {}",
                std::io::Error::last_os_error()
            )));
        }

        let slice = unsafe { std::slice::from_raw_parts(data_out.pbData, data_out.cbData as usize) };
        let result = slice.to_vec();
        unsafe {
            LocalFree(data_out.pbData as _);
        }
        Ok(result)
    }
}

#[cfg(not(windows))]
mod win {
    use super::*;
    pub fn protect(_plaintext: &[u8]) -> Result<Vec<u8>, AppError> {
        Err(AppError::Crypto("DPAPI 仅支持 Windows 平台".into()))
    }
    pub fn unprotect(_ciphertext: &[u8]) -> Result<Vec<u8>, AppError> {
        Err(AppError::Crypto("DPAPI 仅支持 Windows 平台".into()))
    }
}

pub fn encrypt_secret(plaintext: &str) -> Result<String, AppError> {
    if plaintext.is_empty() {
        return Ok(String::new());
    }
    let encrypted = win::protect(plaintext.as_bytes())?;
    Ok(STANDARD.encode(encrypted))
}

pub fn decrypt_secret(encoded: &str) -> Result<String, AppError> {
    if encoded.trim().is_empty() {
        return Ok(String::new());
    }
    let raw = STANDARD
        .decode(encoded.trim())
        .map_err(|e| AppError::Crypto(format!("Base64 解码失败: {e}")))?;
    let decrypted = win::unprotect(&raw)?;
    String::from_utf8(decrypted)
        .map_err(|e| AppError::Crypto(format!("解密内容非合法 UTF-8: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dpapi_roundtrip_works() {
        let secret = "s3cr3t-P@ssw0rd!中文";
        let encrypted = encrypt_secret(secret).expect("encrypt should succeed");
        assert_ne!(encrypted, secret);
        assert!(!encrypted.contains(secret));
        let decrypted = decrypt_secret(&encrypted).expect("decrypt should succeed");
        assert_eq!(decrypted, secret);
    }

    #[test]
    fn dpapi_empty_secret_returns_empty() {
        assert_eq!(encrypt_secret("").unwrap(), "");
        assert_eq!(decrypt_secret("").unwrap(), "");
    }

    #[test]
    fn dpapi_rejects_corrupted_ciphertext() {
        let err = decrypt_secret("bm90LWEtdmFsaWQtZHBhcGktYmxvYg==").unwrap_err();
        assert!(matches!(err, AppError::Crypto(_)));
    }
}
