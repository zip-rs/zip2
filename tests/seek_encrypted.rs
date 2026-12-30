//! `by_index_seek` / `by_name_seek` must not expose the ciphertext of an encrypted
//! stored entry as if it were the file's contents.

use std::io::{Cursor, Write};
use zip::result::ZipError;
use zip::unstable::write::FileOptionsExt;
use zip::write::{SimpleFileOptions, ZipWriter};
use zip::{CompressionMethod, ZipArchive};

const PLAINTEXT: &[u8] = b"plaintext secret";
const ENCRYPTED_SEEK_ERROR: &str = "Seekable encrypted files are not yet supported";

fn encrypted_archive(options: SimpleFileOptions) -> Vec<u8> {
    let mut writer = ZipWriter::new(Cursor::new(Vec::new()));
    writer.start_file("secret.txt", options).unwrap();
    writer.write_all(PLAINTEXT).unwrap();
    writer.finish().unwrap().into_inner()
}

#[test]
fn seek_does_not_return_zipcrypto_ciphertext() -> zip::result::ZipResult<()> {
    let options = SimpleFileOptions::default()
        .compression_method(CompressionMethod::Stored)
        .with_deprecated_encryption(b"password")?;
    let bytes = encrypted_archive(options);
    let mut archive = ZipArchive::new(Cursor::new(bytes))?;

    assert!(matches!(
        archive.by_index_seek(0),
        Err(ZipError::UnsupportedArchive(ENCRYPTED_SEEK_ERROR))
    ));
    assert!(matches!(
        archive.by_name_seek("secret.txt"),
        Err(ZipError::UnsupportedArchive(ENCRYPTED_SEEK_ERROR))
    ));
    Ok(())
}

#[cfg(feature = "_deflate-any")]
#[test]
fn seek_reports_encrypted_error_for_deflated_zipcrypto() -> zip::result::ZipResult<()> {
    let options = SimpleFileOptions::default()
        .compression_method(CompressionMethod::Deflated)
        .with_deprecated_encryption(b"password")?;
    let bytes = encrypted_archive(options);
    let mut archive = ZipArchive::new(Cursor::new(bytes))?;

    assert!(matches!(
        archive.by_index_seek(0),
        Err(ZipError::UnsupportedArchive(ENCRYPTED_SEEK_ERROR))
    ));
    assert!(matches!(
        archive.by_name_seek("secret.txt"),
        Err(ZipError::UnsupportedArchive(ENCRYPTED_SEEK_ERROR))
    ));
    Ok(())
}

#[test]
fn seek_reports_encrypted_error_for_aes_fixture() -> zip::result::ZipResult<()> {
    let mut archive = ZipArchive::new(Cursor::new(include_bytes!("data/aes_archive.zip")))?;

    for name in ["secret_data_256_uncompressed", "secret_data_256"] {
        assert!(matches!(
            archive.by_name_seek(name),
            Err(ZipError::UnsupportedArchive(ENCRYPTED_SEEK_ERROR))
        ));
    }
    Ok(())
}

#[cfg(feature = "aes-crypto")]
#[test]
fn seek_does_not_return_aes_ciphertext() -> zip::result::ZipResult<()> {
    let options = SimpleFileOptions::default()
        .compression_method(CompressionMethod::Stored)
        .with_aes_encryption_bytes(zip::AesMode::Aes256, b"password");
    let bytes = encrypted_archive(options);
    let mut archive = ZipArchive::new(Cursor::new(bytes))?;

    assert!(matches!(
        archive.by_index_seek(0),
        Err(ZipError::UnsupportedArchive(ENCRYPTED_SEEK_ERROR))
    ));
    assert!(matches!(
        archive.by_name_seek("secret.txt"),
        Err(ZipError::UnsupportedArchive(ENCRYPTED_SEEK_ERROR))
    ));
    Ok(())
}
