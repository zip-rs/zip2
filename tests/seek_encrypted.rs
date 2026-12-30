//! `by_index_seek` / `by_name_seek` must not expose the ciphertext of an encrypted
//! stored entry as if it were the file's contents.

use std::io::{Cursor, Write};
use zip::result::ZipError;
use zip::unstable::write::FileOptionsExt;
use zip::write::{SimpleFileOptions, ZipWriter};
use zip::{CompressionMethod, ZipArchive};

const PLAINTEXT: &[u8] = b"plaintext secret";

fn encrypted_stored_archive(options: SimpleFileOptions) -> Vec<u8> {
    let mut writer = ZipWriter::new(Cursor::new(Vec::new()));
    writer
        .start_file(
            "secret.txt",
            options.compression_method(CompressionMethod::Stored),
        )
        .unwrap();
    writer.write_all(PLAINTEXT).unwrap();
    writer.finish().unwrap().into_inner()
}

#[test]
fn seek_does_not_return_zipcrypto_ciphertext() -> zip::result::ZipResult<()> {
    let options = SimpleFileOptions::default()
        .compression_method(CompressionMethod::Stored)
        .with_deprecated_encryption(b"password")?;
    let bytes = encrypted_stored_archive(options);
    let mut archive = ZipArchive::new(Cursor::new(bytes))?;

    assert!(matches!(
        archive.by_index_seek(0),
        Err(ZipError::UnsupportedArchive(_))
    ));
    assert!(matches!(
        archive.by_name_seek("secret.txt"),
        Err(ZipError::UnsupportedArchive(_))
    ));
    Ok(())
}

#[cfg(feature = "aes-crypto")]
#[test]
fn seek_does_not_return_aes_ciphertext() -> zip::result::ZipResult<()> {
    let options = SimpleFileOptions::default()
        .compression_method(CompressionMethod::Stored)
        .with_aes_encryption_bytes(zip::AesMode::Aes256, b"password");
    let bytes = encrypted_stored_archive(options);
    let mut archive = ZipArchive::new(Cursor::new(bytes))?;

    assert!(matches!(
        archive.by_index_seek(0),
        Err(ZipError::UnsupportedArchive(_))
    ));
    assert!(matches!(
        archive.by_name_seek("secret.txt"),
        Err(ZipError::UnsupportedArchive(_))
    ));
    Ok(())
}
