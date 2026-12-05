//! These are tests for the wasm32 architecture
//!
//! ## Tests
//!
//! ```sh
//! rustup target add wasm32-unknown-unknown
//! cargo install wasm-pack
//!
//! # useful commands
//! WASM_BINDGEN_USE_BROWSER=1 wasm-pack test --headless --chrome
//! WASM_BINDGEN_USE_BROWSER=1 wasm-pack test --headless --firefox
//! wasm-pack test --node
//! ```
//!
//! For testing within a browser, you will need the `WASM_BINDGEN_USE_BROWSER=1` env variable
//!

#![cfg(target_arch = "wasm32")]

use wasm_bindgen_test::wasm_bindgen_test;

mod aes_encryption;

/// Verifies AES-256 encryption and decryption of an uncompressed file in the `wasm32` environment.
/// The test ensures that data encrypted with AES-256 can be correctly decrypted back to its original
/// contents using the WebAssembly build of the library.
///
/// Run with: `wasm-pack test --headless --chrome --features aes-crypto`
#[cfg(feature = "aes-crypto")]
#[wasm_bindgen_test]
fn test_aes256_encrypted_uncompressed_file() {
    aes_encryption::aes256_encrypted_uncompressed_file();
}

mod deflate64;
/// Verifies that data compressed using the Deflate64 algorithm can be correctly
/// decompressed in the `wasm32` environment.
///
/// Run with: `wasm-pack test --headless --chrome --features deflate64`
#[cfg(feature = "deflate64")]
#[wasm_bindgen_test]
fn test_decompress_deflate64() {
    deflate64::decompress_deflate64();
}

mod xz;
/// Verifies that data compressed with XZ can be correctly decompressed
/// in the `wasm32` environment.
///
/// Run with: `wasm-pack test --headless --chrome --features xz`
#[cfg(feature = "xz")]
#[wasm_bindgen_test]
fn test_decompress_xz() {
    xz::decompress_xz();
}

mod lzma;
/// Verifies that data compressed with LZMA can be correctly decompressed
/// in the `wasm32` environment.
///
/// Run with: `wasm-pack test --headless --chrome --features lzma`
#[cfg(feature = "lzma")]
#[wasm_bindgen_test]
fn test_decompress_lzma() {
    lzma::decompress_lzma();
}

// The end_to_end tests depend on a time implementation (e.g. the `time` crate or similar)
// that must be compiled with its `wasm-bindgen` feature when targeting `wasm32`.
// Without that feature enabled, running these tests will fail with "time not implemented on this platform".
mod end_to_end;
/// Runs the end-to-end integration test suite for the `wasm32` target, including
/// checks for time-dependent behavior.
///
/// Run with: `wasm-pack test --headless --chrome`
///
/// **Note**: This test requires `time`, `chrono` or `nt-time` with its `wasm-bindgen`
/// feature enabled for `wasm32` targets.
#[wasm_bindgen_test]
fn test_end_to_end() {
    end_to_end::end_to_end();
}

/// Verifies that `ZipCrypto` encryption works on `wasm32` when `getrandom` is enabled
/// (either directly or transitively via `aes-crypto` / default features).
#[cfg(feature = "getrandom")]
#[wasm_bindgen_test]
fn test_zipcrypto_roundtrip_with_getrandom() {
    use std::io::{Cursor, Read, Write};
    use zip::unstable::write::FileOptionsExt;
    use zip::write::SimpleFileOptions;
    use zip::{CompressionMethod, ZipWriter};

    let password = getrandom::u64()
        .expect("random password generation")
        .to_le_bytes();
    let payload = b"zipcrypto wasm32 roundtrip payload";

    let mut writer = ZipWriter::new(Cursor::new(Vec::new()));
    let options = SimpleFileOptions::default()
        .compression_method(CompressionMethod::Stored)
        .with_deprecated_encryption(&password)
        .expect("non-empty password");
    writer.start_file("encrypted.txt", options).unwrap();
    writer.write_all(payload).unwrap();

    let mut archive = writer.finish_into_readable().unwrap();
    let mut file = archive.by_index_decrypt(0, &password).unwrap();
    let mut decrypted = Vec::new();
    file.read_to_end(&mut decrypted).unwrap();
    assert_eq!(decrypted, payload);
}

/// Verifies that on `wasm32-unknown-unknown` / `wasm32v1-none` without `getrandom`,
/// attempting `ZipCrypto` encryption returns `UnsupportedArchive` without corrupting
/// either seekable or streaming writers.
#[cfg(all(
    any(target_os = "unknown", target_os = "none"),
    not(feature = "getrandom")
))]
#[wasm_bindgen_test]
fn test_zipcrypto_requires_getrandom_without_feature() {
    use std::io::{Cursor, Read, Write};
    use zip::result::ZipError;
    use zip::unstable::write::FileOptionsExt;
    use zip::write::SimpleFileOptions;
    use zip::{CompressionMethod, ZipArchive, ZipWriter};

    let password = getrandom::u64()
        .expect("random password generation")
        .to_le_bytes();
    let encrypted_options = SimpleFileOptions::default()
        .compression_method(CompressionMethod::Stored)
        .with_deprecated_encryption(&password)
        .expect("non-empty password");
    let plain_options = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);

    // Seekable writer remains usable after rejected ZipCrypto entry.
    let mut writer = ZipWriter::new(Cursor::new(Vec::new()));
    let err = writer
        .start_file("secret.txt", encrypted_options)
        .expect_err("ZipCrypto should fail without getrandom feature");
    assert!(
        matches!(err, ZipError::UnsupportedArchive(_)),
        "got {err:?}"
    );

    writer.start_file("plain.txt", plain_options).unwrap();
    writer.write_all(b"plain data").unwrap();
    let mut archive = writer.finish_into_readable().unwrap();
    assert_eq!(archive.len(), 1);
    let mut content = String::new();
    archive
        .by_name("plain.txt")
        .unwrap()
        .read_to_string(&mut content)
        .unwrap();
    assert_eq!(content, "plain data");

    // Streaming writer writes zero partial header bytes and remains usable.
    let mut stream_writer = ZipWriter::new_stream(Vec::new());
    let stream_err = stream_writer
        .start_file("secret.txt", encrypted_options)
        .expect_err("ZipCrypto should fail without getrandom feature on stream writer");
    assert!(
        matches!(stream_err, ZipError::UnsupportedArchive(_)),
        "got {stream_err:?}"
    );
    stream_writer
        .start_file("plain.txt", plain_options)
        .unwrap();
    stream_writer.write_all(b"stream data").unwrap();
    let buf = stream_writer.finish().unwrap().into_inner();
    let mut stream_archive = ZipArchive::new(Cursor::new(buf)).unwrap();
    assert_eq!(stream_archive.len(), 1);
    let mut stream_content = String::new();
    stream_archive
        .by_name("plain.txt")
        .unwrap()
        .read_to_string(&mut stream_content)
        .unwrap();
    assert_eq!(stream_content, "stream data");
}
