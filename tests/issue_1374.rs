//! Regression for zip-rs/zip2#1374: `ZipArchive::new` and streaming reads must
//! keep entries whose extra data contains an unrecognized field that declares
//! more bytes than remain, while still rejecting truncated known fields such as
//! `0x9901` (`AeXEncryption`) even when `aes-crypto` is disabled.

use std::io::{Cursor, Read, Write};

use zip::CompressionMethod;
use zip::read::read_zipfile_from_stream;
use zip::write::FullFileOptions;
use zip::{ZipArchive, ZipWriter};

fn archive_with_unrecognized_extra_field() -> Vec<u8> {
    let mut writer = ZipWriter::new(Cursor::new(Vec::new()));
    let mut opts = FullFileOptions::default().compression_method(CompressionMethod::Stored);
    opts.add_extra_field(0x9999, &b"abcd"[..], false).unwrap();
    writer.start_file("a.txt", opts).unwrap();
    writer.write_all(b"hello").unwrap();
    writer.finish().unwrap().into_inner()
}

#[test]
fn zip_archive_opens_when_unrecognized_extra_field_length_overruns() {
    let mut bytes = archive_with_unrecognized_extra_field();

    // In the central directory's copy of the field, claim 0x0fff bytes of data.
    let field = b"\x99\x99\x04\x00abcd";
    let matches = bytes
        .windows(field.len())
        .filter(|window| *window == field)
        .count();
    assert_eq!(
        matches, 2,
        "expected the extra field in the local header and the central directory"
    );
    let at = bytes
        .windows(field.len())
        .rposition(|window| window == field)
        .unwrap();
    bytes[at + 2..at + 4].copy_from_slice(&0x0fffu16.to_le_bytes());

    let mut archive = ZipArchive::new(Cursor::new(bytes)).unwrap();
    assert_eq!(archive.len(), 1);
    let mut file = archive.by_name("a.txt").unwrap();
    let mut contents = Vec::new();
    file.read_to_end(&mut contents).unwrap();
    assert_eq!(contents, b"hello");
}

#[test]
fn local_header_overlong_unrecognized_extra_field_opens_and_streams() {
    let mut bytes = archive_with_unrecognized_extra_field();

    // In the local file header's copy of the field, claim 0x0fff bytes of data.
    let field = b"\x99\x99\x04\x00abcd";
    let at = bytes
        .windows(field.len())
        .position(|window| window == field)
        .unwrap();
    bytes[at + 2..at + 4].copy_from_slice(&0x0fffu16.to_le_bytes());

    let mut stream = Cursor::new(&bytes);
    let mut stream_file = read_zipfile_from_stream(&mut stream)
        .unwrap()
        .expect("expected entry from stream");
    assert_eq!(stream_file.name().unwrap(), "a.txt");
    let mut streamed = Vec::new();
    stream_file.read_to_end(&mut streamed).unwrap();
    assert_eq!(streamed, b"hello");
    drop(stream_file);
    assert!(read_zipfile_from_stream(&mut stream).unwrap().is_none());

    let mut archive = ZipArchive::new(Cursor::new(&bytes)).unwrap();
    assert_eq!(archive.len(), 1);
    let mut file = archive.by_name("a.txt").unwrap();
    let mut contents = Vec::new();
    file.read_to_end(&mut contents).unwrap();
    assert_eq!(contents, b"hello");
}

#[test]
fn truncated_aex_extra_field_errors_in_archive() {
    let mut bytes = archive_with_unrecognized_extra_field();

    // Replace the central directory's 8-byte extra field with a known 0x9901
    // (AeXEncryption) field declaring 7 bytes with only 4 payload bytes left.
    let field = b"\x99\x99\x04\x00abcd";
    let at = bytes
        .windows(field.len())
        .rposition(|window| window == field)
        .unwrap();
    bytes[at..at + field.len()].copy_from_slice(b"\x01\x99\x07\x00\x01\x00AE");

    let err = ZipArchive::new(Cursor::new(bytes)).unwrap_err();
    #[cfg(not(feature = "aes-crypto"))]
    assert!(matches!(err, zip::result::ZipError::InvalidArchive(_)));
    #[cfg(feature = "aes-crypto")]
    let _ = err;
}
