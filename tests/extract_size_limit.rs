//! Native-only because filesystem access is unavailable in Miri CI.
#![cfg(not(miri))]

use std::io::{Cursor, Write};

use tempfile::TempDir;
use zip::read::ExtractOptions;
use zip::result::ZipError;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipArchive, ZipWriter};

fn stored_archive(parts: &[(&str, &[u8])]) -> Vec<u8> {
    let mut writer = ZipWriter::new(Cursor::new(Vec::new()));
    let options = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
    for (name, bytes) in parts {
        writer.start_file(*name, options).unwrap();
        writer.write_all(bytes).unwrap();
    }
    writer.finish().unwrap().into_inner()
}

/// Written without seeking, so each entry has a data descriptor: its size is missing from the
/// local header, but not from the central directory.
fn streamed_archive(parts: &[(&str, &[u8])]) -> Vec<u8> {
    let mut writer = ZipWriter::new_stream(Vec::new());
    let options = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
    for (name, bytes) in parts {
        writer.start_file(*name, options).unwrap();
        writer.write_all(bytes).unwrap();
    }
    writer.finish().unwrap().into_inner()
}

fn open(bytes: &[u8]) -> ZipArchive<Cursor<&[u8]>> {
    ZipArchive::new(Cursor::new(bytes)).unwrap()
}

#[test]
fn extract_options_size_limit_rejects_before_writing() {
    let bytes = stored_archive(&[("a.txt", b"0123456789"), ("b.txt", b"0123456789")]);
    let mut archive = open(&bytes);
    let declared = archive.decompressed_size().unwrap();
    assert_eq!(declared, 20);

    let dest = TempDir::with_prefix("zip_size_limit_reject").unwrap();
    let out = dest.path().join("out");
    let err = archive
        .extract_with_options(&out, ExtractOptions::default().with_size_limit(19))
        .expect_err("declared size is above the limit");

    assert!(matches!(
        err,
        ZipError::DecompressedSizeLimitExceeded {
            size: 20,
            limit: 19
        }
    ));
    assert!(!out.exists(), "rejection must not create the destination");
}

#[test]
fn extract_options_size_limit_allows_an_equal_total_and_extract_stays_unlimited() {
    let bytes = stored_archive(&[("a.txt", b"0123456789"), ("b.txt", b"0123456789")]);

    let limited = TempDir::with_prefix("zip_size_limit_equal").unwrap();
    let limited_out = limited.path().join("out");
    open(&bytes)
        .extract_with_options(&limited_out, ExtractOptions::default().with_size_limit(20))
        .unwrap();
    assert_eq!(
        std::fs::read(limited_out.join("a.txt")).unwrap(),
        b"0123456789"
    );

    let plain = TempDir::with_prefix("zip_size_limit_plain").unwrap();
    let plain_out = plain.path().join("out");
    open(&bytes).extract(&plain_out).unwrap();
    assert_eq!(
        std::fs::read(plain_out.join("b.txt")).unwrap(),
        b"0123456789"
    );
}

#[test]
fn extract_options_size_limit_counts_entries_with_data_descriptors() {
    let bytes = streamed_archive(&[("a.txt", b"0123456789"), ("b.txt", b"0123456789")]);
    let mut archive = open(&bytes);
    let flags = archive.by_index(0).unwrap().flags();
    assert!(flags.is_using_data_descriptor());
    assert_eq!(archive.decompressed_size(), Some(20));

    let dest = TempDir::with_prefix("zip_size_limit_data_descriptor").unwrap();
    let out = dest.path().join("out");
    let err = archive
        .extract_with_options(&out, ExtractOptions::default().with_size_limit(19))
        .expect_err("declared size is above the limit");
    assert!(matches!(
        err,
        ZipError::DecompressedSizeLimitExceeded {
            size: 20,
            limit: 19
        }
    ));
    assert!(!out.exists(), "rejection must not create the destination");

    archive
        .extract_with_options(&out, ExtractOptions::default().with_size_limit(20))
        .unwrap();
    assert_eq!(std::fs::read(out.join("b.txt")).unwrap(), b"0123456789");
}

/// With the default options the entry is compressed (if a Deflate feature is enabled), so its
/// compressed and uncompressed sizes differ and only the latter may be counted.
#[test]
fn decompressed_size_counts_uncompressed_sizes_of_data_descriptor_entries() {
    let mut writer = ZipWriter::new_stream(Vec::new());
    let options = SimpleFileOptions::default();
    writer.add_directory("dir", options).unwrap();
    writer.start_file("dir/a.bin", options).unwrap();
    writer.write_all(&[0u8; 1000]).unwrap();
    let bytes = writer.finish().unwrap().into_inner();

    assert_eq!(open(&bytes).decompressed_size(), Some(1000));
}

/// The limit is checked against the declared sizes, so it only holds if an entry can't produce
/// more than it declares, with a data descriptor as without one.
#[test]
fn extract_options_size_limit_holds_for_an_understated_data_descriptor_entry() {
    let mut bytes = streamed_archive(&[("a.bin", &[0u8; 1000])]);
    let central = bytes.windows(4).position(|s| s == b"PK\x01\x02").unwrap();
    bytes[central + 24..central + 28].copy_from_slice(&10u32.to_le_bytes());
    let mut archive = open(&bytes);
    assert_eq!(archive.decompressed_size(), Some(10));

    // Count what the reader delivers: extraction deletes the partial file when it fails.
    let mut delivered = Vec::new();
    let err = std::io::copy(&mut archive.by_index(0).unwrap(), &mut delivered)
        .expect_err("the entry is larger than it declares");
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
    // The reader asks for one byte more than declared, to notice that there is more.
    assert!(delivered.len() <= 11, "{} bytes", delivered.len());

    let dest = TempDir::with_prefix("zip_size_limit_understated").unwrap();
    let out = dest.path().join("out");
    let err = archive
        .extract_with_options(&out, ExtractOptions::default().with_size_limit(10))
        .expect_err("the entry is larger than it declares");
    assert!(matches!(err, ZipError::Io(e) if e.kind() == std::io::ErrorKind::InvalidData));
}

#[test]
fn extract_options_size_limit_multi_file_cumulative_exact() {
    let parts = [
        ("f1.txt", &b"alpha"[..]),
        ("f2.txt", &b"beta"[..]),
        ("f3.txt", &b"gamma"[..]),
    ];
    let bytes = stored_archive(&parts);
    let mut archive = open(&bytes);
    let total = archive.decompressed_size().unwrap();
    assert_eq!(total, 14); // 5 + 4 + 5 = 14

    let dest = TempDir::with_prefix("zip_size_limit_multi").unwrap();
    let out = dest.path().join("out");

    // Exact limit succeeds
    archive
        .extract_with_options(&out, ExtractOptions::default().with_size_limit(14))
        .unwrap();

    assert_eq!(std::fs::read(out.join("f1.txt")).unwrap(), b"alpha");
    assert_eq!(std::fs::read(out.join("f2.txt")).unwrap(), b"beta");
    assert_eq!(std::fs::read(out.join("f3.txt")).unwrap(), b"gamma");
}
