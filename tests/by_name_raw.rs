#![cfg(feature = "deflate-flate2")]

use std::io::{Cursor, Read, Write};
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipArchive, ZipWriter};

const CONTENTS: &[u8] = b"some contents, some contents, some contents";

fn archive_with(method: CompressionMethod) -> ZipArchive<Cursor<Vec<u8>>> {
    let mut writer = ZipWriter::new(Cursor::new(Vec::new()));
    writer
        .start_file(
            "entry.txt",
            SimpleFileOptions::default().compression_method(method),
        )
        .unwrap();
    writer.write_all(CONTENTS).unwrap();
    ZipArchive::new(writer.finish().unwrap()).unwrap()
}

fn read_all(mut file: impl Read) -> Vec<u8> {
    let mut buf = Vec::new();
    file.read_to_end(&mut buf).unwrap();
    buf
}

/// The compressed bytes of the only entry, read by index.
fn compressed_bytes(archive: &mut ZipArchive<Cursor<Vec<u8>>>) -> Vec<u8> {
    read_all(archive.by_index_raw(0).unwrap())
}

#[test]
fn get_by_raw_name_decompresses_contents() {
    let mut archive = archive_with(CompressionMethod::Deflated);
    let read = read_all(archive.get_by_raw_name(b"entry.txt").unwrap());
    assert_eq!(read, CONTENTS);
}

#[test]
fn get_raw_by_raw_name_keeps_contents_compressed() {
    let mut archive = archive_with(CompressionMethod::Deflated);
    let expected = compressed_bytes(&mut archive);
    let read = read_all(archive.get_raw_by_raw_name(b"entry.txt").unwrap());
    assert_ne!(read, CONTENTS);
    assert_eq!(read, expected);
}

#[test]
#[allow(deprecated)]
fn by_name_raw_keeps_contents_compressed() {
    let mut archive = archive_with(CompressionMethod::Deflated);
    let expected = compressed_bytes(&mut archive);
    let read = read_all(archive.by_name_raw(b"entry.txt").unwrap());
    assert_ne!(read, CONTENTS);
    assert_eq!(read, expected);
}

#[test]
#[allow(deprecated)]
fn raw_name_lookups_agree_for_stored_entries() {
    let mut archive = archive_with(CompressionMethod::Stored);
    assert_eq!(
        read_all(archive.get_by_raw_name(b"entry.txt").unwrap()),
        CONTENTS
    );
    assert_eq!(
        read_all(archive.get_raw_by_raw_name(b"entry.txt").unwrap()),
        CONTENTS
    );
    assert_eq!(
        read_all(archive.by_name_raw(b"entry.txt").unwrap()),
        CONTENTS
    );
}

#[test]
#[allow(deprecated)]
fn raw_name_lookups_report_missing_entries() {
    let mut archive = archive_with(CompressionMethod::Stored);
    assert!(archive.get_by_raw_name(b"missing").is_err());
    assert!(archive.get_raw_by_raw_name(b"missing").is_err());
    assert!(archive.by_name_raw(b"missing").is_err());
}
