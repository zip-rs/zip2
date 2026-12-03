//! Regression for zip-rs/zip2#1374: `ZipArchive::new` must open an archive whose
//! central-directory extra data contains an unrecognized field that declares more
//! bytes than remain. zip 2.6.1 and minizip already do.

use std::io::{Cursor, Read, Write};

use zip::CompressionMethod;
use zip::write::FullFileOptions;
use zip::{ZipArchive, ZipWriter};

#[test]
fn zip_archive_opens_when_unrecognized_extra_field_length_overruns() {
    let mut writer = ZipWriter::new(Cursor::new(Vec::new()));
    let mut opts = FullFileOptions::default().compression_method(CompressionMethod::Stored);
    opts.add_extra_field(0x9999, &b"abcd"[..], false).unwrap();
    writer.start_file("a.txt", opts).unwrap();
    writer.write_all(b"hello").unwrap();
    let mut bytes = writer.finish().unwrap().into_inner();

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
