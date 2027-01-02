use std::io::Cursor;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipArchive, ZipWriter};

#[test]
fn zip64_with_unsaturated_eocd() {
    check_archive(0, b"");
}

#[test]
fn zip64_locator_outside_eocd_search_window() {
    // Leave only 12 bytes before the EOCD in the final 1024-byte window.
    check_archive(990, b"");
}

#[test]
fn zip64_with_prepended_data() {
    check_archive(0, b"MZ stub");
}

#[test]
fn zip32_with_stray_zip64_locator() {
    let mut writer = ZipWriter::new(Cursor::new(Vec::new()));
    let options = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
    writer.start_file("file", options).unwrap();
    let mut bytes = writer.finish().unwrap().into_inner();

    // Point the locator at the end of the directory, but leave only padding there.
    let cd_end = bytes.len() - 22;
    let mut footer = [0; 76];
    footer[56..60].copy_from_slice(b"PK\x06\x07");
    footer[64..72].copy_from_slice(&(cd_end as u64).to_le_bytes());
    footer[72] = 1;
    bytes.splice(cd_end..cd_end, footer);

    let mut archive = ZipArchive::new(Cursor::new(bytes)).unwrap();
    assert_eq!(archive.offset(), 0);
    assert_eq!(archive.by_index(0).unwrap().name().unwrap(), "file");
}

#[test]
fn conflicting_entry_counts() {
    let (mut bytes, eocd) = archive_bytes(0);
    bytes[eocd + 8..eocd + 12].copy_from_slice(&[1, 0, 1, 0]);
    assert!(ZipArchive::new(Cursor::new(bytes)).is_err());
}

#[test]
fn conflicting_directory_bounds() {
    let (mut bytes, eocd) = archive_bytes(0);
    // Skip the first entry in the classic directory, keeping its end unchanged.
    bytes[eocd + 12] -= 76;
    bytes[eocd + 16] += 76;
    assert!(ZipArchive::new(Cursor::new(bytes)).is_err());
}

#[test]
fn classic_disk_number_is_checked_before_optional_zip64() {
    let (mut bytes, eocd) = archive_bytes(0);
    bytes[eocd + 4] = 1;
    let err = ZipArchive::new(Cursor::new(bytes)).unwrap_err();
    assert!(err.to_string().contains("Multi-disk"));
}

fn archive_bytes(comment_len: usize) -> (Vec<u8>, usize) {
    let mut writer = ZipWriter::new(Cursor::new(Vec::new()));
    writer.set_comment("x".repeat(comment_len)).unwrap();
    writer.set_raw_zip64_extensible_data_sector(Box::default());
    let options = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
    // The first directory entry spans 46 + 30 bytes, exactly the size of
    // the ZIP64 end record and locator together.
    writer.start_file("a".repeat(30), options).unwrap();
    writer.start_file("second", options).unwrap();
    let mut bytes = writer.finish().unwrap().into_inner();

    // Some writers store the actual directory size in both end records.
    let eocd = bytes.len() - comment_len - 22;
    let zip64 = eocd - 76;
    bytes.copy_within(zip64 + 40..zip64 + 44, eocd + 12);

    (bytes, eocd)
}

fn check_archive(comment_len: usize, prefix: &[u8]) {
    let (mut bytes, _) = archive_bytes(comment_len);
    let first = "a".repeat(30);
    bytes.splice(..0, prefix.iter().copied());
    let archive = ZipArchive::new(Cursor::new(bytes)).unwrap();
    assert_eq!(archive.offset(), prefix.len() as u64);
    let names = archive.file_names().collect::<Result<Vec<_>, _>>().unwrap();
    assert_eq!(names, [first.as_str(), "second"]);
}
