use std::io::Cursor;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipArchive, ZipWriter};

#[test]
fn zip64_with_unsaturated_eocd() {
    check_archive(0);
}

#[test]
fn zip64_locator_outside_eocd_search_window() {
    // Leave only 12 bytes before the EOCD in the final 1024-byte window.
    check_archive(990);
}

fn check_archive(comment_len: usize) {
    let mut writer = ZipWriter::new(Cursor::new(Vec::new()));
    writer.set_comment("x".repeat(comment_len)).unwrap();
    writer.set_raw_zip64_extensible_data_sector(Box::default());
    let options = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
    // The first directory entry spans 46 + 30 bytes, exactly the size of
    // the ZIP64 end record and locator together.
    let first = "a".repeat(30);
    writer.start_file(&first, options).unwrap();
    writer.start_file("second", options).unwrap();
    let mut bytes = writer.finish().unwrap().into_inner();

    // Some writers store the actual directory size in both end records.
    let eocd = bytes.len() - comment_len - 22;
    let zip64 = eocd - 76;
    bytes.copy_within(zip64 + 40..zip64 + 44, eocd + 12);

    let archive = ZipArchive::new(Cursor::new(bytes)).unwrap();
    assert_eq!(archive.offset(), 0);
    let names = archive.file_names().collect::<Result<Vec<_>, _>>().unwrap();
    assert_eq!(names, [first.as_str(), "second"]);
}
