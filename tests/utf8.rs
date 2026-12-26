#[test]
#[cfg(feature = "deflate-flate2")]
fn test_utf8_extra_field() {
    use std::io::Cursor;
    use zip::ZipArchive;

    let mut reader =
        ZipArchive::new(Cursor::new(include_bytes!("../tests/data/chinese.zip"))).unwrap();
    reader.by_name("七个房间.txt").unwrap();
}

#[test]
fn test_utf8() {
    use std::io::Cursor;
    use zip::ZipArchive;

    let mut reader =
        ZipArchive::new(Cursor::new(include_bytes!("../tests/data/linux-7z.zip"))).unwrap();
    reader.by_name("你好.txt").unwrap();
}

/// Appending must not write a kept entry's central record with the Unicode name
/// from its 0x7075 extra field while its local header keeps the code-page name.
#[test]
fn new_append_keeps_a_code_page_entry_headers_consistent() {
    use std::io::{Cursor, Write};
    use zip::write::SimpleFileOptions;
    use zip::{ZipArchive, ZipWriter};

    let mut writer = ZipWriter::new_append(Cursor::new(
        include_bytes!("../tests/data/chinese.zip").to_vec(),
    ))
    .unwrap();
    writer
        .start_file("added.txt", SimpleFileOptions::default())
        .unwrap();
    writer.write_all(b"added").unwrap();
    let appended = writer.finish().unwrap().into_inner();

    // The first central record belongs to the kept entry.
    let eocd = appended
        .windows(4)
        .rposition(|w| w == [0x50, 0x4b, 0x05, 0x06])
        .unwrap();
    let central = u32::from_le_bytes(appended[eocd + 16..eocd + 20].try_into().unwrap()) as usize;
    assert_eq!(&appended[central..central + 4], [0x50, 0x4b, 0x01, 0x02]);
    let central_flags = u16::from_le_bytes([appended[central + 8], appended[central + 9]]);
    let central_name_len =
        u16::from_le_bytes([appended[central + 28], appended[central + 29]]) as usize;
    let central_name = &appended[central + 46..central + 46 + central_name_len];

    let local =
        u32::from_le_bytes(appended[central + 42..central + 46].try_into().unwrap()) as usize;
    assert_eq!(&appended[local..local + 4], [0x50, 0x4b, 0x03, 0x04]);
    let local_flags = u16::from_le_bytes([appended[local + 6], appended[local + 7]]);
    let local_name_len = u16::from_le_bytes([appended[local + 26], appended[local + 27]]) as usize;
    let local_name = &appended[local + 30..local + 30 + local_name_len];

    assert_eq!(central_name, local_name);
    assert_eq!(central_flags & 0x800, local_flags & 0x800);

    ZipArchive::new(Cursor::new(&appended))
        .unwrap()
        .validate_header_consistency()
        .unwrap();
}

#[test]
fn test_utf8_2() {
    use std::io::Cursor;
    use zip::ZipArchive;

    let mut reader = ZipArchive::new(Cursor::new(include_bytes!(
        "../tests/data/windows-7zip.zip"
    )))
    .unwrap();
    reader.by_name("你好.txt").unwrap();
}
