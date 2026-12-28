#![cfg(feature = "ppmd")]

use std::io::{self, Read, Write};
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipArchive};

const IPSUM: &str = "Lorem ipsum dolor sit amet, consectetur adipiscing elit.\n";

#[cfg(not(miri))]
const LEVEL: i64 = 9;

#[cfg(miri)]
const LEVEL: i64 = 1;

#[test]
fn decompress_ppmd_slow_in_miri() {
    let mut v = Vec::new();
    v.extend_from_slice(include_bytes!("data/ppmd.zip"));
    let mut archive = ZipArchive::new(io::Cursor::new(v)).expect("could not open test zip file");

    let mut file = archive
        .by_name("ipsum.txt")
        .expect("could not find file in archive");
    let file_name = file.name().unwrap();
    assert_eq!("ipsum.txt", file_name);

    let mut data = Vec::new();
    file.read_to_end(&mut data).expect("could not read data");
    let content = String::from_utf8(data).expect("data is not valid UTF-8");

    assert_eq!(IPSUM, content);
}

#[test]
fn compress_ppmd_slow_in_miri() {
    let file_name: &str = "test.txt";

    let cursor = {
        let mut zip = zip::ZipWriter::new(io::Cursor::new(Vec::new()));
        zip.start_file(
            file_name,
            SimpleFileOptions::default()
                .compression_method(CompressionMethod::Ppmd)
                .compression_level(Some(LEVEL)),
        )
        .unwrap();
        zip.write_all(IPSUM.as_bytes()).unwrap();

        zip.finish().unwrap()
    };

    let mut archive = ZipArchive::new(cursor).expect("could not open test zip file");

    let mut file = archive.by_name(file_name).expect("could not find file");

    let mut data = Vec::new();
    file.read_to_end(&mut data).expect("could not read data");
    let content = String::from_utf8(data).expect("data is not valid UTF-8");

    assert_eq!(IPSUM, content);
}

#[test]
fn ppmd_version_needed_is_63() {
    // APPNOTE 4.4.3.2: files compressed using PPMd must set the version
    // needed to extract to 6.3, like LZMA.
    let cursor = {
        let mut zip = zip::ZipWriter::new(io::Cursor::new(Vec::new()));
        zip.start_file(
            "test.txt",
            SimpleFileOptions::default()
                .compression_method(CompressionMethod::Ppmd)
                .compression_level(Some(LEVEL)),
        )
        .unwrap();
        zip.write_all(IPSUM.as_bytes()).unwrap();
        zip.finish().unwrap()
    };
    let bytes = cursor.into_inner();
    // Local header: version needed to extract is the u16 at offset 4.
    assert_eq!(u16::from_le_bytes([bytes[4], bytes[5]]), 63);
    let mut archive = ZipArchive::new(io::Cursor::new(bytes)).unwrap();
    let file = archive.by_name("test.txt").unwrap();
    assert_eq!(file.version_needed(), 63);
}
