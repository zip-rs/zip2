//! Data that is copied without recompression has to keep general purpose bits 1 and 2. For Implode
//! they give the window size and the tree count, and for LZMA bit 1 gives the end-of-stream marker.

use std::io::{Cursor, Write};
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipArchive, ZipWriter};

const IMPLODE: &[u8] = include_bytes!("data/legacy/implode.zip");
const LZMA: &[u8] = include_bytes!("data/lzma.zip");

fn assert_kept(bytes: Vec<u8>, name: &str, flags: u16) {
    let mut archive = ZipArchive::new(Cursor::new(&bytes[..])).unwrap();
    let index = archive.index_for_name(name).unwrap();
    let file = archive.by_index_raw(index).unwrap();
    assert_eq!(file.flags().as_u16() & 0b110, flags, "central, {name}");
    let local = usize::try_from(file.header_start()).unwrap() + 6;
    let local = u16::from_le_bytes([bytes[local], bytes[local + 1]]);
    assert_eq!(local & 0b110, flags, "local, {name}");
    drop(file);

    #[cfg(feature = "legacy-zip")]
    if flags == 0b110 {
        let mut content = Vec::new();
        let mut file = archive.by_index(index).unwrap();
        std::io::Read::read_to_end(&mut file, &mut content).unwrap();
        assert_eq!(content, include_bytes!("data/folder/first.txt"));
    }
}

#[test]
fn raw_copy_keeps_compression_flags() {
    for (source, flags) in [(IMPLODE, 0b110), (LZMA, 0b010)] {
        let mut source = ZipArchive::new(Cursor::new(source)).unwrap();
        let name = source.by_index_raw(0).unwrap().name().unwrap().into_owned();
        let mut writer = ZipWriter::new(Cursor::new(Vec::new()));
        let file = source.by_index_raw(0).unwrap();
        writer.raw_copy_file(file).unwrap();
        let file = source.by_index_raw(0).unwrap();
        writer.raw_copy_file_rename(file, "renamed").unwrap();
        let bytes = writer.finish().unwrap().into_inner();
        assert_kept(bytes.clone(), &name, flags);
        assert_kept(bytes, "renamed", flags);
    }
}

#[test]
fn append_keeps_compression_flags() {
    for (source, flags) in [(IMPLODE, 0b110), (LZMA, 0b010)] {
        let mut archive = ZipArchive::new(Cursor::new(source)).unwrap();
        let name = archive
            .by_index_raw(0)
            .unwrap()
            .name()
            .unwrap()
            .into_owned();
        let mut writer = ZipWriter::new_append(Cursor::new(source.to_vec())).unwrap();
        writer.deep_copy_file(&name, "deep").unwrap();
        let options = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
        writer.start_file("added.txt", options).unwrap();
        writer.write_all(b"added").unwrap();
        let bytes = writer.finish().unwrap().into_inner();
        assert_kept(bytes.clone(), &name, flags);
        assert_kept(bytes.clone(), "deep", flags);
        assert_kept(bytes, "added.txt", 0);
    }
}

#[test]
fn merge_keeps_compression_flags() {
    for (source, flags) in [(IMPLODE, 0b110), (LZMA, 0b010)] {
        let mut source = ZipArchive::new(Cursor::new(source)).unwrap();
        let name = source.by_index_raw(0).unwrap().name().unwrap().into_owned();
        let mut writer = ZipWriter::new(Cursor::new(Vec::new()));
        writer.merge_archive(source).unwrap();
        let bytes = writer.finish().unwrap().into_inner();
        assert_kept(bytes, &name, flags);
    }
}
