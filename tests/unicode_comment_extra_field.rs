//! An Info-ZIP Unicode Comment extra field (0x6375) replaces a file comment whose stored bytes
//! have the CRC-32 the field names (APPNOTE 4.6.8). The CRC is over the comment as stored, so a
//! legacy (non-UTF-8) comment, the case the field exists for, must be matched by its raw bytes.

use std::io::Cursor;
use zip::ZipArchive;

/// "메모" ("memo") in CP949, as a Korean archiver stores a comment without the UTF-8 flag.
const CP949_COMMENT: &[u8] = &[0xB8, 0xDE, 0xB8, 0xF0];

/// A one-file stored archive whose central directory entry has `comment` and `extra`.
fn archive(comment: &[u8], extra: &[u8]) -> Vec<u8> {
    let name = b"a.txt";
    let data = b"hello";
    let crc = crc32fast::hash(data);
    let mut zip = Vec::new();
    zip.extend_from_slice(&0x04034b50u32.to_le_bytes());
    for field in [20u16, 0, 0, 0, 0] {
        zip.extend_from_slice(&field.to_le_bytes());
    }
    for field in [crc, data.len() as u32, data.len() as u32] {
        zip.extend_from_slice(&field.to_le_bytes());
    }
    zip.extend_from_slice(&(name.len() as u16).to_le_bytes());
    zip.extend_from_slice(&0u16.to_le_bytes());
    zip.extend_from_slice(name);
    zip.extend_from_slice(data);

    let central_start = zip.len() as u32;
    zip.extend_from_slice(&0x02014b50u32.to_le_bytes());
    for field in [20u16, 20, 0, 0, 0, 0] {
        zip.extend_from_slice(&field.to_le_bytes());
    }
    for field in [crc, data.len() as u32, data.len() as u32] {
        zip.extend_from_slice(&field.to_le_bytes());
    }
    for field in [name.len(), extra.len(), comment.len(), 0, 0] {
        zip.extend_from_slice(&(field as u16).to_le_bytes());
    }
    zip.extend_from_slice(&0u32.to_le_bytes()); // external attributes
    zip.extend_from_slice(&0u32.to_le_bytes()); // local header offset
    zip.extend_from_slice(name);
    zip.extend_from_slice(extra);
    zip.extend_from_slice(comment);
    let central_size = zip.len() as u32 - central_start;

    zip.extend_from_slice(&0x06054b50u32.to_le_bytes());
    for field in [0u16, 0, 1, 1] {
        zip.extend_from_slice(&field.to_le_bytes());
    }
    zip.extend_from_slice(&central_size.to_le_bytes());
    zip.extend_from_slice(&central_start.to_le_bytes());
    zip.extend_from_slice(&0u16.to_le_bytes());
    zip
}

/// A Unicode Comment extra field holding `utf8`, for a stored comment with CRC-32 `crc`.
fn unicode_comment(crc: u32, utf8: &str) -> Vec<u8> {
    let mut field = 0x6375u16.to_le_bytes().to_vec();
    field.extend_from_slice(&((5 + utf8.len()) as u16).to_le_bytes());
    field.push(1);
    field.extend_from_slice(&crc.to_le_bytes());
    field.extend_from_slice(utf8.as_bytes());
    field
}

fn comment_of(zip: Vec<u8>) -> (String, Vec<u8>) {
    let mut archive = ZipArchive::new(Cursor::new(zip)).unwrap();
    let file = archive.by_index(0).unwrap();
    (file.comment().to_owned(), file.comment_raw().to_vec())
}

#[test]
fn unicode_comment_replaces_a_legacy_comment_with_the_matching_crc() {
    let extra = unicode_comment(crc32fast::hash(CP949_COMMENT), "메모");
    let (comment, raw) = comment_of(archive(CP949_COMMENT, &extra));
    assert_eq!(comment, "메모");
    assert_eq!(raw, CP949_COMMENT);
}

#[test]
fn unicode_comment_with_another_crc_is_ignored() {
    let extra = unicode_comment(crc32fast::hash(b"other"), "메모");
    let (comment, raw) = comment_of(archive(CP949_COMMENT, &extra));
    // The stored bytes, read as CP437.
    assert_eq!(comment, "╕▐╕≡");
    assert_eq!(raw, CP949_COMMENT);
}

#[test]
fn unicode_comment_replaces_an_ascii_comment_with_the_matching_crc() {
    let extra = unicode_comment(crc32fast::hash(b"memo"), "메모");
    let (comment, raw) = comment_of(archive(b"memo", &extra));
    assert_eq!(comment, "메모");
    assert_eq!(raw, b"memo");
}
