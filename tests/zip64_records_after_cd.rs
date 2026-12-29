//! An archive can carry ZIP64 end records although none of the classic EOCD fields is
//! saturated (PyTorch checkpoints are written that way). The records then sit between the
//! central directory and the EOCD, so the central directory does not end where the EOCD starts.

use std::io::Cursor;

fn put_u16(out: &mut Vec<u8>, v: u16) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn put_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn put_u64(out: &mut Vec<u8>, v: u64) {
    out.extend_from_slice(&v.to_le_bytes());
}

/// Three stored files, the first with a name of `first_name_len` bytes, followed by a ZIP64
/// end record, a ZIP64 locator and a classic EOCD with real (not saturated) values.
fn archive(first_name_len: usize) -> Vec<u8> {
    let data = b"hello";
    let crc = crc32fast::hash(data);
    let names: Vec<Vec<u8>> = vec![
        vec![b'a'; first_name_len],
        b"file1".to_vec(),
        b"file2".to_vec(),
    ];
    let mut out = Vec::new();
    let mut cd = Vec::new();
    for name in &names {
        let offset = out.len() as u32;
        put_u32(&mut out, 0x0403_4b50);
        put_u16(&mut out, 0); // version needed
        put_u16(&mut out, 0); // flags
        put_u16(&mut out, 0); // stored
        put_u16(&mut out, 0); // time
        put_u16(&mut out, 0); // date
        put_u32(&mut out, crc);
        put_u32(&mut out, data.len() as u32);
        put_u32(&mut out, data.len() as u32);
        put_u16(&mut out, name.len() as u16);
        put_u16(&mut out, 0); // extra field length
        out.extend_from_slice(name);
        out.extend_from_slice(data);

        put_u32(&mut cd, 0x0201_4b50);
        put_u16(&mut cd, 0); // version made by
        put_u16(&mut cd, 0); // version needed
        put_u16(&mut cd, 0); // flags
        put_u16(&mut cd, 0); // stored
        put_u16(&mut cd, 0); // time
        put_u16(&mut cd, 0); // date
        put_u32(&mut cd, crc);
        put_u32(&mut cd, data.len() as u32);
        put_u32(&mut cd, data.len() as u32);
        put_u16(&mut cd, name.len() as u16);
        put_u16(&mut cd, 0); // extra field length
        put_u16(&mut cd, 0); // comment length
        put_u16(&mut cd, 0); // disk number
        put_u16(&mut cd, 0); // internal attributes
        put_u32(&mut cd, 0); // external attributes
        put_u32(&mut cd, offset);
        cd.extend_from_slice(name);
    }
    let n = names.len() as u64;
    let cd_offset = out.len() as u64;
    let cd_size = cd.len() as u64;
    out.extend_from_slice(&cd);

    let eocd64_offset = out.len() as u64;
    put_u32(&mut out, 0x0606_4b50);
    put_u64(&mut out, 44); // size of the rest of the record
    put_u16(&mut out, 45);
    put_u16(&mut out, 45);
    put_u32(&mut out, 0);
    put_u32(&mut out, 0);
    put_u64(&mut out, n);
    put_u64(&mut out, n);
    put_u64(&mut out, cd_size);
    put_u64(&mut out, cd_offset);

    put_u32(&mut out, 0x0706_4b50);
    put_u32(&mut out, 0);
    put_u64(&mut out, eocd64_offset);
    put_u32(&mut out, 1);

    put_u32(&mut out, 0x0605_4b50);
    put_u16(&mut out, 0);
    put_u16(&mut out, 0);
    put_u16(&mut out, n as u16);
    put_u16(&mut out, n as u16);
    put_u32(&mut out, cd_size as u32);
    put_u32(&mut out, cd_offset as u32);
    put_u16(&mut out, 0);
    out
}

fn open(first_name_len: usize) -> Vec<String> {
    let mut archive = zip::ZipArchive::new(Cursor::new(archive(first_name_len)))
        .unwrap_or_else(|e| panic!("first name of {first_name_len} bytes: {e}"));
    (0..archive.len())
        .map(|i| archive.by_index(i).unwrap().name().unwrap().into_owned())
        .collect()
}

#[test]
fn zip64_records_after_the_central_directory() {
    // With a 30-byte name the first central directory header is 76 bytes long, the same
    // size as the ZIP64 end record and locator together.
    for first_name_len in [29, 30, 31] {
        let first = "a".repeat(first_name_len);
        assert_eq!(open(first_name_len), [first.as_str(), "file1", "file2"]);
    }
}

#[test]
fn zip64_records_after_the_central_directory_with_data_in_front() {
    // Data prepended to the archive still moves every entry by the same amount.
    let mut bytes = vec![0u8; 100];
    bytes.extend_from_slice(&archive(30));
    let mut archive = zip::ZipArchive::new(Cursor::new(bytes)).unwrap();
    assert_eq!(archive.len(), 3);
    let mut text = String::new();
    std::io::Read::read_to_string(&mut archive.by_index(0).unwrap(), &mut text).unwrap();
    assert_eq!(text, "hello");
    assert_eq!(archive.by_index(1).unwrap().name().unwrap(), "file1");
}
