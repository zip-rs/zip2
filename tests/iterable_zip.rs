//! Tests for the index-free iterable ZIP reader.

use std::io::{Cursor, Read, Seek};

use zip::ZipArchive;
use zip::ZipReadOptions;
use zip::read::Config;
use zip::result::ZipError;
use zip::unstable::read::{ZipIterable, ZipIterableFiles};
#[cfg(feature = "deflate")]
use zip::write::SimpleFileOptions;

/// Builds a minimal ZIP archive with stored entries, including duplicate names if requested.
fn raw_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut archive = Vec::new();
    let mut central_directory = Vec::new();

    for (name, data) in entries {
        let local_header_offset = archive.len() as u32;
        let crc = crc32fast::hash(data);
        let size = data.len() as u32;
        let name_len = name.len() as u16;

        // Local file header.
        archive.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        archive.extend_from_slice(&20u16.to_le_bytes());
        archive.extend_from_slice(&0u16.to_le_bytes());
        archive.extend_from_slice(&0u16.to_le_bytes());
        archive.extend_from_slice(&0u16.to_le_bytes());
        archive.extend_from_slice(&0u16.to_le_bytes());
        archive.extend_from_slice(&crc.to_le_bytes());
        archive.extend_from_slice(&size.to_le_bytes());
        archive.extend_from_slice(&size.to_le_bytes());
        archive.extend_from_slice(&name_len.to_le_bytes());
        archive.extend_from_slice(&0u16.to_le_bytes());
        archive.extend_from_slice(name.as_bytes());
        archive.extend_from_slice(data);

        // Central directory header.
        central_directory.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        central_directory.extend_from_slice(&20u16.to_le_bytes());
        central_directory.extend_from_slice(&20u16.to_le_bytes());
        central_directory.extend_from_slice(&0u16.to_le_bytes());
        central_directory.extend_from_slice(&0u16.to_le_bytes());
        central_directory.extend_from_slice(&0u16.to_le_bytes());
        central_directory.extend_from_slice(&0u16.to_le_bytes());
        central_directory.extend_from_slice(&crc.to_le_bytes());
        central_directory.extend_from_slice(&size.to_le_bytes());
        central_directory.extend_from_slice(&size.to_le_bytes());
        central_directory.extend_from_slice(&name_len.to_le_bytes());
        central_directory.extend_from_slice(&0u16.to_le_bytes());
        central_directory.extend_from_slice(&0u16.to_le_bytes());
        central_directory.extend_from_slice(&0u16.to_le_bytes());
        central_directory.extend_from_slice(&0u16.to_le_bytes());
        central_directory.extend_from_slice(&0u32.to_le_bytes());
        central_directory.extend_from_slice(&local_header_offset.to_le_bytes());
        central_directory.extend_from_slice(name.as_bytes());
    }

    let central_directory_offset = archive.len() as u32;
    let central_directory_size = central_directory.len() as u32;
    archive.extend_from_slice(&central_directory);

    archive.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    archive.extend_from_slice(&0u16.to_le_bytes());
    archive.extend_from_slice(&0u16.to_le_bytes());
    archive.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    archive.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    archive.extend_from_slice(&central_directory_size.to_le_bytes());
    archive.extend_from_slice(&central_directory_offset.to_le_bytes());
    archive.extend_from_slice(&0u16.to_le_bytes());

    archive
}

fn read_entry<R: Read + Seek>(
    entry: zip::read::ZipFileEntry<'_>,
    files: &mut ZipIterableFiles<R>,
) -> Vec<u8> {
    let mut data = Vec::new();
    entry
        .with_reader(files.reader_mut(), ZipReadOptions::new())
        .unwrap()
        .read_to_end(&mut data)
        .unwrap();
    data
}

#[test]
fn iterates_entries_in_central_directory_order() {
    let bytes = raw_zip(&[
        ("a.txt", b"alpha"),
        ("dir/b.bin", b"bravo"),
        ("c.txt", b"charlie"),
    ]);
    let mut archive = ZipIterable::try_new(Cursor::new(bytes), Config::default()).unwrap();

    assert_eq!(archive.len(), 3);
    assert!(!archive.is_empty());

    let files = archive.files().unwrap();
    assert_eq!(files.len(), 3);
    assert_eq!(files.size_hint(), (3, Some(3)));

    let mut names = Vec::new();
    let mut contents = Vec::new();
    while let Some(entry) = files.next() {
        let entry = entry.unwrap();
        names.push(entry.name().unwrap().into_owned());
        contents.push(read_entry(entry, files));
    }

    assert_eq!(names, ["a.txt", "dir/b.bin", "c.txt"]);
    assert_eq!(contents, [b"alpha".as_slice(), b"bravo", b"charlie"]);
    assert!(files.is_empty());
    assert!(files.next().is_none());
}

#[test]
fn files_starts_a_new_pass() {
    let bytes = raw_zip(&[("one.txt", b"1"), ("two.txt", b"2")]);
    let mut archive = ZipIterable::try_new(Cursor::new(bytes), Config::default()).unwrap();

    assert_eq!(archive.files().unwrap().count(), 2);
    assert_eq!(archive.files().unwrap().count(), 2);
}

#[test]
fn archive_len_is_unchanged_by_iteration() {
    let bytes = raw_zip(&[("one.txt", b"1"), ("two.txt", b"2")]);
    let mut archive = ZipIterable::try_new(Cursor::new(bytes), Config::default()).unwrap();

    archive.files().unwrap().next().unwrap().unwrap();
    assert_eq!(archive.len(), 2);

    assert_eq!(archive.files().unwrap().count(), 2);
    assert_eq!(archive.len(), 2);
    assert!(!archive.is_empty());
}

#[test]
fn duplicate_names_are_all_yielded() {
    let bytes = raw_zip(&[("a.txt", b"first"), ("a.txt", b"second")]);

    let mut archive = ZipIterable::try_new(Cursor::new(bytes.clone()), Config::default()).unwrap();
    let files = archive.files().unwrap();
    assert_eq!(files.len(), 2);
    let first = files.next().unwrap().unwrap();
    assert_eq!(read_entry(first, files), b"first");
    let second = files.next().unwrap().unwrap();
    assert_eq!(read_entry(second, files), b"second");
    assert!(files.next().is_none());

    // ZipArchive keeps one entry per name, which is why the iterable reader exists.
    let indexed = ZipArchive::new(Cursor::new(bytes)).unwrap();
    assert_eq!(indexed.len(), 1);
    assert!(indexed.has_duplicate_names());
}

#[test]
fn empty_archive_yields_nothing() {
    let bytes = raw_zip(&[]);
    let mut archive = ZipIterable::try_new(Cursor::new(bytes), Config::default()).unwrap();

    assert_eq!(archive.len(), 0);
    assert!(archive.is_empty());
    assert!(archive.files().unwrap().next().is_none());
}

#[test]
fn reading_an_entry_does_not_disturb_iteration() {
    let bytes = raw_zip(&[("a.txt", b"alpha"), ("b.txt", b"bravo")]);
    let mut archive = ZipIterable::try_new(Cursor::new(bytes), Config::default()).unwrap();
    let files = archive.files().unwrap();

    let first = files.next().unwrap().unwrap();
    let first_data = read_entry(first, files);
    let second = files.next().unwrap().unwrap();
    let second_data = read_entry(second, files);

    assert_eq!(first_data, b"alpha");
    assert_eq!(second_data, b"bravo");
    assert!(files.next().is_none());
}

#[test]
fn handles_prepended_data() {
    let mut prefixed = b"#!/bin/sh\nexit 0\n".to_vec();
    prefixed.extend_from_slice(&raw_zip(&[("a.txt", b"alpha")]));

    let mut archive = ZipIterable::try_new(Cursor::new(prefixed), Config::default()).unwrap();
    let files = archive.files().unwrap();
    let entry = files.next().unwrap().unwrap();
    assert_eq!(read_entry(entry, files), b"alpha");
}

#[test]
fn truncated_archive_is_an_error() {
    let mut bytes = raw_zip(&[("a.txt", b"alpha")]);
    bytes.truncate(bytes.len() - 10);
    assert!(ZipIterable::try_new(Cursor::new(bytes), Config::default()).is_err());
}

#[test]
fn broken_central_header_stops_the_pass() {
    let bytes = raw_zip(&[("a.txt", b"alpha"), ("b.txt", b"bravo")]);
    // The central directory offset is stored in the EOCD, six bytes before its two-byte comment
    // length at the end of the archive.
    let central_directory_offset =
        u32::from_le_bytes(bytes[bytes.len() - 6..bytes.len() - 2].try_into().unwrap()) as usize;
    let first_header_len = 46 + "a.txt".len();
    let mut bytes = bytes;
    let second_header = central_directory_offset + first_header_len;
    bytes[second_header..second_header + 4].copy_from_slice(&[0, 0, 0, 0]);

    let mut archive = ZipIterable::try_new(Cursor::new(bytes), Config::default()).unwrap();
    let files = archive.files().unwrap();

    let first = files.next().unwrap().unwrap();
    assert_eq!(first.name().unwrap(), "a.txt");
    assert!(files.next().unwrap().is_err());
    assert!(files.next().is_none());
}

#[test]
#[cfg(feature = "deflate")]
fn matches_zip_archive_for_deflated_archives() {
    use std::io::Write;
    use zip::CompressionMethod;

    let mut writer = zip::ZipWriter::new(Cursor::new(Vec::new()));
    let options = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
    for index in 0..50 {
        writer
            .start_file(format!("entry-{index}.txt"), options)
            .unwrap();
        write!(writer, "contents of entry {index}").unwrap();
    }
    let bytes = writer.finish().unwrap().into_inner();

    let mut indexed = ZipArchive::new(Cursor::new(&bytes)).unwrap();
    let expected: Vec<_> = (0..indexed.len())
        .map(|index| {
            let mut file = indexed.by_index(index).unwrap();
            let name = file.name().unwrap().into_owned();
            let mut data = Vec::new();
            file.read_to_end(&mut data).unwrap();
            (name, data)
        })
        .collect();

    let mut iterable = ZipIterable::try_new(Cursor::new(&bytes), Config::default()).unwrap();
    let files = iterable.files().unwrap();
    let mut actual = Vec::new();
    while let Some(entry) = files.next() {
        let entry = entry.unwrap();
        let name = entry.name().unwrap().into_owned();
        actual.push((name.clone(), read_entry(entry, files)));
    }

    assert_eq!(actual, expected);
}

/// Overwrites the first central-directory header's file name in place.
fn spoof_first_central_name(bytes: &mut [u8], name: &[u8]) {
    let central = bytes
        .windows(4)
        .position(|s| s == b"PK\x01\x02")
        .expect("central directory header must exist");
    let name_len = u16::from_le_bytes(bytes[central + 28..central + 30].try_into().unwrap());
    assert_eq!(usize::from(name_len), name.len());
    bytes[central + 46..central + 46 + name.len()].copy_from_slice(name);
}

#[test]
fn enforce_header_consistency_rejects_dual_header_mismatch() {
    let mut bytes = raw_zip(&[("cron_worker.sh", b"#!/bin/sh\necho pwned\n")]);
    spoof_first_central_name(&mut bytes, b"benign_doc.pdf");

    // Without the option the central directory name wins, for backwards compatibility.
    let mut lenient = ZipIterable::try_new(Cursor::new(bytes.clone()), Config::default()).unwrap();
    let entry = lenient.files().unwrap().next().unwrap().unwrap();
    assert_eq!(entry.name().unwrap(), "benign_doc.pdf");

    // With the option, the mismatch is reported and stops the pass.
    let mut strict = ZipIterable::try_new(Cursor::new(bytes), Config::default())
        .unwrap()
        .enforce_header_consistency(true);
    let files = strict.files().unwrap();
    match files.next() {
        Some(Err(ZipError::InvalidArchive(message))) => {
            assert!(message.contains("filename mismatch"), "{message}");
        }
        other => panic!("expected a header inconsistency error, got {other:?}"),
    }
    assert!(files.next().is_none());
}

#[test]
fn enforce_header_consistency_rejects_local_crc_mismatch() {
    let mut bytes = raw_zip(&[("a.txt", b"alpha")]);
    // The CRC32 lives at offset 14 of the local file header.
    bytes[14..18].copy_from_slice(&0xDEAD_BEEFu32.to_le_bytes());

    let mut archive = ZipIterable::try_new(Cursor::new(bytes), Config::default())
        .unwrap()
        .enforce_header_consistency(true);
    let files = archive.files().unwrap();
    match files.next() {
        Some(Err(ZipError::InvalidArchive(message))) => {
            assert!(message.contains("CRC32"), "{message}");
        }
        other => panic!("expected a header inconsistency error, got {other:?}"),
    }
}

#[test]
fn enforce_header_consistency_accepts_valid_archive() {
    let bytes = raw_zip(&[("a.txt", b"alpha"), ("dir/b.bin", b"bravo")]);
    let mut archive = ZipIterable::try_new(Cursor::new(bytes), Config::default())
        .unwrap()
        .enforce_header_consistency(true);
    let files = archive.files().unwrap();

    let mut names = Vec::new();
    let mut contents = Vec::new();
    while let Some(entry) = files.next() {
        let entry = entry.unwrap();
        names.push(entry.name().unwrap().into_owned());
        contents.push(read_entry(entry, files));
    }

    assert_eq!(names, ["a.txt", "dir/b.bin"]);
    assert_eq!(contents, [b"alpha".as_slice(), b"bravo"]);
}

#[test]
fn enforce_header_consistency_accepts_prepended_data() {
    let mut prefixed = b"#!/bin/sh\nexit 0\n".to_vec();
    prefixed.extend_from_slice(&raw_zip(&[("a.txt", b"alpha")]));

    let mut archive = ZipIterable::try_new(Cursor::new(prefixed), Config::default())
        .unwrap()
        .enforce_header_consistency(true);
    let files = archive.files().unwrap();
    let entry = files.next().unwrap().unwrap();
    assert_eq!(read_entry(entry, files), b"alpha");
}

#[test]
fn enforce_header_consistency_still_yields_duplicate_names() {
    // Duplicate names are the reason this reader exists, so they are not an inconsistency.
    let bytes = raw_zip(&[("a.txt", b"first"), ("a.txt", b"second")]);
    let mut archive = ZipIterable::try_new(Cursor::new(bytes), Config::default())
        .unwrap()
        .enforce_header_consistency(true);
    let files = archive.files().unwrap();

    let first = files.next().unwrap().unwrap();
    assert_eq!(read_entry(first, files), b"first");
    let second = files.next().unwrap().unwrap();
    assert_eq!(read_entry(second, files), b"second");
    assert!(files.next().is_none());
}

#[test]
fn fake_eocd_in_comment_falls_back_to_real_eocd() {
    use std::io::Write;
    use zip::CompressionMethod;
    use zip::write::SimpleFileOptions;

    // 22-byte fake EOCD inside the archive comment declaring 65,535 entries in a size too small
    // to hold them, with a 0-byte comment so it aligns with EOF.
    let fake_eocd: [u8; 22] = [
        0x50, 0x4b, 0x05, 0x06, // EOCD magic
        0x00, 0x00, // disk number
        0x00, 0x00, // disk with CD
        0xff, 0xff, // entries on this disk (65535)
        0xff, 0xff, // total entries (65535)
        0x00, 0x05, 0x06, 0x00, // CD size (394,496 bytes < 65535 * 46)
        0x06, 0x00, 0x00, 0x00, // CD offset
        0x00, 0x00, // comment length (0)
    ];

    let mut writer = zip::ZipWriter::new(Cursor::new(Vec::new()));
    writer
        .set_raw_comment(fake_eocd.to_vec().into_boxed_slice())
        .unwrap();
    let stored = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
    writer.start_file("a.txt", stored).unwrap();
    writer.write_all(b"alpha").unwrap();
    let bytes = writer.finish().unwrap().into_inner();

    let mut archive = ZipIterable::try_new(Cursor::new(bytes), Config::default()).unwrap();
    assert_eq!(archive.len(), 1);
    let files = archive.files().unwrap();
    let entry = files.next().unwrap().unwrap();
    assert_eq!(entry.name().unwrap(), "a.txt");
    assert_eq!(read_entry(entry, files), b"alpha");
    assert!(files.next().is_none());
}

#[test]
fn multidisk_zip64_eocd_does_not_fall_back_to_earlier_eocd() {
    use zip::result::ZipError;

    // Start with a valid single-disk archive, then append a trailing ZIP64 EOCD declaring
    // `disk_number = 0` and `disk_with_central_directory = 1` (multi-disk) whose CD does not
    // abut the EOCD. ZipIterable must reject it as unsupported rather than falling back to the
    // earlier single-disk EOCD (which would allow ZIP cloaking).
    let mut bytes = raw_zip(&[("a.txt", b"alpha")]);
    let eocd64_offset = bytes.len() as u64;

    // ZIP64 End of Central Directory record (56 bytes: 4-byte magic + 8-byte record_size + 44 bytes)
    bytes.extend_from_slice(&0x0606_4b50u32.to_le_bytes()); // signature
    bytes.extend_from_slice(&44u64.to_le_bytes()); // record_size
    bytes.extend_from_slice(&45u16.to_le_bytes()); // version_made_by
    bytes.extend_from_slice(&45u16.to_le_bytes()); // version_needed_to_extract
    bytes.extend_from_slice(&0u32.to_le_bytes()); // disk_number
    bytes.extend_from_slice(&1u32.to_le_bytes()); // disk_with_central_directory (multi-disk)
    bytes.extend_from_slice(&1u64.to_le_bytes()); // number_of_files_on_this_disk
    bytes.extend_from_slice(&1u64.to_le_bytes()); // number_of_files
    bytes.extend_from_slice(&46u64.to_le_bytes()); // central_directory_size
    bytes.extend_from_slice(&0u64.to_le_bytes()); // central_directory_offset (does not abut eocd64)

    // ZIP64 End of Central Directory locator (20 bytes)
    bytes.extend_from_slice(&0x0706_4b50u32.to_le_bytes()); // signature
    bytes.extend_from_slice(&1u32.to_le_bytes()); // disk_with_central_directory (matches eocd64)
    bytes.extend_from_slice(&eocd64_offset.to_le_bytes()); // end_of_central_directory_offset
    bytes.extend_from_slice(&1u32.to_le_bytes()); // number_of_disks

    // ZIP32 End of Central Directory record (22 bytes) signaling ZIP64
    bytes.extend_from_slice(&0x0605_4b50u32.to_le_bytes()); // signature
    bytes.extend_from_slice(&0u16.to_le_bytes()); // disk_number
    bytes.extend_from_slice(&0xffffu16.to_le_bytes()); // disk_with_central_directory
    bytes.extend_from_slice(&0xffffu16.to_le_bytes()); // number_of_files_on_this_disk
    bytes.extend_from_slice(&0xffffu16.to_le_bytes()); // number_of_files
    bytes.extend_from_slice(&0xffff_ffffu32.to_le_bytes()); // central_directory_size
    bytes.extend_from_slice(&0xffff_ffffu32.to_le_bytes()); // central_directory_offset
    bytes.extend_from_slice(&0u16.to_le_bytes()); // comment_length

    let err = ZipIterable::try_new(Cursor::new(bytes), Config::default()).unwrap_err();
    assert!(
        matches!(err, ZipError::UnsupportedArchive(_)),
        "expected UnsupportedArchive for multi-disk EOCD, got {err:?}"
    );
}

#[test]
fn fake_eocd_in_comment_with_inflated_cd_size_falls_back_to_real_eocd() {
    use std::io::Write;
    use zip::CompressionMethod;
    use zip::write::SimpleFileOptions;

    // 22-byte fake EOCD in the archive comment with an inflated `central_directory_size`
    // (0xFFFF_FFFF) so `number_of_files (10) <= directory_size / 46`, even though fewer than
    // 10 * 46 bytes physically exist between `directory_start` and the fake EOCD.
    let fake_eocd: [u8; 22] = [
        0x50, 0x4b, 0x05, 0x06, // EOCD magic
        0x00, 0x00, // disk number
        0x00, 0x00, // disk with CD
        0x0a, 0x00, // entries on this disk (10)
        0x0a, 0x00, // total entries (10)
        0xff, 0xff, 0xff, 0xff, // inflated CD size (passes directory_size / 46)
        0x06, 0x00, 0x00, 0x00, // CD offset
        0x00, 0x00, // comment length (0)
    ];

    let mut writer = zip::ZipWriter::new(Cursor::new(Vec::new()));
    writer
        .set_raw_comment(fake_eocd.to_vec().into_boxed_slice())
        .unwrap();
    let stored = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
    writer.start_file("a.txt", stored).unwrap();
    writer.write_all(b"alpha").unwrap();
    let bytes = writer.finish().unwrap().into_inner();

    let mut archive = ZipIterable::try_new(Cursor::new(bytes), Config::default()).unwrap();
    assert_eq!(archive.len(), 1);
    let files = archive.files().unwrap();
    let entry = files.next().unwrap().unwrap();
    assert_eq!(entry.name().unwrap(), "a.txt");
    assert_eq!(read_entry(entry, files), b"alpha");
    assert!(files.next().is_none());
}

#[test]
fn options_enforce_header_consistency_rejects_dual_header_mismatch_via_with_reader() {
    let valid_bytes = raw_zip(&[("cron_worker.sh", b"#!/bin/sh\necho pwned\n")]);
    let mut spoofed_bytes = valid_bytes.clone();
    spoof_first_central_name(&mut spoofed_bytes, b"benign_doc.pdf");

    // `files_with_cloned_reader(ZipReadOptions::enforce_header_consistency(true))` must validate
    // even when `ZipIterable::enforce_header_consistency` was not enabled.
    let mut iterable =
        ZipIterable::try_new(Cursor::new(spoofed_bytes.clone()), Config::default()).unwrap();
    let mut files = iterable
        .files_with_cloned_reader(ZipReadOptions::new().enforce_header_consistency(true))
        .unwrap();
    match files.next() {
        Some(Err(ZipError::InvalidArchive(message))) => {
            assert!(message.contains("filename mismatch"), "{message}");
        }
        other => panic!("expected filename mismatch error, got {other:?}"),
    }
    assert!(files.next().is_none());

    // `files_with_reader` must validate against the supplied `body_reader`, even if
    // `metadata_reader` saw a matching LFH.
    let mut split_body_bytes = valid_bytes.clone();
    split_body_bytes[30..44].copy_from_slice(b"benign_doc.pdf");
    let mut split_iterable = ZipIterable::try_new(Cursor::new(valid_bytes), Config::default())
        .unwrap()
        .enforce_header_consistency(true);
    let mut split_files = split_iterable
        .files_with_reader(
            Cursor::new(split_body_bytes),
            ZipReadOptions::new().enforce_header_consistency(true),
        )
        .unwrap();
    assert!(matches!(
        split_files.next(),
        Some(Err(ZipError::InvalidArchive(_)))
    ));

    // Manual `files()` + `entry.with_reader(..., options)` also enforces the flag.
    let mut manual_iterable =
        ZipIterable::try_new(Cursor::new(spoofed_bytes), Config::default()).unwrap();
    let files = manual_iterable.files().unwrap();
    let entry = files.next().unwrap().unwrap();
    let err = entry
        .with_reader(
            files.reader_mut(),
            ZipReadOptions::new().enforce_header_consistency(true),
        )
        .unwrap_err();
    assert!(matches!(err, ZipError::InvalidArchive(_)));

    // `BestAvailable` behaves like `Full` on central-directory-backed iterable entries,
    // while `LocalOnly` skips CDFH-vs-LFH name comparison.
    let mut mode_iterable = ZipIterable::try_new(
        Cursor::new(bytes_for_modes(b"cron_worker.sh", b"benign_doc.pdf")),
        Config::default(),
    )
    .unwrap();
    let mut best_files = mode_iterable
        .files_with_cloned_reader(
            ZipReadOptions::new()
                .header_consistency_mode(Some(zip::HeaderConsistencyMode::BestAvailable)),
        )
        .unwrap();
    assert!(matches!(
        best_files.next(),
        Some(Err(ZipError::InvalidArchive(_)))
    ));
    drop(best_files);

    let mut local_files = mode_iterable
        .files_with_cloned_reader(
            ZipReadOptions::new()
                .header_consistency_mode(Some(zip::HeaderConsistencyMode::LocalOnly)),
        )
        .unwrap();
    assert!(matches!(local_files.next(), Some(Ok(_))));
}

fn bytes_for_modes(local_name: &[u8], central_name: &[u8]) -> Vec<u8> {
    let mut bytes = raw_zip(&[(std::str::from_utf8(local_name).unwrap(), b"payload")]);
    spoof_first_central_name(&mut bytes, central_name);
    bytes
}

#[test]
fn options_enforce_header_consistency_rejects_local_crc_mismatch_via_with_reader() {
    let mut bytes = raw_zip(&[("a.txt", b"alpha")]);
    bytes[14..18].copy_from_slice(&0xDEAD_BEEFu32.to_le_bytes());

    let mut iterable = ZipIterable::try_new(Cursor::new(bytes), Config::default()).unwrap();
    let mut files = iterable
        .files_with_cloned_reader(ZipReadOptions::new().enforce_header_consistency(true))
        .unwrap();
    match files.next() {
        Some(Err(ZipError::InvalidArchive(message))) => {
            assert!(message.contains("CRC32"), "{message}");
        }
        other => panic!("expected CRC32 mismatch error, got {other:?}"),
    }
}

#[test]
fn options_enforce_header_consistency_accepts_valid_and_prefixed_archives_via_with_reader() {
    let mut prefixed = b"#!/bin/sh\nexit 0\n".to_vec();
    prefixed.extend_from_slice(&raw_zip(&[("a.txt", b"first"), ("a.txt", b"second")]));

    let mut iterable = ZipIterable::try_new(Cursor::new(prefixed), Config::default()).unwrap();
    let mut files = iterable
        .files_with_cloned_reader(ZipReadOptions::new().enforce_header_consistency(true))
        .unwrap();

    let mut read_all = Vec::new();
    while let Some(res) = files.next() {
        let mut file = res.unwrap();
        let mut buf = Vec::new();
        file.read_to_end(&mut buf).unwrap();
        read_all.push((file.name().unwrap().into_owned(), buf));
    }
    assert_eq!(
        read_all,
        vec![
            ("a.txt".to_owned(), b"first".to_vec()),
            ("a.txt".to_owned(), b"second".to_vec()),
        ]
    );
}
