use std::io;

use zip::ZipArchive;

#[test]
fn test_ntfs_extra_field_timestamp_parsing() {
    let mut archive = ZipArchive::new(io::Cursor::new(include_bytes!("../tests/data/ntfs.zip")))
        .expect("couldn't open test zip file");

    let file = archive
        .by_name("test.txt")
        .expect("expected file 'test.txt' to be present in ntfs.zip test archive");

    let timestamp = file
        .extra_data_fields()
        .find_map(|field| match field {
            zip::ExtraField::Ntfs(ts) => Some(ts),
            _ => None,
        })
        .expect("Expected NTFS extra field in test.txt");

    // Expected NTFS mtime for "test.txt" in ntfs.zip: 2025-01-14 11:21:54.416939 UTC.
    // NTFS timestamps are stored as the number of 100-nanosecond intervals since
    // 1601-01-01 00:00:00 UTC; 133_813_273_144_169_390 is the tick count for that datetime.
    const EXPECTED_MTIME_TICKS: u64 = 133_813_273_144_169_390;
    assert_eq!(timestamp.mtime(), EXPECTED_MTIME_TICKS);
    #[cfg(feature = "nt-time")]
    {
        // The `time::UtcDateTime` equivalent of `EXPECTED_MTIME_TICKS`.
        const EXPECTED_DATETIME: time::UtcDateTime =
            time::macros::utc_datetime!(2025-01-14 11:21:54.416_939_000);
        assert_eq!(
            time::UtcDateTime::try_from(timestamp.modified_file_time()).unwrap(),
            EXPECTED_DATETIME
        );
    }

    assert_eq!(timestamp.atime(), 0);
    #[cfg(feature = "nt-time")]
    assert_eq!(
        timestamp.accessed_file_time(),
        nt_time::FileTime::NT_TIME_EPOCH
    );

    assert_eq!(timestamp.ctime(), 0);
    #[cfg(feature = "nt-time")]
    assert_eq!(
        timestamp.created_file_time(),
        nt_time::FileTime::NT_TIME_EPOCH
    );
}

#[test]
fn raw_copy_touch_does_not_preserve_old_ntfs_times() {
    use zip::{DateTime, ZipWriter};

    let mut source = ZipArchive::new(io::Cursor::new(include_bytes!("../tests/data/ntfs.zip")))
        .expect("couldn't open test zip file");
    let modified = DateTime::from_date_and_time(2024, 1, 2, 3, 4, 6).unwrap();
    let mut copy = ZipWriter::new(io::Cursor::new(Vec::new()));
    copy.raw_copy_file_touch(source.by_name("test.txt").unwrap(), modified, None)
        .unwrap();
    let mut copied = ZipArchive::new(copy.finish().unwrap()).unwrap();
    let file = copied.by_name("test.txt").unwrap();
    assert_eq!(file.last_modified(), Some(modified));
    assert!(
        !file
            .extra_data_fields()
            .any(|field| matches!(field, zip::ExtraField::Ntfs(_)))
    );
}

#[test]
fn raw_copy_touch_drops_unparsed_ntfs_field() {
    use std::io::Write;
    use zip::{DateTime, ExtraField, ZipWriter, write::FullFileOptions};

    // 40 bytes: the times (tag 1) and a second tag, so the field stays unparsed.
    let mut ntfs = [0u8; 40];
    ntfs[4] = 1;
    ntfs[6] = 24;
    ntfs[32] = 2;
    ntfs[34] = 4;
    let mut options = FullFileOptions::default();
    options.add_extra_field(0x000a, ntfs, false).unwrap();
    let mut writer = ZipWriter::new(io::Cursor::new(Vec::new()));
    writer.start_file("a.txt", options).unwrap();
    writer.write_all(b"hello").unwrap();

    let mut source = ZipArchive::new(writer.finish().unwrap()).unwrap();
    let modified = DateTime::from_date_and_time(2024, 1, 2, 3, 4, 6).unwrap();
    let mut copy = ZipWriter::new(io::Cursor::new(Vec::new()));
    copy.raw_copy_file_touch(source.by_name("a.txt").unwrap(), modified, None)
        .unwrap();
    let mut copied = ZipArchive::new(copy.finish().unwrap()).unwrap();
    let file = copied.by_name("a.txt").unwrap();
    assert!(
        !file
            .extra_data_fields()
            .any(|field| matches!(field, ExtraField::Custom(c) if c.header_id == 0x000a))
    );
}
