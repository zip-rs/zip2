use std::io::{self, Cursor, Read, Seek, SeekFrom, Write};

use zip::read::{ArchiveOffset, Config};
use zip::result::ZipError;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipArchive, ZipWriter};

fn stored_archive(names: &[&str], zip64: bool) -> Vec<u8> {
    let mut writer = ZipWriter::new(Cursor::new(Vec::new()));
    if zip64 {
        writer.set_raw_zip64_extensible_data_sector(Box::new([]));
    }
    let options = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
    for name in names {
        writer.start_file(*name, options).unwrap();
        writer.write_all(b"contents").unwrap();
    }
    writer.finish().unwrap().into_inner()
}

#[test]
fn rejects_an_archive_above_the_entry_limit() {
    for zip64 in [false, true] {
        let bytes = stored_archive(&["a.txt", "b.txt"], zip64);
        assert!(matches!(
            ZipArchive::with_config_and_max_entries(Config::default(), Cursor::new(&bytes), 1),
            Err(ZipError::EntryCountLimitExceeded {
                entries: 2,
                limit: 1
            })
        ));
        assert_eq!(ZipArchive::new(Cursor::new(&bytes)).unwrap().len(), 2);
    }
}

#[test]
fn stops_at_the_over_limit_archive_in_concatenated_archives() {
    let first = stored_archive(&["first.txt"], false);
    let second = stored_archive(&["second.txt", "third.txt"], false);
    let bytes = [first, second].concat();

    let mut archive =
        ZipArchive::with_config_and_max_entries(Config::default(), Cursor::new(&bytes), 2).unwrap();
    assert_eq!(archive.len(), 2);
    assert!(archive.by_name("second.txt").is_ok());
    assert!(archive.by_name("third.txt").is_ok());

    assert!(matches!(
        ZipArchive::with_config_and_max_entries(Config::default(), Cursor::new(&bytes), 1),
        Err(ZipError::EntryCountLimitExceeded {
            entries: 2,
            limit: 1
        })
    ));
}

#[test]
fn opens_an_archive_at_the_entry_limit() {
    for zip64 in [false, true] {
        let bytes = stored_archive(&["a.txt", "b.txt"], zip64);
        let mut archive =
            ZipArchive::with_config_and_max_entries(Config::default(), Cursor::new(&bytes), 2)
                .unwrap();
        assert_eq!(archive.len(), 2);
        let mut text = String::new();
        archive
            .by_name("b.txt")
            .unwrap()
            .read_to_string(&mut text)
            .unwrap();
        assert_eq!(text, "contents");
    }
}

#[test]
fn a_zero_entry_limit_allows_empty_archives() {
    let bytes = stored_archive(&[], false);
    assert!(
        ZipArchive::with_config_and_max_entries(Config::default(), Cursor::new(&bytes), 0)
            .unwrap()
            .is_empty()
    );

    let bytes = stored_archive(&["a.txt"], false);
    assert!(matches!(
        ZipArchive::with_config_and_max_entries(Config::default(), Cursor::new(&bytes), 0),
        Err(ZipError::EntryCountLimitExceeded {
            entries: 1,
            limit: 0
        })
    ));
}

#[test]
fn rejects_an_over_limit_directory_before_decoding_its_entries() {
    #[derive(Debug)]
    struct SignatureOnlyReader<'a> {
        cursor: Cursor<&'a [u8]>,
        directory_start: u64,
    }

    impl Read for SignatureOnlyReader<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            // Opening can probe the four-byte signature to locate the directory.
            if self.cursor.position() == self.directory_start && buf.len() > 4 {
                return Err(io::Error::other("central entry read"));
            }
            self.cursor.read(buf)
        }
    }

    impl Seek for SignatureOnlyReader<'_> {
        fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
            self.cursor.seek(pos)
        }
    }

    let bytes = stored_archive(&["a.txt", "b.txt"], false);
    let directory_start = ZipArchive::new(Cursor::new(&bytes))
        .unwrap()
        .central_directory_start();
    let reader = || SignatureOnlyReader {
        cursor: Cursor::new(bytes.as_slice()),
        directory_start,
    };
    let config = Config {
        archive_offset: ArchiveOffset::Known(0),
    };

    assert!(matches!(
        ZipArchive::with_config(config, reader()),
        Err(ZipError::Io(e)) if e.to_string() == "central entry read"
    ));
    assert!(matches!(
        ZipArchive::with_config_and_max_entries(config, reader(), 1),
        Err(ZipError::EntryCountLimitExceeded {
            entries: 2,
            limit: 1
        })
    ));
}
