// Test/example setup uses std::fs::create_dir_all directly.
#![allow(clippy::disallowed_methods)]
//! Test related to permissions

#[test]
fn test_write_symlink() {
    // if we specify a symlink, the zip_file should be forced to Unix
    use std::io::Cursor;
    use std::io::Write;
    use zip::CompressionMethod::Stored;
    use zip::HasZipMetadata; // We use the trait here
    use zip::System;
    use zip::ZipArchive;
    use zip::ZipWriter;
    use zip::write::SimpleFileOptions;
    let perms: u32 = 0o755;

    let mut writer = ZipWriter::new(Cursor::new(Vec::new()));
    let options = SimpleFileOptions::default()
        .compression_method(Stored)
        .unix_permissions(perms);

    let filename = format!("test_{perms}.txt");
    writer.start_file(&filename, options).unwrap();
    writer.write_all(b"content").unwrap();

    let symlink_name = format!("test_{perms}_symlink.txt");
    writer
        .add_symlink(&symlink_name, &filename, options)
        .unwrap();

    // Write and read back
    let bytes = writer.finish().unwrap().into_inner();
    let mut reader = ZipArchive::new(Cursor::new(bytes)).unwrap();

    {
        // test the normal file
        let file = reader.by_name(&filename).unwrap();
        #[cfg(windows)]
        let system = System::Dos;
        #[cfg(not(windows))]
        let system = System::Unix;
        // The system of this file depends on the plateform
        assert_eq!(file.get_metadata().system, system);

        // Windows: `unix_mode()` gives the default mode
        #[cfg(windows)]
        assert_eq!(file.unix_mode().unwrap(), 0o100000 | 0o664);

        // Not Windows: Permissions are correctly saved as unix perms
        #[cfg(not(windows))]
        assert_eq!(file.unix_mode().unwrap(), 0o100000 | perms);
    }

    let symlink_file = reader.by_name(&symlink_name).unwrap();
    assert_eq!(symlink_file.get_metadata().system, System::Unix);
    // Windows: The ZipFile is forced to Unix so the permissions are also correctly saved
    // Not Windows: Permissions are correctly saved as unix perms
    assert_eq!(symlink_file.unix_mode().unwrap(), 0o120000 | perms);
}

#[test]
fn unix_mode_dos() {
    use std::io::Cursor;
    use zip::ZipArchive;
    // https://github.com/zip-rs/zip2/issues/737
    // unix_mode_0x081A4000.zip
    let data = [
        0x50, 0x4b, 0x03, 0x04, 0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x21, 0x00, 0x85,
        0x11, 0x4a, 0x0d, 0x0b, 0x00, 0x00, 0x00, 0x0b, 0x00, 0x00, 0x00, 0x0d, 0x00, 0x00, 0x00,
        0x74, 0x65, 0x73, 0x74, 0x5f, 0x66, 0x69, 0x6c, 0x65, 0x2e, 0x74, 0x78, 0x74, 0x68, 0x65,
        0x6c, 0x6c, 0x6f, 0x20, 0x77, 0x6f, 0x72, 0x6c, 0x64, 0x50, 0x4b, 0x01, 0x02, 0x2d, 0x00,
        0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x21, 0x00, 0x85, 0x11, 0x4a, 0x0d, 0x0b,
        0x00, 0x00, 0x00, 0x0b, 0x00, 0x00, 0x00, // file name length
        0x0d, 0x00, // extra field length
        0x00, 0x00, // file comment length
        0x00, 0x00, // disk number start
        0x00, 0x00, // internal file attributes
        0x00, 0x00, // external file attributes
        0x00, 0x40, 0x1a, 0x08, // relative offset of local header
        0x00, 0x00, 0x00, 0x00, // filename: test_file.txt
        0x74, 0x65, 0x73, 0x74, 0x5f, 0x66, 0x69, 0x6c, 0x65, 0x2e, 0x74, 0x78, 0x74,
        // end central header
        0x50, 0x4b, 0x05, 0x06, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x3b, 0x00, 0x00,
        0x00, 0x36, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    let mut archive = ZipArchive::new(Cursor::new(data)).unwrap();
    for i in 0..archive.len() {
        let file = archive.by_index(i).unwrap();
        assert_eq!(
            file.unix_mode(),
            Some(0o100664),
            "file {:?} has unix_mode {:?}",
            file.name(),
            file.unix_mode()
        );
    }
}

#[test]
fn test_set_external_attributes() {
    use std::io::Cursor;
    use std::io::Write;
    use zip::CompressionMethod::Stored;
    use zip::HasZipMetadata; // We use the trait here
    use zip::ZipArchive;
    use zip::ZipWriter;
    use zip::write::SimpleFileOptions;
    let attr: u32 = 0x123456;

    let mut writer = ZipWriter::new(Cursor::new(Vec::new()));
    let options = SimpleFileOptions::default()
        .compression_method(Stored)
        .external_attributes(attr);

    let filename = format!("test_{:?}.txt", attr);
    writer.start_file(&filename, options).unwrap();
    writer.write_all(b"content").unwrap();

    // Write and read back
    let bytes = writer.finish().unwrap().into_inner();
    let mut reader = ZipArchive::new(Cursor::new(bytes)).unwrap();

    let file = reader.by_index(0).unwrap();
    assert_eq!(
        file.get_metadata().external_attributes,
        attr,
        "External attributes mismatch for {:?}",
        attr
    );
}

/// We cannot use fs with miri CI, and this test reads Unix file permissions
#[cfg(all(unix, not(miri)))]
#[test]
fn test_strip_suid() {
    use std::fs;
    use std::io::{Cursor, Write};
    use std::os::unix::fs::PermissionsExt;
    use tempfile::TempDir;

    let temp_dir = TempDir::new().unwrap();
    let zip_buf = {
        let cur = Cursor::new(Vec::new());
        let mut zip = zip::ZipWriter::new(cur);
        let opts = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Stored)
            .unix_permissions(0o755);

        zip.start_file("suid_check", opts).unwrap();
        zip.write_all(b"binary_file").unwrap();

        let mut buf = zip.finish().unwrap().into_inner();

        // Patch central directory to inject SUID bit (0o104755)
        let sig = [0x50, 0x4b, 0x01, 0x02];
        for i in 0..buf.len().saturating_sub(46) {
            if buf[i..i + 4] == sig {
                let off = i + 38;
                let mode: u32 = 0o104755; // regular file + suid + 755
                buf[off..off + 4].copy_from_slice(&(mode << 16).to_le_bytes());
                break;
            }
        }
        buf
    };
    let out_dir = temp_dir.path();
    if out_dir.exists() {
        fs::remove_dir_all(out_dir).unwrap();
    }
    fs::create_dir_all(out_dir).unwrap();

    let reader = Cursor::new(zip_buf);
    let mut zip = zip::ZipArchive::new(reader).unwrap();
    zip.extract(out_dir).unwrap();

    let target = out_dir.join("suid_check");
    let meta = fs::metadata(&target).unwrap();
    let mode = meta.permissions().mode();
    assert!(mode & 0o4000 == 0); // bits got stripped
}

/// We cannot use fs with miri CI, and this test reads Unix file permissions
#[cfg(all(unix, not(miri)))]
#[test]
fn test_strip_sgid() {
    use std::fs;
    use std::io::{Cursor, Write};
    use std::os::unix::fs::PermissionsExt;
    use tempfile::TempDir;

    let temp_dir = TempDir::new().unwrap();
    let zip_buf = {
        let cur = Cursor::new(Vec::new());
        let mut zip = zip::ZipWriter::new(cur);
        let opts = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Stored)
            .unix_permissions(0o755);

        zip.start_file("suid_check", opts).unwrap();
        zip.write_all(b"binary_file").unwrap();

        let mut buf = zip.finish().unwrap().into_inner();

        // Patch central directory to inject SUID bit (0o104755)
        let sig = [0x50, 0x4b, 0x01, 0x02];
        for i in 0..buf.len().saturating_sub(46) {
            if buf[i..i + 4] == sig {
                let off = i + 38;
                let mode: u32 = 0o102755; // regular file + sgid + 755
                buf[off..off + 4].copy_from_slice(&(mode << 16).to_le_bytes());
                break;
            }
        }
        buf
    };
    let out_dir = temp_dir.path();
    if out_dir.exists() {
        fs::remove_dir_all(out_dir).unwrap();
    }
    fs::create_dir_all(out_dir).unwrap();

    let reader = Cursor::new(zip_buf);
    let mut zip = zip::ZipArchive::new(reader).unwrap();
    zip.extract(out_dir).unwrap();

    let target = out_dir.join("suid_check");
    let meta = fs::metadata(&target).unwrap();
    let mode = meta.permissions().mode();
    assert!(mode & 0o2000 == 0); // bits got stripped
}

/// We cannot use fs with miri CI, and this test reads Unix file permissions
#[cfg(all(unix, not(miri)))]
#[test]
fn test_strip_sticky_bit() {
    use std::fs;
    use std::io::{Cursor, Write};
    use std::os::unix::fs::PermissionsExt;
    use tempfile::TempDir;

    let temp_dir = TempDir::new().unwrap();
    let zip_buf = {
        let cur = Cursor::new(Vec::new());
        let mut zip = zip::ZipWriter::new(cur);
        let opts = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Stored)
            .unix_permissions(0o755);

        zip.start_file("suid_check", opts).unwrap();
        zip.write_all(b"binary_file").unwrap();

        let mut buf = zip.finish().unwrap().into_inner();

        // Patch central directory to inject SUID bit (0o104755)
        let sig = [0x50, 0x4b, 0x01, 0x02];
        for i in 0..buf.len().saturating_sub(46) {
            if buf[i..i + 4] == sig {
                let off = i + 38;
                let mode: u32 = 0o101755; // regular file + sticky + 755
                buf[off..off + 4].copy_from_slice(&(mode << 16).to_le_bytes());
                break;
            }
        }
        buf
    };
    let out_dir = temp_dir.path();
    if out_dir.exists() {
        fs::remove_dir_all(out_dir).unwrap();
    }
    fs::create_dir_all(out_dir).unwrap();

    let reader = Cursor::new(zip_buf);
    let mut zip = zip::ZipArchive::new(reader).unwrap();
    zip.extract(out_dir).unwrap();

    let target = out_dir.join("suid_check");
    let meta = fs::metadata(&target).unwrap();
    let mode = meta.permissions().mode();
    assert!(mode & 0o1000 == 0); // bits got stripped
}

/// Directories that extraction creates although the archive has no mode for them.
/// We cannot use fs with miri CI, and these tests read Unix file permissions
#[cfg(all(unix, not(miri)))]
mod dirs_without_a_mode {
    use std::fs;
    use std::io::{Cursor, Write};
    use std::os::unix::fs::PermissionsExt;
    use std::path::Path;
    use tempfile::TempDir;
    use zip::result::ZipResult;
    use zip::unstable::stream::ZipStreamReader;
    use zip::write::SimpleFileOptions;
    use zip::{CompressionMethod, ZipArchive, ZipWriter};

    type Extract = fn(Vec<u8>, &Path) -> ZipResult<()>;

    const EXTRACTORS: &[(&str, Extract)] = &[
        ("extract", |zip, dest| {
            ZipArchive::new(Cursor::new(zip))?.extract(dest)
        }),
        #[cfg(feature = "rayon")]
        ("par_extract", |zip, dest| {
            ZipArchive::new(Cursor::new(zip))?.par_extract(dest)
        }),
        ("stream", |zip, dest| {
            ZipStreamReader::new(Cursor::new(zip)).extract(dest)
        }),
        ("strict stream", |zip, dest| {
            ZipStreamReader::new(Cursor::new(zip))
                .enforce_header_consistency(true)
                .extract(dest)
        }),
    ];

    /// An archive with these files, whose contents are their names, and then these directories. A
    /// directory entry has no mode if its external attributes are 0.
    fn archive(files: &[&str], dirs: &[(&str, Option<u32>)]) -> Vec<u8> {
        let options = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
        let mut zip = ZipWriter::new(Cursor::new(Vec::new()));
        for name in files {
            zip.start_file(*name, options).unwrap();
            zip.write_all(name.as_bytes()).unwrap();
        }
        for (name, mode) in dirs {
            let options = match mode {
                Some(mode) => options.unix_permissions(*mode),
                None => options.external_attributes(0),
            };
            zip.add_directory(*name, options).unwrap();
        }
        zip.finish().unwrap().into_inner()
    }

    fn mode(path: &Path) -> u32 {
        fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    fn set_mode(path: &Path, mode: u32) {
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    }

    /// The mode that the umask and the file system give any new directory in `parent`.
    fn default_mode(parent: &Path) -> u32 {
        let dir = parent.join("ordinary");
        fs::create_dir(&dir).unwrap();
        mode(&dir)
    }

    #[test]
    fn get_the_default_mode() {
        let zip = archive(
            &["site/css/a.css", "site/b.html"],
            &[("site/", None), ("empty/", None)],
        );
        let mut wrong = Vec::new();
        for (extractor, extract) in EXTRACTORS {
            let temp = TempDir::new().unwrap();
            let expected = default_mode(temp.path());
            let dest = temp.path().join("dest");
            extract(zip.clone(), &dest).unwrap();

            for (dir, contents) in [("", 2), ("site", 2), ("site/css", 1), ("empty", 0)] {
                let dir = dest.join(dir);
                if mode(&dir) != expected {
                    let got = mode(&dir);
                    wrong.push(format!(
                        "{extractor}: {dir:?} is {got:#o}, not {expected:#o}"
                    ));
                }
                // Nothing else is left behind.
                let found: Vec<_> = fs::read_dir(&dir).unwrap().collect();
                assert_eq!(found.len(), contents, "{extractor}: {found:?}");
            }
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    #[test]
    fn get_the_default_mode_inside_a_dir_that_becomes_unsearchable() {
        let zip = archive(&["locked/new/a.txt"], &[("locked/", Some(0o600))]);
        for (extractor, extract) in EXTRACTORS {
            let dest = TempDir::new().unwrap();
            let expected = default_mode(dest.path());
            let result = extract(zip.clone(), dest.path());

            let locked = dest.path().join("locked");
            let locked_mode = mode(&locked);
            // Only then can this test and the cleanup look inside.
            set_mode(&locked, 0o700);
            result.unwrap();
            assert_eq!(locked_mode, 0o600, "{extractor}");
            assert_eq!(mode(&locked.join("new")), expected, "{extractor}");
        }
    }

    #[test]
    fn keep_the_mode_of_an_earlier_entry() {
        let zip = archive(&["dir/a.txt"], &[("dir/", Some(0o750)), ("./dir/", None)]);
        for (extractor, extract) in EXTRACTORS {
            if *extractor == "strict stream" {
                // It rejects two entries with the same path.
                continue;
            }
            let dest = TempDir::new().unwrap();
            extract(zip.clone(), dest.path()).unwrap();
            assert_eq!(mode(&dest.path().join("dir")), 0o750, "{extractor}");
        }
    }

    #[test]
    fn stay_private_if_extraction_fails() {
        let mut zip = archive(&["site/css/a.css", "site/css/b.css"], &[]);
        // Damage the contents of the second file, which follow its name.
        let second = b"site/css/b.csssite/css/b.css";
        let at = zip.windows(second.len()).position(|w| w == second).unwrap();
        zip[at + second.len() - 1] ^= 1;

        for (extractor, extract) in EXTRACTORS {
            let dest = TempDir::new().unwrap();
            extract(zip.clone(), dest.path()).unwrap_err();
            if *extractor == "strict stream" {
                assert!(!dest.path().join("site").exists());
                continue;
            }
            for dir in ["site", "site/css"] {
                let got = mode(&dest.path().join(dir));
                assert_eq!(got, 0o700, "{extractor}: mode of {dir}");
            }
        }
    }

    #[test]
    fn do_not_affect_other_dirs() {
        // `own` and `CASE` are created for the files in them, before their entries give them a
        // mode. `case` is the same directory as `CASE` if the file system ignores case.
        let zip = archive(
            &["own/a.txt", "CASE/b.txt", "old/new/c.txt"],
            &[
                ("own/", Some(0o750)),
                ("case/", Some(0o750)),
                ("old/", None),
            ],
        );
        for (extractor, extract) in EXTRACTORS {
            let dest = TempDir::new().unwrap();
            let old = dest.path().join("old");
            fs::create_dir(&old).unwrap();
            set_mode(dest.path(), 0o700);
            set_mode(&old, 0o700);

            extract(zip.clone(), dest.path()).unwrap();
            for (dir, expected) in [("", 0o700), ("old", 0o700), ("own", 0o750), ("case", 0o750)] {
                let got = mode(&dest.path().join(dir));
                assert_eq!(got, expected, "{extractor}: mode of {dir:?}");
            }
        }
    }
}
