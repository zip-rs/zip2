// Test/example setup uses std::fs::create_dir_all directly.
#![allow(clippy::disallowed_methods)]
/// Only on native because we cannot use fs with miri CI
#[cfg(not(miri))]
#[test]
fn test_is_symlink() -> std::io::Result<()> {
    use std::io::Cursor;
    use tempfile::TempDir;
    use zip::ZipArchive;

    let mut reader = ZipArchive::new(Cursor::new(include_bytes!("../tests/data/symlink.zip")))?;
    assert!(reader.by_index(0)?.is_symlink());
    let tempdir = TempDir::with_prefix("test_is_symlink")?;
    reader.extract(&tempdir)?;
    assert!(tempdir.path().join("bar").is_symlink());
    Ok(())
}

#[test]
#[cfg(all(unix, not(miri)))]
fn extract_should_respect_links() -> zip::result::ZipResult<()> {
    use std::fs;
    use std::io::{Cursor, Write};
    use std::path::Path;
    use tempfile::TempDir;
    use zip::write::SimpleFileOptions;
    use zip::{CompressionMethod, ZipWriter};

    // A small package with two links to a sibling file covers the behavior
    // previously tested by a 35 MiB archive containing an unused executable.
    let options = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
    let mut writer = ZipWriter::new(Cursor::new(Vec::new()));
    writer.add_directory("package/bin/", options)?;
    writer.start_file("package/bin/program", options)?;
    writer.write_all(b"program contents")?;
    writer.add_symlink("package/bin/program-lua", "program", options)?;
    writer.add_symlink("package/bin/program-server", "program", options)?;
    let mut archive = writer.finish_into_readable()?;

    let temp_dir = TempDir::with_prefix("extract_should_respect_links")?;
    archive.extract(&temp_dir)?;

    for name in ["program-lua", "program-server"] {
        let path = temp_dir.path().join("package/bin").join(name);
        assert_eq!(fs::read_link(&path)?, Path::new("program"));
        assert_eq!(fs::read(&path)?, b"program contents");
    }

    Ok(())
}

/// A symlink entry whose central directory declares an absurd uncompressed size
/// must be rejected, not pre-allocated.
///
/// The declared size comes from the archive itself. Before the fix, `extract`
/// passed it straight to `Vec::with_capacity`, so a hostile entry could ask for
/// 2^62 bytes and abort the whole process ("memory allocation of ... failed").
/// A symlink target is a path, so a size this large is malformed and the entry
/// must come back as an error.
#[cfg(not(miri))]
#[test]
fn extract_symlink_with_hostile_declared_size() -> zip::result::ZipResult<()> {
    use std::io::Cursor;
    use tempfile::TempDir;
    use zip::ZipArchive;

    /// One entry, flagged as a symlink, whose Zip64 extra field claims
    /// `declared_size` uncompressed bytes while storing only `payload`.
    fn build(declared_size: u64, payload: &[u8]) -> Vec<u8> {
        const S_IFLNK: u32 = 0o120_000;
        const SENTINEL: u32 = 0xFFFF_FFFF;
        let name = b"link";
        let mut o = Vec::new();

        // local file header
        o.extend_from_slice(&[0x50, 0x4b, 0x03, 0x04]);
        o.extend_from_slice(&45u16.to_le_bytes()); // version needed: zip64
        o.extend_from_slice(&0u16.to_le_bytes()); // flags
        o.extend_from_slice(&0u16.to_le_bytes()); // method: Stored
        o.extend_from_slice(&0u16.to_le_bytes()); // mod time
        o.extend_from_slice(&0x21u16.to_le_bytes()); // mod date
        o.extend_from_slice(&0u32.to_le_bytes()); // crc32
        o.extend_from_slice(&SENTINEL.to_le_bytes());
        o.extend_from_slice(&SENTINEL.to_le_bytes());
        o.extend_from_slice(&(name.len() as u16).to_le_bytes());
        o.extend_from_slice(&20u16.to_le_bytes()); // zip64 extra field
        o.extend_from_slice(name);
        o.extend_from_slice(&0x0001u16.to_le_bytes()); // zip64 header id
        o.extend_from_slice(&16u16.to_le_bytes());
        o.extend_from_slice(&declared_size.to_le_bytes());
        o.extend_from_slice(&(payload.len() as u64).to_le_bytes());
        o.extend_from_slice(payload);

        let cd_offset = o.len() as u32;

        // central directory header
        o.extend_from_slice(&[0x50, 0x4b, 0x01, 0x02]);
        o.extend_from_slice(&0x031Eu16.to_le_bytes()); // version made by: Unix
        o.extend_from_slice(&45u16.to_le_bytes());
        o.extend_from_slice(&0u16.to_le_bytes());
        o.extend_from_slice(&0u16.to_le_bytes());
        o.extend_from_slice(&0u16.to_le_bytes());
        o.extend_from_slice(&0x21u16.to_le_bytes());
        o.extend_from_slice(&0u32.to_le_bytes()); // crc32
        o.extend_from_slice(&SENTINEL.to_le_bytes());
        o.extend_from_slice(&SENTINEL.to_le_bytes());
        o.extend_from_slice(&(name.len() as u16).to_le_bytes());
        o.extend_from_slice(&20u16.to_le_bytes());
        o.extend_from_slice(&0u16.to_le_bytes()); // comment len
        o.extend_from_slice(&0u16.to_le_bytes()); // disk number start
        o.extend_from_slice(&0u16.to_le_bytes()); // internal attrs
        o.extend_from_slice(&((S_IFLNK | 0o777) << 16).to_le_bytes()); // symlink
        o.extend_from_slice(&0u32.to_le_bytes()); // local header offset
        o.extend_from_slice(name);
        o.extend_from_slice(&0x0001u16.to_le_bytes());
        o.extend_from_slice(&16u16.to_le_bytes());
        o.extend_from_slice(&declared_size.to_le_bytes());
        o.extend_from_slice(&(payload.len() as u64).to_le_bytes());

        let cd_size = o.len() as u32 - cd_offset;

        // end of central directory
        o.extend_from_slice(&[0x50, 0x4b, 0x05, 0x06]);
        o.extend_from_slice(&0u16.to_le_bytes());
        o.extend_from_slice(&0u16.to_le_bytes());
        o.extend_from_slice(&1u16.to_le_bytes());
        o.extend_from_slice(&1u16.to_le_bytes());
        o.extend_from_slice(&cd_size.to_le_bytes());
        o.extend_from_slice(&cd_offset.to_le_bytes());
        o.extend_from_slice(&0u16.to_le_bytes());
        o
    }

    for declared_size in [1u64 << 40, 1u64 << 62, u64::MAX] {
        let mut reader = ZipArchive::new(Cursor::new(build(declared_size, b"/etc/passwd")))?;
        assert!(reader.by_index(0)?.is_symlink());
        let tempdir = TempDir::with_prefix("test_hostile_symlink_size")?;

        let err = reader
            .extract(&tempdir)
            .expect_err("oversized symlink target must be rejected");
        assert!(
            matches!(err, zip::result::ZipError::InvalidArchive(_)),
            "expected InvalidArchive for a {declared_size} byte symlink target, got {err:?}"
        );
    }

    Ok(())
}

/// Symlinks being extracted shouldn't be followed out of the destination directory.
/// Only on native because we cannot use fs with miri CI
#[cfg(not(miri))]
#[test]
fn test_cannot_symlink_outside_destination() -> zip::result::ZipResult<()> {
    use std::fs::create_dir;
    use std::io::Cursor;
    use tempfile::TempDir;
    use zip::ZipWriter;
    use zip::write::SimpleFileOptions;

    let mut writer = ZipWriter::new(Cursor::new(Vec::new()));
    writer.add_symlink("symlink/", "../dest-sibling/", SimpleFileOptions::default())?;
    writer.start_file("symlink/dest-file", SimpleFileOptions::default())?;
    let mut reader = writer.finish_into_readable()?;
    let dest_parent = TempDir::with_prefix("read__test_cannot_symlink_outside_destination")?;
    let dest_sibling = dest_parent.path().join("dest-sibling");
    create_dir(&dest_sibling)?;
    let dest = dest_parent.path().join("dest");
    create_dir(&dest)?;
    assert!(reader.extract(dest).is_err());
    assert!(!dest_sibling.join("dest-file").exists());
    Ok(())
}

/// A symlink target that is only *lexically* inside the destination must not be usable
/// to escape it: `a -> <dest>/b/sub` passes a lexical prefix check, but resolving it
/// traverses `b`, which points out of the destination.
///
/// Regression test for GHSA-hjqx-j4rw-g7xv.
/// Only on native platforms because we cannot use fs with miri CI
#[cfg(not(miri))]
#[test]
fn zip_slip_via_symlink() -> zip::result::ZipResult<()> {
    use std::fs::create_dir;
    use std::io::{Cursor, Write};
    use tempfile::TempDir;
    use zip::write::SimpleFileOptions;
    use zip::{CompressionMethod, ZipWriter};

    let tmp = TempDir::with_prefix("read__zip_slip_via_symlink")?;
    // The attack needs the real path of the destination, so canonicalize it here as well.
    let tmp_path = tmp.path().canonicalize()?;
    let dest = tmp_path.join("dest");
    let outside = tmp_path.join("outside");
    create_dir(&dest)?;
    create_dir(&outside)?;

    let options = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
    let mut writer = ZipWriter::new(Cursor::new(Vec::new()));
    // `b` points out of the destination directory.
    writer.add_symlink("b", outside.to_str().unwrap(), options)?;
    // `a` is prefixed with the destination directory, so a lexical check accepts it,
    // but it resolves through `b` and therefore leaves the destination directory.
    writer.add_symlink("a", dest.join("b/sub").to_str().unwrap(), options)?;
    // Written through `a`, so the kernel follows `b` and escapes.
    writer.start_file("a/pwned.txt", options)?;
    writer.write_all(b"escaped!")?;
    let mut reader = writer.finish_into_readable()?;

    assert!(reader.extract(&dest).is_err());
    assert!(!outside.join("sub").exists());
    assert!(!outside.join("sub/pwned.txt").exists());
    Ok(())
}

/// The same escape must not be able to overwrite an existing file outside the
/// destination directory, such as `~/.ssh/authorized_keys`.
///
/// Regression test for GHSA-hjqx-j4rw-g7xv.
/// Only on native platforms because we cannot use fs with miri CI
#[cfg(not(miri))]
#[test]
fn overwrite_existing_ssh_authorized_keys() -> zip::result::ZipResult<()> {
    use std::fs::{create_dir, create_dir_all, read_to_string, write};
    use std::io::{Cursor, Write};
    use tempfile::TempDir;
    use zip::write::SimpleFileOptions;
    use zip::{CompressionMethod, ZipWriter};

    const LEGIT_KEY: &str = "ssh-ed25519 AAAA...LEGIT victim@host\n";

    let tmp = TempDir::with_prefix("read__overwrite_existing_ssh_authorized_keys")?;
    let tmp_path = tmp.path().canonicalize()?;
    let dest = tmp_path.join("dest");
    create_dir(&dest)?;

    // An existing file outside the destination directory.
    let home = tmp_path.join("home_victim");
    let authorized_keys = home.join(".ssh/authorized_keys");
    create_dir_all(home.join(".ssh"))?;
    write(&authorized_keys, LEGIT_KEY)?;

    let options = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
    let mut writer = ZipWriter::new(Cursor::new(Vec::new()));
    // `b` points out of the destination directory, at the victim's home directory.
    writer.add_symlink("b", home.to_str().unwrap(), options)?;
    // `a` is prefixed with the destination directory, but resolves through `b`.
    writer.add_symlink("a", dest.join("b/.ssh").to_str().unwrap(), options)?;
    writer.start_file("a/authorized_keys", options)?;
    writer.write_all(b"ssh-ed25519 AAAA...ATTACKER attacker@evil\n")?;
    let mut reader = writer.finish_into_readable()?;

    assert!(reader.extract(&dest).is_err());
    assert_eq!(read_to_string(&authorized_keys)?, LEGIT_KEY);
    Ok(())
}

/// A symlink whose target leaves the destination directory must be rejected when the
/// symlink is created, even when nothing in the archive traverses it afterwards.
/// Otherwise it is left on disk for a later extraction into the same directory to follow.
///
/// Regression test for GHSA-hjqx-j4rw-g7xv.
/// Only on native platforms because we cannot use fs with miri CI
#[cfg(not(miri))]
#[test]
fn test_cannot_create_symlink_pointing_outside_destination() -> zip::result::ZipResult<()> {
    use std::fs::create_dir;
    use std::io::Cursor;
    use tempfile::TempDir;
    use zip::write::SimpleFileOptions;
    use zip::{CompressionMethod, ZipWriter};

    let tmp =
        TempDir::with_prefix("read__test_cannot_create_symlink_pointing_outside_destination")?;
    let tmp_path = tmp.path().canonicalize()?;
    let dest = tmp_path.join("dest");
    let outside = tmp_path.join("outside");
    create_dir(&dest)?;
    create_dir(&outside)?;

    let options = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
    for target in [outside.to_str().unwrap(), "../outside"] {
        let mut writer = ZipWriter::new(Cursor::new(Vec::new()));
        writer.add_symlink("b", target, options)?;
        let mut reader = writer.finish_into_readable()?;

        assert!(
            reader.extract(&dest).is_err(),
            "extraction accepted a symlink to {target}"
        );
        // `exists()` would follow the link, so look at the link itself.
        assert!(
            dest.join("b").symlink_metadata().is_err(),
            "a symlink to {target} was left on disk"
        );
    }
    Ok(())
}

/// The escape must also be blocked when the outward symlink is reached through a longer
/// chain: `a` resolves to `<dest>/b/sub`, `b` resolves to `<dest>/c`, and only `c` points
/// out of the destination. Every hop has to be re-checked, not just the first one.
///
/// Regression test for GHSA-hjqx-j4rw-g7xv.
/// Only on native platforms because we cannot use fs with miri CI
#[cfg(not(miri))]
#[test]
fn test_cannot_escape_through_a_symlink_chain() -> zip::result::ZipResult<()> {
    use std::fs::create_dir;
    use std::io::{Cursor, Write};
    use tempfile::TempDir;
    use zip::write::SimpleFileOptions;
    use zip::{CompressionMethod, ZipWriter};

    let tmp = TempDir::with_prefix("read__test_cannot_escape_through_a_symlink_chain")?;
    let tmp_path = tmp.path().canonicalize()?;
    let dest = tmp_path.join("dest");
    let outside = tmp_path.join("outside");
    create_dir(&dest)?;
    create_dir(&outside)?;

    let options = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
    let mut writer = ZipWriter::new(Cursor::new(Vec::new()));
    // Only `c` leaves the destination directory.
    writer.add_symlink("c", outside.to_str().unwrap(), options)?;
    // `b` and `a` are lexically inside it, and each one exists by the time the next is
    // resolved, so the whole chain resolves to a directory outside the destination.
    writer.add_symlink("b", dest.join("c").to_str().unwrap(), options)?;
    writer.add_symlink("a", dest.join("b/sub").to_str().unwrap(), options)?;
    writer.start_file("a/pwned.txt", options)?;
    writer.write_all(b"escaped!")?;
    let mut reader = writer.finish_into_readable()?;

    assert!(reader.extract(&dest).is_err());
    assert!(!outside.join("sub").exists());
    assert!(!outside.join("sub/pwned.txt").exists());
    Ok(())
}

/// A ZIP archive can spell a symlink target the Windows way — verbatim (`\\?\C:\...`),
/// device (`\\.\C:\...`), UNC in both its verbatim (`\\?\UNC\server\share\...`) and
/// plain (`\\server\share\...`) form, plain drive (`C:\...`), drive-relative (`C:evil`)
/// or root-relative (`\evil`) — no matter which platform wrote it, so the extracting
/// side has to hold up everywhere. On Windows the absolute ones are compared against
/// the canonicalized destination and the rest are refused outright, since the OS would
/// resolve them from somewhere other than the link's parent. On Unix none of them is
/// absolute, so each is a single relative name. Either way the link must not end up
/// pointing outside the destination.
///
/// Regression test for GHSA-hjqx-j4rw-g7xv.
/// Only on native platforms because we cannot use fs with miri CI
#[cfg(not(miri))]
#[test]
fn test_symlink_target_with_verbatim_prefix_cannot_escape() -> zip::result::ZipResult<()> {
    use std::fs::{create_dir, read_dir, read_link};
    use std::io::{Cursor, Write};
    use std::path::Path;
    use tempfile::TempDir;
    use zip::write::SimpleFileOptions;
    use zip::{CompressionMethod, ZipWriter};

    /// Build an archive whose `link` entry is a symlink to `target`, with a file written
    /// through it, and extract it into a fresh destination directory.
    fn extract_symlink_to(
        parent: &Path,
        name: &str,
        target: &str,
    ) -> zip::result::ZipResult<(std::path::PathBuf, zip::result::ZipResult<()>)> {
        let options = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
        let mut writer = ZipWriter::new(Cursor::new(Vec::new()));
        writer.add_symlink("link", target, options)?;
        writer.start_file("link/pwned.txt", options)?;
        writer.write_all(b"escaped!")?;
        let mut reader = writer.finish_into_readable()?;

        let dest = parent.join(name);
        create_dir(&dest)?;
        let result = reader.extract(&dest);
        Ok((dest, result))
    }

    let tmp = TempDir::with_prefix("read__symlink_target_with_verbatim_prefix")?;
    let tmp_path = tmp.path().canonicalize()?;
    let outside = tmp_path.join("outside");
    create_dir(&outside)?;

    // A real directory outside the destination, spelled both the way `canonicalize`
    // spells it (verbatim on Windows) and without that prefix. The second form is the
    // one an archive would realistically carry, and the one the verbatim-vs-ordinary
    // comparison exists for; both have to be rejected.
    let outside_str = outside.to_str().unwrap().to_owned();
    let outside_plain = outside_str
        .strip_prefix(r"\\?\")
        .unwrap_or(&outside_str)
        .to_owned();

    for (i, target) in [&outside_str, &outside_plain].iter().enumerate() {
        let (_dest, result) = extract_symlink_to(&tmp_path, &format!("dest-outside-{i}"), target)?;
        assert!(
            result.is_err(),
            "a symlink to {target} should not be extractable"
        );
        assert!(!outside.join("pwned.txt").exists());
        assert_eq!(
            read_dir(&outside)?.count(),
            0,
            "{target} wrote into {outside:?}"
        );
    }

    // Targets an archive can carry regardless of where it was written. None of these
    // name anything inside the destination, so extraction either fails or leaves a link
    // whose target is still inside it (on Unix they are ordinary relative file names).
    for (i, target) in [
        r"\\?\C:\Windows\System32\evil",
        r"\\?\UNC\server\share\evil",
        r"\\server\share\evil",
        r"\\.\C:\evil",
        r"C:\Windows\evil",
        r"\evil",
        r"C:evil",
    ]
    .iter()
    .enumerate()
    {
        let (dest, result) = extract_symlink_to(&tmp_path, &format!("dest-fixed-{i}"), target)?;
        let link = dest.join("link");
        // Either the target was rejected outright (what a Windows host does with the
        // absolute ones), or a link was created inside the destination.
        assert!(
            result.is_err() || link.symlink_metadata().is_ok(),
            "{target} neither was rejected nor produced a link in {dest:?}"
        );
        if let Ok(link_target) = read_link(&link) {
            // None of these targets contain `..`, so a lexical check is enough here.
            let resolved = if link_target.is_absolute() {
                link_target
            } else {
                link.parent().unwrap().join(link_target)
            };
            assert!(
                resolved.starts_with(&dest),
                "{target} resolved to {resolved:?}, outside {dest:?}"
            );
        }
    }

    Ok(())
}

/// Symlinks being extracted shouldn't be followed out of the destination directory.
/// Only on native platforms because we cannot use fs with miri CI
#[test]
#[cfg(not(miri))]
fn test_cannot_symlink_outside_destination_zip_stream() {
    use std::fs::create_dir;
    use std::io::Cursor;
    use tempfile::TempDir;
    use zip::ZipWriter;
    use zip::unstable::stream::ZipStreamReader;
    use zip::write::SimpleFileOptions;

    let mut writer = ZipWriter::new(Cursor::new(Vec::new()));
    writer
        .add_symlink("symlink/", "../dest-sibling/", SimpleFileOptions::default())
        .unwrap();
    writer
        .start_file("symlink/dest-file", SimpleFileOptions::default())
        .unwrap();
    let reader = ZipStreamReader::new(writer.finish().unwrap());
    let dest_parent = TempDir::with_prefix("stream__cannot_symlink_outside_destination").unwrap();
    let dest_sibling = dest_parent.path().join("dest-sibling");
    create_dir(&dest_sibling).unwrap();
    let dest = dest_parent.path().join("dest");
    create_dir(&dest).unwrap();
    assert!(reader.extract(dest).is_err());
    assert!(!dest_sibling.join("dest-file").exists());
}

/// The central directory is not checked against the local headers, so it can name a path that no
/// local entry wrote. Sets up `dest/<link>` as a symlink to `link_target` (relative to the base,
/// which also holds `outside/b.txt` with mode 600), extracts one entry whose central directory
/// name is `central_name` with mode 777 while its local header says `local_name` (same length),
/// and returns the mode of `outside/b.txt` afterwards.
#[cfg(all(unix, not(miri)))]
pub(crate) fn victim_mode_after_central_only_name<
    F: FnOnce(std::io::Cursor<Vec<u8>>, &std::path::Path) -> zip::result::ZipResult<()>,
>(
    link: &str,
    link_target: &str,
    central_name: &str,
    local_name: &str,
    extract: F,
) -> zip::result::ZipResult<u32> {
    use std::io::{Cursor, Write};
    use std::os::unix::fs::PermissionsExt;
    use zip::write::SimpleFileOptions;

    let base = tempfile::TempDir::new().unwrap();
    let outside = base.path().join("outside");
    std::fs::create_dir(&outside).unwrap();
    let victim = outside.join("b.txt");
    std::fs::write(&victim, b"keep").unwrap();
    std::fs::set_permissions(&victim, std::fs::Permissions::from_mode(0o600)).unwrap();
    let dest = base.path().join("dest");
    std::fs::create_dir(&dest).unwrap();
    std::os::unix::fs::symlink(base.path().join(link_target), dest.join(link)).unwrap();

    let mut w = zip::ZipWriter::new(Cursor::new(Vec::new()));
    let opts = SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Stored)
        .unix_permissions(0o777);
    w.start_file(central_name, opts).unwrap();
    w.write_all(b"x").unwrap();
    w.add_symlink("new_link", dest.join(link).to_str().unwrap(), opts)
        .unwrap();
    let mut archive = w.finish().unwrap().into_inner();
    // Rename the entry in its local header only, so the stream writes `local_name` while the
    // central directory still gives `central_name` mode 777.
    let at = 30;
    let len = central_name.len();
    assert_eq!(local_name.len(), len);
    assert_eq!(&archive[at..at + len], central_name.as_bytes());
    archive[at..at + len].copy_from_slice(local_name.as_bytes());

    #[cfg(any(
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    let link_mode_before = std::fs::symlink_metadata(dest.join(link))
        .unwrap()
        .permissions()
        .mode();

    extract(Cursor::new(archive), &dest)?;
    assert!(
        dest.join(local_name).is_file(),
        "the local entry was not written"
    );

    #[cfg(any(
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    {
        assert_eq!(
            std::fs::symlink_metadata(dest.join(link))
                .unwrap()
                .permissions()
                .mode(),
            link_mode_before,
            "a mode was applied to a symlink that extraction did not write"
        );
        let symlink_mode = std::fs::symlink_metadata(dest.join("new_link"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(
            symlink_mode & 0o777,
            0o777,
            "symlink permissions were not preserved"
        );
    }

    Ok(std::fs::metadata(&victim).unwrap().permissions().mode() & 0o777)
}

/// A central-directory-only name that goes through a symlink already in the destination, to a
/// file outside it, must get no mode.
#[cfg(all(unix, not(miri)))]
#[test]
fn extract_ignores_modes_for_names_it_did_not_write() {
    use zip::unstable::stream::ZipStreamReader;
    let mode = victim_mode_after_central_only_name(
        "a",
        "outside",
        "a/b.txt",
        "c_d.txt",
        |archive, dest| ZipStreamReader::new(archive).extract(dest),
    )
    .unwrap();
    assert_eq!(mode, 0o600, "a mode was applied through the symlink");
}

/// Same when using a ZipArchive.
#[cfg(all(unix, not(miri)))]
#[test]
fn ziparchive_extract_does_not_set_symlink_target_mode() {
    use zip::ZipArchive;
    use zip::read::{ExtractOptions, SymlinkExtractAction};
    let err = victim_mode_after_central_only_name(
        "a",
        "outside/b.txt",
        "a/b.txt",
        "c_d.txt",
        |archive, dest| {
            ZipArchive::new(archive)?.extract_with_options(
                dest,
                ExtractOptions::default()
                    .symlink_action(SymlinkExtractAction::ExtractNoRestrictions),
            )
        },
    )
    .unwrap_err()
    .to_string();
    assert!(err.contains("escapes the destination"), "{err}");
}

/// The same when the central-directory-only name is the symlink itself: `set_permissions` would
/// follow it to the file outside.
#[cfg(all(unix, not(miri)))]
#[test]
fn extract_ignores_modes_for_a_name_that_is_a_symlink_it_did_not_write() {
    use zip::unstable::stream::ZipStreamReader;
    let mode = victim_mode_after_central_only_name(
        "e.txt",
        "outside/b.txt",
        "e.txt",
        "f.txt",
        |archive, dest| ZipStreamReader::new(archive).extract(dest),
    )
    .unwrap();
    assert_eq!(mode, 0o600, "a mode was applied through the symlink");
}

#[cfg(not(miri))]
use std::path::PathBuf;
#[cfg(not(miri))]
use tempfile::TempDir;
#[cfg(not(miri))]
use zip::read::ExtractOptions;

/// Create `<tmp>/dest` (extraction destination) and `<tmp>/outside` (outside the extraction destination)
#[cfg(not(miri))]
fn setup() -> (TempDir, PathBuf, PathBuf) {
    use std::fs;

    let tmp = TempDir::new().unwrap();
    let root = tmp.path().canonicalize().unwrap();
    let dest = root.join("dest");
    let outside = root.join("outside");
    fs::create_dir(&dest).unwrap();
    fs::create_dir(&outside).unwrap();
    (tmp, dest, outside)
}

/// Create a ZIP file containing only symlinks
#[cfg(not(miri))]
fn archive_with_symlinks(links: &[(&str, &str)]) -> zip::ZipArchive<std::io::Cursor<Vec<u8>>> {
    use zip::write::SimpleFileOptions;
    use zip::{CompressionMethod, ZipWriter};

    let opt = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
    let mut zip = ZipWriter::new(std::io::Cursor::new(Vec::new()));
    for (name, target) in links {
        zip.add_symlink(*name, *target, opt).unwrap();
    }
    zip.finish_into_readable().unwrap()
}

/// Non-existent target: A dangling symlink pointing outside the extraction directory is not created
#[cfg(not(miri))]
#[test]
fn dangling_outward_symlink_is_not_created() {
    let (_tmp, dest, _outside) = setup();

    let res = archive_with_symlinks(&[("l", "../outside/missing")]).extract(&dest);
    assert!(res.unwrap_err().to_string().contains("Path escapes"));
}

/// Symlinks in subdirectories: Symlinks pointing to directories outside the existing extraction
/// destination are not created.
#[cfg(not(miri))]
#[test]
fn subdir_symlink_to_existing_outside_dir_is_not_created() {
    let (_tmp, dest, _outside) = setup();

    let res = archive_with_symlinks(&[("a/b/c/l", "../../../../outside")]).extract(&dest);
    assert!(res.unwrap_err().to_string().contains("Path escapes"));
}

/// Since `extract_unwrapped_root_dir` also uses the default options, the same applies.
#[cfg(not(miri))]
#[test]
fn extract_unwrapped_root_dir_is_affected() {
    use zip::read::root_dir_common_filter;
    let (_tmp, dest, _outside) = setup();

    let res = archive_with_symlinks(&[("root/a/b/c/l", "../../../../outside")])
        .extract_unwrapped_root_dir(&dest, root_dir_common_filter);
    assert!(res.unwrap_err().to_string().contains("Path escapes"));
}

/// Ordering bypass: `l -> x/../outside` is checked while `x` does not exist yet, so `x/..` is
/// cancelled lexically. A later entry then creates `x -> .`, and the OS resolves `x/..` to the
/// parent of the extraction directory.
#[cfg(not(miri))]
fn ordering_bypass(options: Option<ExtractOptions>) {
    let (_tmp, dest, _outside) = setup();

    let mut zip = archive_with_symlinks(&[("l", "x/../outside"), ("x", ".")]);
    assert!(
        match options {
            None => zip.extract(&dest),
            Some(options) => zip.extract_with_options(&dest, options),
        }
        .is_err()
    );
}

/// The default `ExtractRecursiveInFolder` is affected by the ordering bypass.
#[cfg(not(miri))]
#[test]
fn ordering_bypass_default() {
    ordering_bypass(None);
}

/// `ExtractInFolder`, which still checks with `resolve_enclosed`, is also affected.
#[cfg(all(any(unix, windows), not(miri)))]
#[test]
fn ordering_bypass_extract_in_folder() {
    ordering_bypass(Some(
        ExtractOptions::default().symlink_action(zip::read::SymlinkExtractAction::ExtractInFolder),
    ));
}

/// An existing symbolic link inside the destination directory must not be followed
/// when an ordinary file entry is extracted at the same path.
/// The symlink must be removed and replaced by the regular file, leaving its target intact.
#[test]
#[cfg(all(any(unix, windows), not(miri)))]
fn test_existing_symlink_in_destination_cannot_escape() -> zip::result::ZipResult<()> {
    use std::fs::{create_dir, read_to_string, write};
    use std::io::{Cursor, Write};
    use tempfile::TempDir;
    use zip::write::SimpleFileOptions;
    use zip::{CompressionMethod, ZipArchive, ZipWriter};

    let tmp = TempDir::with_prefix("test_existing_symlink_in_destination")?;
    let tmp_path = tmp.path().canonicalize()?;
    let dest = tmp_path.join("dest");
    create_dir(&dest)?;

    // An existing file outside the destination directory (the victim)
    let outside = tmp_path.join("outside");
    create_dir(&outside)?;
    let victim = outside.join("victim.txt");
    write(&victim, b"ORIGINAL_SECRET_DATA")?;

    // Pre-existing symlink inside dest pointing to the outside victim
    let symlink_path = dest.join("link_to_victim.txt");
    #[cfg(unix)]
    std::os::unix::fs::symlink(&victim, &symlink_path)?;
    #[cfg(windows)]
    {
        if std::os::windows::fs::symlink_file(&victim, &symlink_path).is_err() {
            return Ok(());
        }
    }

    // Build an archive with an entry named "link_to_victim.txt"
    let mut zip_data = Vec::new();
    {
        let mut writer = ZipWriter::new(Cursor::new(&mut zip_data));
        let options = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
        writer.start_file("link_to_victim.txt", options)?;
        writer.write_all(b"NEW_EXTRACTED_CONTENT")?;
        writer.finish()?;
    }

    let mut archive = ZipArchive::new(Cursor::new(zip_data))?;
    let result = archive.extract(&dest);

    // Extraction must reject writing to an existing symlink pointing outside destination
    assert!(
        result.is_err(),
        "Extraction should fail when path resolves through an escaping symlink"
    );

    // The outside victim file MUST NOT have been overwritten!
    assert_eq!(
        read_to_string(&victim)?,
        "ORIGINAL_SECRET_DATA",
        "Extraction followed an existing symlink and overwrote the target outside destination!"
    );

    Ok(())
}

#[test]
#[cfg(all(any(unix, windows), not(miri)))]
fn test_ancestor_symlink_swap_rejected_by_extract() -> Result<(), Box<dyn std::error::Error>> {
    use std::fs;
    use std::io::{Cursor, Write};
    use tempfile::tempdir;
    use zip::write::SimpleFileOptions;
    use zip::{CompressionMethod, ZipArchive, ZipWriter};

    let temp_root = tempdir()?;
    let dest = temp_root.path().join("extract_dest");
    let outside_victim_dir = temp_root.path().join("victim_dir");
    fs::create_dir_all(&dest)?;
    fs::create_dir_all(&outside_victim_dir)?;

    let victim_file = outside_victim_dir.join("victim.txt");
    fs::write(&victim_file, "IMMUTABLE_DATA")?;

    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&outside_victim_dir, dest.join("sub"))?;
    }
    #[cfg(windows)]
    {
        if std::os::windows::fs::symlink_dir(&outside_victim_dir, dest.join("sub")).is_err() {
            return Ok(());
        }
    }

    let mut zip_data = Vec::new();
    {
        let mut writer = ZipWriter::new(Cursor::new(&mut zip_data));
        let options = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
        writer.start_file("sub/victim.txt", options)?;
        writer.write_all(b"MALICIOUS_OVERWRITE")?;
        writer.finish()?;
    }

    let mut archive = ZipArchive::new(Cursor::new(zip_data))?;
    let res = archive.extract(&dest);
    assert!(
        res.is_err(),
        "Extraction must reject extracting into an ancestor symlink directory"
    );

    assert_eq!(
        fs::read_to_string(&victim_file)?,
        "IMMUTABLE_DATA",
        "Victim file was corrupted through an ancestor symlink!"
    );

    Ok(())
}

#[test]
#[cfg(all(any(unix, windows), not(miri)))]
fn test_extraction_destination_under_symlink_succeeds() -> std::io::Result<()> {
    use std::fs;
    use std::io::{Cursor, Write};
    use tempfile::tempdir;
    use zip::write::SimpleFileOptions;
    use zip::{CompressionMethod, ZipArchive, ZipWriter};

    let temp_root = tempdir()?;
    let real_dest = temp_root.path().join("real_dest");
    let symlink_dest = temp_root.path().join("symlink_dest");
    fs::create_dir_all(&real_dest)?;

    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&real_dest, &symlink_dest)?;
    }
    #[cfg(windows)]
    {
        if std::os::windows::fs::symlink_dir(&real_dest, &symlink_dest).is_err() {
            // Windows unprivileged environments without SeCreateSymbolicLinkPrivilege
            return Ok(());
        }
    }

    let mut zip_data = Vec::new();
    {
        let mut writer = ZipWriter::new(Cursor::new(&mut zip_data));
        let options = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
        writer.start_file("hello.txt", options)?;
        writer.write_all(b"Hello world!")?;
        writer.start_file("nested/folder/deep.txt", options)?;
        writer.write_all(b"Deep file content")?;
        writer.finish()?;
    }

    let mut archive = ZipArchive::new(Cursor::new(zip_data))?;
    let res = archive.extract(&symlink_dest);
    assert!(
        res.is_ok(),
        "Extraction should succeed when the destination itself is or resides under a symlink: {:?}",
        res.err()
    );

    assert_eq!(
        fs::read_to_string(real_dest.join("hello.txt"))?,
        "Hello world!"
    );
    assert_eq!(
        fs::read_to_string(real_dest.join("nested/folder/deep.txt"))?,
        "Deep file content"
    );

    Ok(())
}

#[cfg(all(unix, not(miri)))]
#[test]
fn extracting_twice_replaces_symlinks() {
    use zip::read::SymlinkExtractAction;

    for action in [
        SymlinkExtractAction::ExtractRecursiveInFolder,
        SymlinkExtractAction::ExtractInFolder,
        SymlinkExtractAction::ExtractNoRestrictions,
    ] {
        let (_tmp, dest, _outside) = setup();
        std::fs::create_dir_all(dest.join("versions/1")).unwrap();
        std::fs::create_dir_all(dest.join("versions/2")).unwrap();
        std::fs::write(dest.join("versions/1/lib"), "one").unwrap();
        std::fs::write(dest.join("versions/2/lib"), "two").unwrap();

        for target in ["1", "1", "2"] {
            archive_with_symlinks(&[
                ("versions/current", target),
                ("lib", "versions/current/lib"),
            ])
            .extract_with_options(&dest, ExtractOptions::default().symlink_action(action))
            .unwrap();
            assert_eq!(
                std::fs::read_link(dest.join("versions/current")).unwrap(),
                PathBuf::from(target)
            );
        }

        assert_eq!(std::fs::read_to_string(dest.join("lib")).unwrap(), "two");
        assert_eq!(
            std::fs::read_to_string(dest.join("versions/1/lib")).unwrap(),
            "one"
        );
    }
}

#[cfg(all(unix, not(miri)))]
#[test]
fn symlink_replaces_existing_file_but_not_directory() {
    let (_tmp, dest, _outside) = setup();
    std::fs::write(dest.join("target"), "target").unwrap();
    std::fs::write(dest.join("file"), "old").unwrap();
    std::fs::create_dir(dest.join("dir")).unwrap();

    archive_with_symlinks(&[("file", "target")])
        .extract(&dest)
        .unwrap();
    assert!(dest.join("file").is_symlink());

    archive_with_symlinks(&[("dir", "target")])
        .extract(&dest)
        .unwrap_err();
    assert!(!dest.join("dir").is_symlink());
}

#[cfg(all(unix, not(miri)))]
#[test]
fn symlink_does_not_replace_one_created_by_the_same_extraction() {
    let (_tmp, dest, outside) = setup();
    std::fs::create_dir_all(dest.join("sub/deep")).unwrap();
    std::fs::write(outside.join("secret"), "secret").unwrap();

    archive_with_symlinks(&[
        ("x", "sub/deep"),
        ("l", "x/../outside/secret"),
        ("./x", "."),
    ])
    .extract(&dest)
    .unwrap_err();

    assert_eq!(
        std::fs::read_link(dest.join("x")).unwrap(),
        PathBuf::from("sub/deep")
    );
    assert!(std::fs::read_to_string(dest.join("l")).is_err());
}
