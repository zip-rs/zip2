//! Integration tests for timestamp preservation across write, sequential extract,
//! parallel extract, and streaming extract (issues #219 and #1357).
#![allow(clippy::disallowed_methods)]
#![cfg(not(miri))]

use std::fs;
use std::io::{Cursor, Write};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tempfile::TempDir;
use zip::read::ExtractOptions;
use zip::unstable::stream::ZipStreamReader;
use zip::write::{FullFileOptions, SimpleFileOptions, ZipWriter};
use zip::{CompressionMethod, DateTime, ZipArchive};

fn assert_time_approx_eq(
    actual: SystemTime,
    expected: SystemTime,
    tolerance: Duration,
    label: &str,
) {
    let diff = actual
        .duration_since(expected)
        .or_else(|e| Ok::<Duration, ()>(e.duration()))
        .unwrap();
    assert!(
        diff <= tolerance,
        "{label}: expected {expected:?}, got {actual:?} (diff {diff:?} > tolerance {tolerance:?})"
    );
}

#[test]
fn roundtrip_system_times_sequential_extract_and_opt_out() {
    let file_mtime = UNIX_EPOCH + Duration::new(1_715_000_001, 416_939_000);
    let file_atime = UNIX_EPOCH + Duration::new(1_715_000_123, 250_000_000);
    let file_ctime = UNIX_EPOCH + Duration::new(1_714_999_000, 123_456_700);

    let parent_mtime = UNIX_EPOCH + Duration::new(1_710_000_000, 500_000_000);
    let child_dir_mtime = UNIX_EPOCH + Duration::new(1_712_000_000, 750_000_000);

    let mut writer = ZipWriter::new(Cursor::new(Vec::new()));

    let parent_opts = SimpleFileOptions::default()
        .compression_method(CompressionMethod::Stored)
        .with_system_times(Some(parent_mtime), Some(parent_mtime), Some(parent_mtime))
        .unwrap();
    writer.add_directory("parent/", parent_opts).unwrap();

    let child_dir_opts = SimpleFileOptions::default()
        .compression_method(CompressionMethod::Stored)
        .with_system_times(
            Some(child_dir_mtime),
            Some(child_dir_mtime),
            Some(child_dir_mtime),
        )
        .unwrap();
    writer
        .add_directory("parent/nested/", child_dir_opts)
        .unwrap();

    let file_opts = SimpleFileOptions::default()
        .compression_method(CompressionMethod::Stored)
        .with_system_times(Some(file_mtime), Some(file_atime), Some(file_ctime))
        .unwrap();
    writer
        .start_file("parent/nested/data.txt", file_opts)
        .unwrap();
    writer.write_all(b"timestamp payload").unwrap();

    let zip_bytes = writer.finish().unwrap().into_inner();

    // 1. Default extract preserves file + nested directory timestamps.
    let dest = TempDir::with_prefix("ts_roundtrip_seq").unwrap();
    let mut archive = ZipArchive::new(Cursor::new(&zip_bytes)).unwrap();
    archive.extract(dest.path()).unwrap();

    let file_meta = fs::metadata(dest.path().join("parent/nested/data.txt")).unwrap();
    let parent_meta = fs::metadata(dest.path().join("parent")).unwrap();
    let nested_meta = fs::metadata(dest.path().join("parent/nested")).unwrap();

    // NTFS preserves 100ns on Windows; Unix filesystems vary in sub-second granularity.
    #[cfg(windows)]
    let tol = Duration::ZERO;
    #[cfg(not(windows))]
    let tol = Duration::from_secs(1);

    assert_time_approx_eq(file_meta.modified().unwrap(), file_mtime, tol, "file mtime");
    assert_time_approx_eq(file_meta.accessed().unwrap(), file_atime, tol, "file atime");
    #[cfg(windows)]
    assert_time_approx_eq(file_meta.created().unwrap(), file_ctime, tol, "file ctime");

    assert_time_approx_eq(
        nested_meta.modified().unwrap(),
        child_dir_mtime,
        tol,
        "nested dir mtime",
    );
    assert_time_approx_eq(
        parent_meta.modified().unwrap(),
        parent_mtime,
        tol,
        "parent dir mtime (must not be clobbered by child extraction)",
    );

    // 2. Opting out via preserve_timestamps(false) leaves current wall-clock timestamps.
    let before_opt_out = SystemTime::now() - Duration::from_secs(5);
    let dest_opt_out = TempDir::with_prefix("ts_roundtrip_opt_out").unwrap();
    let mut archive2 = ZipArchive::new(Cursor::new(&zip_bytes)).unwrap();
    archive2
        .extract_with_options(
            dest_opt_out.path(),
            ExtractOptions::default().preserve_timestamps(false),
        )
        .unwrap();

    let opt_out_file_mtime = fs::metadata(dest_opt_out.path().join("parent/nested/data.txt"))
        .unwrap()
        .modified()
        .unwrap();
    let opt_out_parent_mtime = fs::metadata(dest_opt_out.path().join("parent"))
        .unwrap()
        .modified()
        .unwrap();
    assert!(
        opt_out_file_mtime >= before_opt_out,
        "expected current mtime when preserve_timestamps(false), got {opt_out_file_mtime:?}"
    );
    assert!(
        opt_out_parent_mtime >= before_opt_out,
        "expected current dir mtime when preserve_timestamps(false), got {opt_out_parent_mtime:?}"
    );
}

#[test]
fn roundtrip_from_fs_metadata_and_stream_extract() {
    let src_dir = TempDir::with_prefix("ts_src_meta").unwrap();
    let src_file = src_dir.path().join("sample.txt");
    let mtime = UNIX_EPOCH + Duration::new(1_680_000_000, 123_000_000);
    let atime = UNIX_EPOCH + Duration::new(1_680_000_500, 456_000_000);
    #[cfg(windows)]
    let ctime = UNIX_EPOCH + Duration::new(1_679_999_000, 789_000_000);
    {
        let mut f = fs::File::create(&src_file).unwrap();
        f.write_all(b"from metadata").unwrap();
        let times = fs::FileTimes::new().set_modified(mtime).set_accessed(atime);
        #[cfg(windows)]
        let times = {
            use std::os::windows::fs::FileTimesExt;
            times.set_created(ctime)
        };
        f.set_times(times).unwrap();
    }

    let src_meta = fs::metadata(&src_file).unwrap();
    let expected_mtime = src_meta.modified().unwrap();
    let expected_atime = src_meta.accessed().unwrap();
    #[cfg(windows)]
    let expected_ctime = src_meta.created().ok();

    let mut writer = ZipWriter::new(Cursor::new(Vec::new()));
    let dir_mtime = UNIX_EPOCH + Duration::from_secs(1_670_000_000);
    writer
        .add_directory(
            "sub/",
            SimpleFileOptions::default()
                .compression_method(CompressionMethod::Stored)
                .with_system_times(Some(dir_mtime), Some(dir_mtime), None)
                .unwrap(),
        )
        .unwrap();
    let opts = SimpleFileOptions::default()
        .compression_method(CompressionMethod::Stored)
        .with_file_times_from_metadata(&src_meta)
        .unwrap();
    writer.start_file("sub/sample.txt", opts).unwrap();
    writer.write_all(b"from metadata").unwrap();
    let zip_bytes = writer.finish().unwrap().into_inner();

    #[cfg(windows)]
    let tol = Duration::ZERO;
    #[cfg(not(windows))]
    let tol = Duration::from_secs(1);

    // Test ZipStreamReader::extract with both enforce_header_consistency = false and true (staged).
    for strict in [false, true] {
        let dest = TempDir::with_prefix("ts_stream_extract").unwrap();
        ZipStreamReader::new(Cursor::new(&zip_bytes))
            .enforce_header_consistency(strict)
            .extract(dest.path())
            .unwrap();

        let extracted_meta = fs::metadata(dest.path().join("sub/sample.txt")).unwrap();
        assert_time_approx_eq(
            extracted_meta.modified().unwrap(),
            expected_mtime,
            tol,
            "stream file mtime",
        );
        assert_time_approx_eq(
            extracted_meta.accessed().unwrap(),
            expected_atime,
            tol,
            "stream file atime",
        );
        #[cfg(windows)]
        if let Some(c) = expected_ctime {
            assert_time_approx_eq(
                extracted_meta.created().unwrap(),
                c,
                tol,
                "stream file ctime",
            );
        }
        let dir_meta = fs::metadata(dest.path().join("sub")).unwrap();
        assert_time_approx_eq(
            dir_meta.modified().unwrap(),
            dir_mtime,
            tol,
            "stream dir mtime",
        );
    }

    // Opt-out on ZipStreamReader
    let before = SystemTime::now() - Duration::from_secs(5);
    let dest_opt_out = TempDir::with_prefix("ts_stream_opt_out").unwrap();
    ZipStreamReader::new(Cursor::new(&zip_bytes))
        .preserve_timestamps(false)
        .extract(dest_opt_out.path())
        .unwrap();
    let opt_out_mtime = fs::metadata(dest_opt_out.path().join("sub/sample.txt"))
        .unwrap()
        .modified()
        .unwrap();
    assert!(opt_out_mtime >= before);
}

#[test]
fn extract_restores_local_only_extended_timestamp_and_dos_fallback() {
    let ext_mod = 1_715_000_001u32;
    let ext_acc = 1_715_000_055u32;
    let ext_cre = 1_714_900_000u32;

    let dos_dt = DateTime::from_date_and_time(2022, 6, 15, 12, 30, 44).unwrap();
    let dos_st = dos_dt.to_system_time().unwrap();

    let mut writer = ZipWriter::new(Cursor::new(Vec::new()));
    // Entry 1: ExtendedTimestamp ONLY (no NTFS) — ac_time and cr_time live ONLY in local header!
    let ext_opts = FullFileOptions::default()
        .compression_method(CompressionMethod::Stored)
        .with_extended_timestamp(Some(ext_mod), Some(ext_acc), Some(ext_cre))
        .unwrap();
    writer.start_file("ext_only.txt", ext_opts).unwrap();
    writer.write_all(b"ext").unwrap();

    // Entry 2: Pure MS-DOS timestamp only (no extra fields at all, works without `chrono`!).
    let dos_opts = SimpleFileOptions::default()
        .compression_method(CompressionMethod::Stored)
        .last_modified_time(dos_dt);
    writer.start_file("dos_only.txt", dos_opts).unwrap();
    writer.write_all(b"dos").unwrap();

    let zip_bytes = writer.finish().unwrap().into_inner();
    let dest = TempDir::with_prefix("ts_local_ext_and_dos").unwrap();
    let mut archive = ZipArchive::new(Cursor::new(&zip_bytes)).unwrap();
    archive.extract(dest.path()).unwrap();

    let ext_meta = fs::metadata(dest.path().join("ext_only.txt")).unwrap();
    assert_eq!(
        ext_meta.modified().unwrap(),
        UNIX_EPOCH + Duration::from_secs(u64::from(ext_mod))
    );
    assert_eq!(
        ext_meta.accessed().unwrap(),
        UNIX_EPOCH + Duration::from_secs(u64::from(ext_acc))
    );
    #[cfg(windows)]
    assert_eq!(
        ext_meta.created().unwrap(),
        UNIX_EPOCH + Duration::from_secs(u64::from(ext_cre))
    );

    let dos_meta = fs::metadata(dest.path().join("dos_only.txt")).unwrap();
    assert_eq!(dos_meta.modified().unwrap(), dos_st);
}

#[cfg(feature = "rayon")]
#[test]
fn roundtrip_system_times_parallel_extract_and_opt_out() {
    let file_mtime = UNIX_EPOCH + Duration::new(1_716_000_001, 333_333_300);
    let file_atime = UNIX_EPOCH + Duration::new(1_716_000_200, 666_666_600);
    let file_ctime = UNIX_EPOCH + Duration::new(1_715_900_000, 111_111_100);
    let dir_mtime = UNIX_EPOCH + Duration::new(1_711_000_000, 222_222_200);

    let mut writer = ZipWriter::new(Cursor::new(Vec::new()));
    let dir_opts = SimpleFileOptions::default()
        .compression_method(CompressionMethod::Stored)
        .with_system_times(Some(dir_mtime), Some(dir_mtime), Some(dir_mtime))
        .unwrap();
    writer.add_directory("par_dir/", dir_opts).unwrap();

    for i in 0..8 {
        let opts = SimpleFileOptions::default()
            .compression_method(CompressionMethod::Stored)
            .with_system_times(Some(file_mtime), Some(file_atime), Some(file_ctime))
            .unwrap();
        writer
            .start_file(format!("par_dir/file_{i}.txt"), opts)
            .unwrap();
        writer.write_all(b"parallel timestamps").unwrap();
    }

    // Also verify ExtendedTimestamp-only (local ac_time/cr_time) in parallel extraction.
    let ext_opts = FullFileOptions::default()
        .compression_method(CompressionMethod::Stored)
        .with_extended_timestamp(
            Some(1_715_500_001),
            Some(1_715_500_002),
            Some(1_715_500_003),
        )
        .unwrap();
    writer.start_file("par_dir/ext.txt", ext_opts).unwrap();
    writer.write_all(b"ext parallel").unwrap();

    let zip_bytes = writer.finish().unwrap().into_inner();

    #[cfg(windows)]
    let tol = Duration::ZERO;
    #[cfg(not(windows))]
    let tol = Duration::from_secs(1);

    // 1. Default parallel extract preserves all timestamps.
    let dest = TempDir::with_prefix("ts_par_extract").unwrap();
    let mut archive = ZipArchive::new(Cursor::new(zip_bytes.clone())).unwrap();
    archive.par_extract(dest.path()).unwrap();

    for i in 0..8 {
        let meta = fs::metadata(dest.path().join(format!("par_dir/file_{i}.txt"))).unwrap();
        assert_time_approx_eq(meta.modified().unwrap(), file_mtime, tol, "par file mtime");
        assert_time_approx_eq(meta.accessed().unwrap(), file_atime, tol, "par file atime");
        #[cfg(windows)]
        assert_time_approx_eq(meta.created().unwrap(), file_ctime, tol, "par file ctime");
    }

    let ext_meta = fs::metadata(dest.path().join("par_dir/ext.txt")).unwrap();
    assert_eq!(
        ext_meta.modified().unwrap(),
        UNIX_EPOCH + Duration::from_secs(1_715_500_001)
    );
    assert_eq!(
        ext_meta.accessed().unwrap(),
        UNIX_EPOCH + Duration::from_secs(1_715_500_002)
    );
    #[cfg(windows)]
    assert_eq!(
        ext_meta.created().unwrap(),
        UNIX_EPOCH + Duration::from_secs(1_715_500_003)
    );

    let dir_meta = fs::metadata(dest.path().join("par_dir")).unwrap();
    assert_time_approx_eq(
        dir_meta.modified().unwrap(),
        dir_mtime,
        tol,
        "par dir mtime",
    );

    // 2. Parallel extract with preserve_timestamps(false) opts out.
    let before = SystemTime::now() - Duration::from_secs(5);
    let dest_opt_out = TempDir::with_prefix("ts_par_opt_out").unwrap();
    let mut archive2 = ZipArchive::new(Cursor::new(zip_bytes)).unwrap();
    archive2
        .par_extract_with_options(
            dest_opt_out.path(),
            ExtractOptions::default().preserve_timestamps(false),
        )
        .unwrap();
    let opt_out_mtime = fs::metadata(dest_opt_out.path().join("par_dir/file_0.txt"))
        .unwrap()
        .modified()
        .unwrap();
    assert!(opt_out_mtime >= before);
}

#[test]
fn directory_timestamp_extraction_does_not_follow_preexisting_symlink_outside_dest() {
    let root = TempDir::with_prefix("ts_symlink_sec").unwrap();
    let outside = root.path().join("outside_dir");
    let dest = root.path().join("dest");
    fs::create_dir(&outside).unwrap();
    fs::create_dir(&dest).unwrap();

    let outside_mtime_before = fs::metadata(&outside).unwrap().modified().unwrap();

    // Place a symlink or junction named `escape` inside `dest` pointing to `outside`.
    #[cfg(any(unix, windows))]
    let link_created = {
        let link = dest.join("escape");
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&outside, &link).is_ok()
        }
        #[cfg(windows)]
        {
            std::process::Command::new("cmd.exe")
                .arg("/C")
                .arg("mklink")
                .arg("/J")
                .arg(&link)
                .arg(&outside)
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status()
                .is_ok_and(|s| s.success())
        }
    };
    #[cfg(not(any(unix, windows)))]
    let link_created = false;

    if !link_created {
        return;
    }

    let old_time = UNIX_EPOCH + Duration::from_secs(1_500_000_000);
    let mut writer = ZipWriter::new(Cursor::new(Vec::new()));
    let opts = SimpleFileOptions::default()
        .compression_method(CompressionMethod::Stored)
        .with_system_times(Some(old_time), Some(old_time), Some(old_time))
        .unwrap();
    writer.add_directory("escape/", opts).unwrap();
    let zip_bytes = writer.finish().unwrap().into_inner();

    let mut archive = ZipArchive::new(Cursor::new(&zip_bytes)).unwrap();
    // Extraction must reject traversing/creating over a symlink/junction directory,
    // and in no case may `outside`'s timestamp be modified.
    let res = archive.extract(&dest);
    assert!(
        res.is_err(),
        "extracting directory over pre-existing symlink/junction must fail"
    );
    assert_eq!(
        fs::metadata(&outside).unwrap().modified().unwrap(),
        outside_mtime_before,
        "outside directory mtime must never be modified through symlink/junction"
    );
}

#[test]
fn chained_with_system_times_replaces_previous_timestamps_and_is_atomic_on_overflow() {
    use zip::write::ExtendedFileOptions;

    let first = UNIX_EPOCH + Duration::new(1_600_000_000, 100_000_000);
    let second = UNIX_EPOCH + Duration::new(1_720_000_000, 200_000_000);

    // Chained calls must replace prior 0x5455 / 0x000A extra fields rather than keeping stale first values.
    let opts = SimpleFileOptions::default()
        .compression_method(CompressionMethod::Stored)
        .with_system_times(Some(first), Some(first), Some(first))
        .unwrap()
        .with_system_times(Some(second), Some(second), Some(second))
        .unwrap();

    let mut writer = ZipWriter::new(Cursor::new(Vec::new()));
    writer.start_file("replaced.txt", opts).unwrap();
    writer.write_all(b"updated").unwrap();
    let zip_bytes = writer.finish().unwrap().into_inner();

    let dest = TempDir::with_prefix("ts_chained").unwrap();
    let mut archive = ZipArchive::new(Cursor::new(&zip_bytes)).unwrap();
    archive.extract(dest.path()).unwrap();

    #[cfg(windows)]
    let tol = Duration::ZERO;
    #[cfg(not(windows))]
    let tol = Duration::from_secs(1);

    let meta = fs::metadata(dest.path().join("replaced.txt")).unwrap();
    assert_time_approx_eq(meta.modified().unwrap(), second, tol, "replaced mtime");
    assert_time_approx_eq(meta.accessed().unwrap(), second, tol, "replaced atime");
    #[cfg(windows)]
    assert_time_approx_eq(meta.created().unwrap(), second, tol, "replaced ctime");

    // Atomicity: if adding NTFS overflows u16::MAX after ExtendedTimestamp would fit,
    // `add_system_times` must fail without partially mutating `ExtendedFileOptions`.
    let mut ext = ExtendedFileOptions::default();
    // Leave 24 bytes free (enough for 0x5455 = 17 bytes, NOT enough for 0x5455 + 0x000A = 53 bytes).
    let filler_payload = vec![0u8; (u16::MAX as usize) - 4 - 24];
    ext.add_extra_field(0x9999, &filler_payload, false).unwrap();
    let before = ext.clone();
    let err = ext.add_system_times(Some(second), Some(second), Some(second));
    assert!(err.is_err(), "expected extra-field length overflow");
    assert_eq!(
        ext, before,
        "failed add_system_times must not partially mutate ExtendedFileOptions"
    );
}

#[test]
fn stream_extract_prefers_central_timestamps_while_preserving_local_only_fields() {
    // Entry has local-only ExtendedTimestamp (mod=T_local, acc=T_acc, cre=T_cre),
    // and central-only ExtendedTimestamp with authoritative mod=T_central.
    // `ZipStreamReader::extract` must resolve mod=T_central while keeping acc=T_acc and cre=T_cre.
    let t_local_mod = 1_700_000_000u32;
    let t_central_mod = 1_718_000_000u32;
    let t_acc = 1_715_000_055u32;
    let t_cre = 1_714_000_011u32;

    let mut writer = ZipWriter::new(Cursor::new(Vec::new()));
    let opts = FullFileOptions::default()
        .compression_method(CompressionMethod::Stored)
        .with_extended_timestamp(Some(t_local_mod), Some(t_acc), Some(t_cre))
        .unwrap();
    writer.start_file("central_override.txt", opts).unwrap();
    writer.write_all(b"stream precedence").unwrap();
    let mut zip_bytes = writer.finish().unwrap().into_inner();

    // Locate the second occurrence of `t_local_mod` (the one in the central directory's 0x5455 field)
    // and patch it to `t_central_mod` so central directory carries a newer authoritative mtime.
    let needle = t_local_mod.to_le_bytes();
    let matches: Vec<usize> = zip_bytes
        .windows(4)
        .enumerate()
        .filter_map(|(idx, w)| (w == needle).then_some(idx))
        .collect();
    assert_eq!(matches.len(), 2, "expected local and central 0x5455 mtime");
    zip_bytes[matches[1]..matches[1] + 4].copy_from_slice(&t_central_mod.to_le_bytes());

    let dest = TempDir::with_prefix("ts_stream_central_override").unwrap();
    ZipStreamReader::new(Cursor::new(&zip_bytes))
        .extract(dest.path())
        .unwrap();

    let meta = fs::metadata(dest.path().join("central_override.txt")).unwrap();
    assert_eq!(
        meta.modified().unwrap(),
        UNIX_EPOCH + Duration::from_secs(u64::from(t_central_mod))
    );
    assert_eq!(
        meta.accessed().unwrap(),
        UNIX_EPOCH + Duration::from_secs(u64::from(t_acc))
    );
    #[cfg(windows)]
    assert_eq!(
        meta.created().unwrap(),
        UNIX_EPOCH + Duration::from_secs(u64::from(t_cre))
    );
}

#[test]
fn extract_handles_large_local_extra_field_and_mod_only_dir_extended_timestamp() {
    let dir_mod = 1_711_111_111u32;
    let file_mod = 1_715_222_222u32;
    let file_acc = 1_715_222_333u32;
    let file_cre = 1_714_111_000u32;

    let mut writer = ZipWriter::new(Cursor::new(Vec::new()));

    // Directory with mod-only ExtendedTimestamp (central flags have neither Accessed nor Created)
    let dir_opts = FullFileOptions::default()
        .compression_method(CompressionMethod::Stored)
        .with_extended_timestamp(Some(dir_mod), None, None)
        .unwrap();
    writer.add_directory("padded_dir/", dir_opts).unwrap();

    // File with ~60 KiB custom extra field padding followed by ExtendedTimestamp (mod+acc+cre)
    let mut file_opts = FullFileOptions::default()
        .compression_method(CompressionMethod::Stored)
        .with_extended_timestamp(Some(file_mod), Some(file_acc), Some(file_cre))
        .unwrap();
    let padding = vec![0xABu8; 60 * 1024];
    file_opts.add_extra_field(0x9999, &padding, false).unwrap();
    writer
        .start_file("padded_dir/big_extra.txt", file_opts)
        .unwrap();
    writer.write_all(b"padded extra").unwrap();

    let zip_bytes = writer.finish().unwrap().into_inner();

    let verify_extracted = |dest: &std::path::Path| {
        let dir_meta = fs::metadata(dest.join("padded_dir")).unwrap();
        assert_eq!(
            dir_meta.modified().unwrap(),
            UNIX_EPOCH + Duration::from_secs(u64::from(dir_mod))
        );
        let file_meta = fs::metadata(dest.join("padded_dir/big_extra.txt")).unwrap();
        assert_eq!(
            file_meta.modified().unwrap(),
            UNIX_EPOCH + Duration::from_secs(u64::from(file_mod))
        );
        assert_eq!(
            file_meta.accessed().unwrap(),
            UNIX_EPOCH + Duration::from_secs(u64::from(file_acc))
        );
        #[cfg(windows)]
        assert_eq!(
            file_meta.created().unwrap(),
            UNIX_EPOCH + Duration::from_secs(u64::from(file_cre))
        );
    };

    let seq_dest = TempDir::with_prefix("ts_padded_seq").unwrap();
    let mut archive = ZipArchive::new(Cursor::new(&zip_bytes)).unwrap();
    archive.extract(seq_dest.path()).unwrap();
    verify_extracted(seq_dest.path());

    #[cfg(feature = "rayon")]
    {
        let par_dest = TempDir::with_prefix("ts_padded_par").unwrap();
        let mut par_archive = ZipArchive::new(Cursor::new(&zip_bytes)).unwrap();
        par_archive.par_extract(par_dest.path()).unwrap();
        verify_extracted(par_dest.path());
    }
}

struct RawTimestampEntry<'a> {
    name: &'a [u8],
    local_dos_time: u16,
    local_dos_date: u16,
    local_extra: Vec<u8>,
    central_dos_time: u16,
    central_dos_date: u16,
    central_extra: Vec<u8>,
    data: &'a [u8],
}

fn raw_ntfs_extra(mtime_100ns: u64, atime_100ns: u64, ctime_100ns: u64) -> Vec<u8> {
    let mut v = Vec::with_capacity(36);
    v.extend_from_slice(&0x000Au16.to_le_bytes());
    v.extend_from_slice(&32u16.to_le_bytes());
    v.extend_from_slice(&0u32.to_le_bytes());
    v.extend_from_slice(&0x0001u16.to_le_bytes());
    v.extend_from_slice(&24u16.to_le_bytes());
    v.extend_from_slice(&mtime_100ns.to_le_bytes());
    v.extend_from_slice(&atime_100ns.to_le_bytes());
    v.extend_from_slice(&ctime_100ns.to_le_bytes());
    v
}

fn unix_to_filetime_ticks(secs: u64, nanos: u32) -> u64 {
    116_444_736_000_000_000u64 + secs * 10_000_000 + u64::from(nanos / 100)
}

fn raw_ext_ts_extra(flags: u8, times: &[u32]) -> Vec<u8> {
    let mut v = Vec::new();
    v.extend_from_slice(&0x5455u16.to_le_bytes());
    let len = (1 + times.len() * 4) as u16;
    v.extend_from_slice(&len.to_le_bytes());
    v.push(flags);
    for &t in times {
        v.extend_from_slice(&t.to_le_bytes());
    }
    v
}

fn build_raw_timestamp_zip(entries: &[RawTimestampEntry<'_>]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut offsets = Vec::with_capacity(entries.len());

    for e in entries {
        offsets.push(out.len() as u32);
        let crc = crc32fast::hash(e.data);
        out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // Stored
        out.extend_from_slice(&e.local_dos_time.to_le_bytes());
        out.extend_from_slice(&e.local_dos_date.to_le_bytes());
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&(e.data.len() as u32).to_le_bytes());
        out.extend_from_slice(&(e.data.len() as u32).to_le_bytes());
        out.extend_from_slice(&(e.name.len() as u16).to_le_bytes());
        out.extend_from_slice(&(e.local_extra.len() as u16).to_le_bytes());
        out.extend_from_slice(e.name);
        out.extend_from_slice(&e.local_extra);
        out.extend_from_slice(e.data);
    }

    let cd_start = out.len() as u32;
    for (e, &off) in entries.iter().zip(&offsets) {
        let crc = crc32fast::hash(e.data);
        out.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // Stored
        out.extend_from_slice(&e.central_dos_time.to_le_bytes());
        out.extend_from_slice(&e.central_dos_date.to_le_bytes());
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&(e.data.len() as u32).to_le_bytes());
        out.extend_from_slice(&(e.data.len() as u32).to_le_bytes());
        out.extend_from_slice(&(e.name.len() as u16).to_le_bytes());
        out.extend_from_slice(&(e.central_extra.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&off.to_le_bytes());
        out.extend_from_slice(e.name);
        out.extend_from_slice(&e.central_extra);
    }
    let cd_size = (out.len() as u32) - cd_start;

    out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_start.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

#[test]
fn stream_and_archive_match_on_duplicate_paths() {
    // 2024-06-15 12:00:00 UTC => DOS date 0x58CF, time 0x6000 (1_718_452_800s)
    let dos_expected = DateTime::from_date_and_time(2024, 6, 15, 12, 0, 0)
        .unwrap()
        .to_system_time()
        .unwrap();
    let stale_ntfs = raw_ntfs_extra(unix_to_filetime_ticks(1_500_000_000, 123_456_700), 0, 0);

    let zip_bytes = build_raw_timestamp_zip(&[
        // Exact duplicate file path
        RawTimestampEntry {
            name: b"dup.txt",
            local_dos_time: 0x6000,
            local_dos_date: 0x58CF,
            local_extra: vec![],
            central_dos_time: 0x6000,
            central_dos_date: 0x58CF,
            central_extra: stale_ntfs.clone(),
            data: b"first",
        },
        RawTimestampEntry {
            name: b"dup.txt",
            local_dos_time: 0x6000,
            local_dos_date: 0x58CF,
            local_extra: vec![],
            central_dos_time: 0x6000,
            central_dos_date: 0x58CF,
            central_extra: vec![],
            data: b"second",
        },
        // Normalized-alias duplicate path (`a/./alias.txt` then `a/alias.txt`)
        RawTimestampEntry {
            name: b"a/./alias.txt",
            local_dos_time: 0x6000,
            local_dos_date: 0x58CF,
            local_extra: vec![],
            central_dos_time: 0x6000,
            central_dos_date: 0x58CF,
            central_extra: stale_ntfs.clone(),
            data: b"first",
        },
        RawTimestampEntry {
            name: b"a/alias.txt",
            local_dos_time: 0x6000,
            local_dos_date: 0x58CF,
            local_extra: vec![],
            central_dos_time: 0x6000,
            central_dos_date: 0x58CF,
            central_extra: vec![],
            data: b"second",
        },
        // Duplicate directory path
        RawTimestampEntry {
            name: b"dupdir/",
            local_dos_time: 0x6000,
            local_dos_date: 0x58CF,
            local_extra: vec![],
            central_dos_time: 0x6000,
            central_dos_date: 0x58CF,
            central_extra: stale_ntfs,
            data: b"",
        },
        RawTimestampEntry {
            name: b"dupdir/",
            local_dos_time: 0x6000,
            local_dos_date: 0x58CF,
            local_extra: vec![],
            central_dos_time: 0x6000,
            central_dos_date: 0x58CF,
            central_extra: vec![],
            data: b"",
        },
    ]);

    let seq_dest = TempDir::with_prefix("ts_dup_seq").unwrap();
    ZipArchive::new(Cursor::new(&zip_bytes))
        .unwrap()
        .extract(seq_dest.path())
        .unwrap();

    let stream_dest = TempDir::with_prefix("ts_dup_stream").unwrap();
    ZipStreamReader::new(Cursor::new(&zip_bytes))
        .extract(stream_dest.path())
        .unwrap();

    for rel in ["dup.txt", "a/alias.txt", "dupdir"] {
        let m_seq = fs::metadata(seq_dest.path().join(rel))
            .unwrap()
            .modified()
            .unwrap();
        let m_stream = fs::metadata(stream_dest.path().join(rel))
            .unwrap()
            .modified()
            .unwrap();
        assert_eq!(m_seq, dos_expected, "ZipArchive mismatch for {rel}");
        assert_eq!(m_stream, dos_expected, "ZipStreamReader mismatch for {rel}");
    }
}

#[test]
fn duplicate_central_extra_fields_pick_first_across_all_extractors() {
    let mut dup_ntfs = raw_ntfs_extra(unix_to_filetime_ticks(1_600_000_001, 100_000_000), 0, 0);
    dup_ntfs.extend(raw_ntfs_extra(
        unix_to_filetime_ticks(1_700_000_002, 200_000_000),
        0,
        0,
    ));

    let mut dup_ext = raw_ext_ts_extra(0x01, &[1_600_000_003]);
    dup_ext.extend(raw_ext_ts_extra(0x01, &[1_700_000_004]));

    let zip_bytes = build_raw_timestamp_zip(&[
        RawTimestampEntry {
            name: b"ntfs_dup.txt",
            local_dos_time: 0,
            local_dos_date: 0,
            local_extra: vec![],
            central_dos_time: 0,
            central_dos_date: 0,
            central_extra: dup_ntfs,
            data: b"a",
        },
        RawTimestampEntry {
            name: b"ext_dup.txt",
            local_dos_time: 0,
            local_dos_date: 0,
            local_extra: vec![],
            central_dos_time: 0,
            central_dos_date: 0,
            central_extra: dup_ext,
            data: b"b",
        },
    ]);

    #[cfg(windows)]
    let tol = Duration::ZERO;
    #[cfg(not(windows))]
    let tol = Duration::from_secs(1);

    let expected_ntfs = UNIX_EPOCH + Duration::new(1_600_000_001, 100_000_000);
    let expected_ext = UNIX_EPOCH + Duration::from_secs(1_600_000_003);

    let check_dir = |dest: &std::path::Path, label: &str| {
        let m_ntfs = fs::metadata(dest.join("ntfs_dup.txt"))
            .unwrap()
            .modified()
            .unwrap();
        let m_ext = fs::metadata(dest.join("ext_dup.txt"))
            .unwrap()
            .modified()
            .unwrap();
        assert_time_approx_eq(m_ntfs, expected_ntfs, tol, &format!("{label} ntfs"));
        assert_eq!(m_ext, expected_ext, "{label} ext");
    };

    let d_seq = TempDir::with_prefix("ts_tie_seq").unwrap();
    ZipArchive::new(Cursor::new(&zip_bytes))
        .unwrap()
        .extract(d_seq.path())
        .unwrap();
    check_dir(d_seq.path(), "seq");

    let d_stream = TempDir::with_prefix("ts_tie_stream").unwrap();
    ZipStreamReader::new(Cursor::new(&zip_bytes))
        .extract(d_stream.path())
        .unwrap();
    check_dir(d_stream.path(), "stream");

    let d_stream_strict = TempDir::with_prefix("ts_tie_stream_strict").unwrap();
    ZipStreamReader::new(Cursor::new(&zip_bytes))
        .enforce_header_consistency(true)
        .extract(d_stream_strict.path())
        .unwrap();
    check_dir(d_stream_strict.path(), "stream_strict");

    #[cfg(feature = "rayon")]
    {
        let d_par = TempDir::with_prefix("ts_tie_par").unwrap();
        ZipArchive::new(Cursor::new(&zip_bytes))
            .unwrap()
            .par_extract(d_par.path())
            .unwrap();
        check_dir(d_par.path(), "par");
    }
}

#[test]
fn directory_lfh_local_only_timestamps_and_central_precedence_match_across_extractors() {
    let central_ext_mod = 1_750_000_000u32;
    let local_ext_acc = 1_650_000_000u32;
    let local_ntfs_mod = unix_to_filetime_ticks(1_000_000_000, 500_000_000);
    let local_ntfs_acc = unix_to_filetime_ticks(1_660_000_000, 250_000_000);

    let zip_bytes = build_raw_timestamp_zip(&[
        // Dir with central mod-only 0x5455 (0x01) + local 0x5455 (0x03 with ac_time)
        RawTimestampEntry {
            name: b"dir_ext/",
            local_dos_time: 0,
            local_dos_date: 0,
            local_extra: raw_ext_ts_extra(0x03, &[central_ext_mod, local_ext_acc]),
            central_dos_time: 0,
            central_dos_date: 0,
            central_extra: raw_ext_ts_extra(0x01, &[central_ext_mod]),
            data: b"",
        },
        // Dir with central 0x5455 (1750000000s) + local 0x000A (1000000000.5s, atime 1660000000.25s):
        // central 0x5455 must win for mtime; local 0x000A fills atime.
        RawTimestampEntry {
            name: b"dir_prec/",
            local_dos_time: 0,
            local_dos_date: 0,
            local_extra: raw_ntfs_extra(local_ntfs_mod, local_ntfs_acc, 0),
            central_dos_time: 0,
            central_dos_date: 0,
            central_extra: raw_ext_ts_extra(0x01, &[central_ext_mod]),
            data: b"",
        },
        // File with central 0x5455 (1750000000s) + local 0x000A (1000000000.5s, atime 1660000000.25s)
        RawTimestampEntry {
            name: b"file_prec.txt",
            local_dos_time: 0,
            local_dos_date: 0,
            local_extra: raw_ntfs_extra(local_ntfs_mod, local_ntfs_acc, 0),
            central_dos_time: 0,
            central_dos_date: 0,
            central_extra: raw_ext_ts_extra(0x01, &[central_ext_mod]),
            data: b"payload",
        },
        // File and dir with valid local DOS (2020-05-01) but central (0, 0) DOS -> wall-clock time
        RawTimestampEntry {
            name: b"zero_dos.txt",
            local_dos_time: 0x6000,
            local_dos_date: 0x50A1,
            local_extra: vec![],
            central_dos_time: 0,
            central_dos_date: 0,
            central_extra: vec![],
            data: b"z",
        },
        RawTimestampEntry {
            name: b"zero_dos_dir/",
            local_dos_time: 0x6000,
            local_dos_date: 0x50A1,
            local_extra: vec![],
            central_dos_time: 0,
            central_dos_date: 0,
            central_extra: vec![],
            data: b"",
        },
    ]);

    #[cfg(windows)]
    let tol = Duration::ZERO;
    #[cfg(not(windows))]
    let tol = Duration::from_secs(1);

    let verify = |dest: &std::path::Path, label: &str| {
        let dir_ext_meta = fs::metadata(dest.join("dir_ext")).unwrap();
        assert_eq!(
            dir_ext_meta.modified().unwrap(),
            UNIX_EPOCH + Duration::from_secs(u64::from(central_ext_mod)),
            "{label} dir_ext mtime"
        );
        assert_eq!(
            dir_ext_meta.accessed().unwrap(),
            UNIX_EPOCH + Duration::from_secs(u64::from(local_ext_acc)),
            "{label} dir_ext atime"
        );

        for rel in ["dir_prec", "file_prec.txt"] {
            let meta = fs::metadata(dest.join(rel)).unwrap();
            assert_eq!(
                meta.modified().unwrap(),
                UNIX_EPOCH + Duration::from_secs(u64::from(central_ext_mod)),
                "{label} {rel} central 0x5455 must beat local 0x000A"
            );
            assert_time_approx_eq(
                meta.accessed().unwrap(),
                UNIX_EPOCH + Duration::new(1_660_000_000, 250_000_000),
                tol,
                &format!("{label} {rel} local 0x000A atime"),
            );
        }

        let stale_local_dos = DateTime::from_date_and_time(2020, 5, 1, 12, 0, 0)
            .unwrap()
            .to_system_time()
            .unwrap();
        for rel in ["zero_dos.txt", "zero_dos_dir"] {
            let mtime = fs::metadata(dest.join(rel)).unwrap().modified().unwrap();
            assert_ne!(
                mtime, stale_local_dos,
                "{label} {rel} must not retain local DOS when central DOS is (0, 0)"
            );
        }
    };

    let d_seq = TempDir::with_prefix("ts_prec_seq").unwrap();
    ZipArchive::new(Cursor::new(&zip_bytes))
        .unwrap()
        .extract(d_seq.path())
        .unwrap();
    verify(d_seq.path(), "seq");

    let d_stream = TempDir::with_prefix("ts_prec_stream").unwrap();
    ZipStreamReader::new(Cursor::new(&zip_bytes))
        .extract(d_stream.path())
        .unwrap();
    verify(d_stream.path(), "stream");

    #[cfg(feature = "rayon")]
    {
        let d_par = TempDir::with_prefix("ts_prec_par").unwrap();
        ZipArchive::new(Cursor::new(&zip_bytes))
            .unwrap()
            .par_extract(d_par.path())
            .unwrap();
        verify(d_par.path(), "par");
    }
}
