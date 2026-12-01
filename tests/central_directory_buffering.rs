//! Tests for buffered central directory parsing, chunk boundaries, and edge-case invariants.

use std::io::{self, Cursor, Read, Seek, SeekFrom, Write};

use zip::CompressionMethod;
use zip::read::{ArchiveOffset, Config, ZipArchive, ZipReadOptions};
use zip::result::ZipError;
use zip::unstable::read::ZipIterable;
use zip::write::{FullFileOptions, SimpleFileOptions, ZipWriter};

fn build_stored_cdfh(
    name: &[u8],
    extra: &[u8],
    comment: &[u8],
    flags: u16,
    header_start: u32,
) -> Vec<u8> {
    let mut cd = Vec::with_capacity(46 + name.len() + extra.len() + comment.len());
    cd.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
    cd.extend_from_slice(&20u16.to_le_bytes());
    cd.extend_from_slice(&20u16.to_le_bytes());
    cd.extend_from_slice(&flags.to_le_bytes());
    cd.extend_from_slice(&0u16.to_le_bytes()); // Stored
    cd.extend_from_slice(&0u16.to_le_bytes());
    cd.extend_from_slice(&0x0021u16.to_le_bytes());
    cd.extend_from_slice(&0u32.to_le_bytes());
    cd.extend_from_slice(&0u32.to_le_bytes());
    cd.extend_from_slice(&0u32.to_le_bytes());
    cd.extend_from_slice(&(name.len() as u16).to_le_bytes());
    cd.extend_from_slice(&(extra.len() as u16).to_le_bytes());
    cd.extend_from_slice(&(comment.len() as u16).to_le_bytes());
    cd.extend_from_slice(&0u16.to_le_bytes());
    cd.extend_from_slice(&0u16.to_le_bytes());
    cd.extend_from_slice(&0u32.to_le_bytes());
    cd.extend_from_slice(&header_start.to_le_bytes());
    cd.extend_from_slice(name);
    cd.extend_from_slice(extra);
    cd.extend_from_slice(comment);
    cd
}

fn build_stored_lfh(name: &[u8], extra: &[u8], flags: u16) -> Vec<u8> {
    let mut lfh = Vec::with_capacity(30 + name.len() + extra.len());
    lfh.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
    lfh.extend_from_slice(&20u16.to_le_bytes());
    lfh.extend_from_slice(&flags.to_le_bytes());
    lfh.extend_from_slice(&0u16.to_le_bytes()); // Stored
    lfh.extend_from_slice(&0u16.to_le_bytes());
    lfh.extend_from_slice(&0x0021u16.to_le_bytes());
    lfh.extend_from_slice(&0u32.to_le_bytes());
    lfh.extend_from_slice(&0u32.to_le_bytes());
    lfh.extend_from_slice(&0u32.to_le_bytes());
    lfh.extend_from_slice(&(name.len() as u16).to_le_bytes());
    lfh.extend_from_slice(&(extra.len() as u16).to_le_bytes());
    lfh.extend_from_slice(name);
    lfh.extend_from_slice(extra);
    lfh
}

fn build_eocd(count: u16, cd_size: u32, cd_offset: u32) -> Vec<u8> {
    let mut eocd = Vec::with_capacity(22);
    eocd.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    eocd.extend_from_slice(&0u16.to_le_bytes());
    eocd.extend_from_slice(&0u16.to_le_bytes());
    eocd.extend_from_slice(&count.to_le_bytes());
    eocd.extend_from_slice(&count.to_le_bytes());
    eocd.extend_from_slice(&cd_size.to_le_bytes());
    eocd.extend_from_slice(&cd_offset.to_le_bytes());
    eocd.extend_from_slice(&0u16.to_le_bytes());
    eocd
}

fn build_multi_chunk_archive(count: usize) -> Vec<u8> {
    let mut writer = ZipWriter::new(Cursor::new(Vec::new()));
    for i in 0..count {
        let name = format!("d{:02}/entry_{:04}.dat", i % 16, i);
        let mut opts = FullFileOptions::default()
            .compression_method(CompressionMethod::Stored)
            .with_extended_timestamp(Some(1_700_000_000 + i as u32), None, None)
            .unwrap();
        if i % 3 == 0 {
            opts = opts.with_file_comment(format!("utf8 comment {i} — café"));
        } else if i % 3 == 1 {
            opts = opts.with_file_comment(format!("ascii comment {i}"));
        }
        if i % 7 == 0 {
            let target = format!("d{:02}/uni_{:04}_é.dat", i % 16, i);
            let mut upath = Vec::with_capacity(5 + target.len());
            upath.push(1u8);
            upath.extend_from_slice(&crc32fast::hash(name.as_bytes()).to_le_bytes());
            upath.extend_from_slice(target.as_bytes());
            opts.add_extra_field(0x7075, upath, false).unwrap();
        } else if i % 7 == 1 {
            let mut upath = Vec::with_capacity(10);
            upath.push(1u8);
            upath.extend_from_slice(&0xDEAD_BEEFu32.to_le_bytes());
            upath.extend_from_slice(b"stale");
            opts.add_extra_field(0x7075, upath, false).unwrap();
        }
        writer.start_file(name, opts).unwrap();
        writer.write_all(format!("p{i}").as_bytes()).unwrap();
    }
    writer.finish().unwrap().into_inner()
}

struct ShortEintrReader<R> {
    inner: R,
    reads: usize,
}

impl<R: Read> Read for ShortEintrReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.reads += 1;
        if self.reads.is_multiple_of(3) {
            return Err(io::Error::new(io::ErrorKind::Interrupted, "injected EINTR"));
        }
        let len = buf.len().min((self.reads % 13) + 1);
        self.inner.read(&mut buf[..len])
    }
}

impl<R: Seek> Seek for ShortEintrReader<R> {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        self.inner.seek(pos)
    }
}

#[test]
fn short_reads_and_eintr_match_unbuffered_iterable() {
    #[cfg(miri)]
    const COUNT: usize = 80;
    #[cfg(not(miri))]
    const COUNT: usize = 950;

    let bytes = build_multi_chunk_archive(COUNT);
    let mut archive = ZipArchive::new(ShortEintrReader {
        inner: Cursor::new(&bytes),
        reads: 0,
    })
    .unwrap();
    assert_eq!(archive.len(), COUNT);

    let mut iterable = ZipIterable::try_new(Cursor::new(&bytes), Config::default()).unwrap();
    let iter_entries: Vec<_> = iterable.files().unwrap().map(|r| r.unwrap()).collect();
    assert_eq!(iter_entries.len(), COUNT);

    for (i, iter_entry) in iter_entries.iter().enumerate() {
        let mut entry = archive.by_index(i).unwrap();
        assert_eq!(entry.name().unwrap(), iter_entry.name().unwrap());
        assert_eq!(entry.comment(), iter_entry.comment());
        assert_eq!(entry.header_start(), iter_entry.header_start());
        let mut out = Vec::new();
        entry.read_to_end(&mut out).unwrap();
        assert_eq!(out, format!("p{i}").as_bytes());
    }
}

#[test]
fn cp437_filenames_and_comments_across_chunk_boundary() {
    #[cfg(miri)]
    const COUNT: usize = 80;
    #[cfg(not(miri))]
    const COUNT: usize = 950;

    let mut out = Vec::new();
    let mut cd = Vec::new();
    let payload = b"ok";
    let crc = crc32fast::hash(payload);

    for i in 0..COUNT {
        let mut name = format!("f{i:04}_").into_bytes();
        name.push(0x82); // CP437 'é'
        let mut comment = format!("c{i:04}_").into_bytes();
        comment.push(0x82); // CP437 'é'
        let header_start = out.len() as u32;

        out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0x0021u16.to_le_bytes());
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        out.extend_from_slice(&(name.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&name);
        out.extend_from_slice(payload);

        cd.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        cd.extend_from_slice(&20u16.to_le_bytes());
        cd.extend_from_slice(&20u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0x0021u16.to_le_bytes());
        cd.extend_from_slice(&crc.to_le_bytes());
        cd.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        cd.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        cd.extend_from_slice(&(name.len() as u16).to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&(comment.len() as u16).to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u32.to_le_bytes());
        cd.extend_from_slice(&header_start.to_le_bytes());
        cd.extend_from_slice(&name);
        cd.extend_from_slice(&comment);
    }

    let cd_start = out.len() as u32;
    let cd_size = cd.len() as u32;
    out.extend_from_slice(&cd);
    out.extend_from_slice(&build_eocd(COUNT as u16, cd_size, cd_start));

    let mut archive = ZipArchive::new(Cursor::new(&out)).unwrap();
    let mut iterable = ZipIterable::try_new(Cursor::new(&out), Config::default()).unwrap();
    let iter_entries: Vec<_> = iterable.files().unwrap().map(|r| r.unwrap()).collect();
    assert_eq!(archive.len(), COUNT);
    assert_eq!(iter_entries.len(), COUNT);

    for (i, ie) in iter_entries.iter().enumerate() {
        let entry = archive.by_index(i).unwrap();
        assert_eq!(entry.name().unwrap(), format!("f{i:04}_é"));
        assert_eq!(entry.comment(), format!("c{i:04}_é"));
        assert_eq!(entry.name().unwrap(), ie.name().unwrap());
        assert_eq!(entry.comment(), ie.comment());
    }
}

#[test]
fn sfx_archive_offset_and_u64_overflow_rejected() {
    #[cfg(miri)]
    const COUNT: usize = 80;
    #[cfg(not(miri))]
    const COUNT: usize = 950;

    let inner_zip = build_multi_chunk_archive(COUNT);
    let prefix = vec![0xAAu8; 1024];
    let mut sfx = prefix.clone();
    sfx.extend_from_slice(&inner_zip);

    let mut archive = ZipArchive::new(Cursor::new(&sfx)).unwrap();
    assert_eq!(archive.len(), COUNT);
    assert_eq!(archive.offset(), prefix.len() as u64);
    for idx in [0, COUNT / 2, COUNT - 1] {
        let mut entry = archive.by_index(idx).unwrap();
        let mut content = Vec::new();
        entry.read_to_end(&mut content).unwrap();
        assert_eq!(content, format!("p{idx}").as_bytes());
    }

    // Crafted multi-entry archive where ZIP64 header_start overflows u64 when shifted.
    let mut crafted = vec![0xBBu8; 64];
    let zip_start = crafted.len();
    let mut cd = Vec::new();
    for i in 0..2u8 {
        let name = [b'a' + i];
        crafted.extend_from_slice(&build_stored_lfh(&name, b"", 0));

        let mut extra = Vec::new();
        let cd_offset = if i == 1 {
            extra.extend_from_slice(&0x0001u16.to_le_bytes());
            extra.extend_from_slice(&8u16.to_le_bytes());
            extra.extend_from_slice(&(u64::MAX - 10).to_le_bytes());
            u32::MAX
        } else {
            0u32
        };
        cd.extend_from_slice(&build_stored_cdfh(&name, &extra, b"", 0, cd_offset));
    }
    let cd_rel_start = (crafted.len() - zip_start) as u32;
    let cd_size = cd.len() as u32;
    crafted.extend_from_slice(&cd);
    crafted.extend_from_slice(&build_eocd(2, cd_size, cd_rel_start));

    let res = ZipArchive::new(Cursor::new(&crafted));
    assert!(matches!(res, Err(ZipError::InvalidArchive(_))));
}

#[test]
fn duplicate_filename_across_chunk_boundary_rejected_in_strict_mode() {
    #[cfg(miri)]
    const COUNT: usize = 80;
    #[cfg(not(miri))]
    const COUNT: usize = 950;

    let mut out = Vec::new();
    let mut cd = Vec::new();
    for i in 0..COUNT {
        let name = if i == 1 || i == COUNT - 1 {
            b"dup.txt".to_vec()
        } else {
            format!("dir/unique_{i:04}_padding_name.txt").into_bytes()
        };
        let header_start = out.len() as u32;
        out.extend_from_slice(&build_stored_lfh(&name, b"", 0));
        cd.extend_from_slice(&build_stored_cdfh(&name, b"", b"", 0, header_start));
    }

    let cd_start = out.len() as u32;
    let cd_size = cd.len() as u32;
    out.extend_from_slice(&cd);
    out.extend_from_slice(&build_eocd(COUNT as u16, cd_size, cd_start));

    let mut archive = ZipArchive::new(Cursor::new(&out)).unwrap();
    assert_eq!(archive.len(), COUNT - 1);
    let strict =
        archive.by_index_with_options(0, ZipReadOptions::new().enforce_header_consistency(true));
    assert!(matches!(strict, Err(ZipError::InvalidArchive(_))));
}

#[test]
fn oversized_declared_cd_size_does_not_oom() {
    let eocd = build_eocd(u16::MAX, u32::MAX, 0);
    let res = ZipArchive::new(Cursor::new(&eocd));
    assert!(matches!(res, Err(ZipError::InvalidArchive(_))));
}

#[test]
fn truncated_central_directory_rejected() {
    let mut writer = ZipWriter::new(Cursor::new(Vec::new()));
    let opts = FullFileOptions::default()
        .compression_method(CompressionMethod::Stored)
        .with_extended_timestamp(Some(1_700_000_000), None, None)
        .unwrap()
        .with_file_comment("c".repeat(64));
    for i in 0..4 {
        writer
            .start_file(format!("file_{i}.txt"), opts.clone())
            .unwrap();
        writer.write_all(b"abc").unwrap();
    }
    let valid = writer.finish().unwrap().into_inner();
    let eocd_pos = valid.len() - 22;
    let cd_start =
        u32::from_le_bytes(valid[eocd_pos + 16..eocd_pos + 20].try_into().unwrap()) as usize;
    let cd_size =
        u32::from_le_bytes(valid[eocd_pos + 12..eocd_pos + 16].try_into().unwrap()) as usize;

    for cut in [1usize, 25, 50, 68, 76, 95, 115] {
        if cut >= cd_size {
            continue;
        }
        let mut trunc = valid[..cd_start + cd_size - cut].to_vec();
        trunc.extend_from_slice(&build_eocd(4, (cd_size - cut) as u32, cd_start as u32));

        let res = ZipArchive::new(Cursor::new(&trunc));
        assert!(
            matches!(res, Err(ZipError::InvalidArchive(_))),
            "truncated CD (cut={cut}) must return InvalidArchive"
        );
    }
}

#[cfg(feature = "aes-crypto")]
#[test]
fn spurious_aes_extra_field_rejected() {
    let mut writer = ZipWriter::new(Cursor::new(Vec::new()));
    let stored = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
    writer.start_file("ok.txt", stored).unwrap();
    writer.write_all(b"1").unwrap();

    let mut bad_opts = FullFileOptions::default().compression_method(CompressionMethod::Stored);
    bad_opts
        .add_extra_field(0x9901, [2, 0, b'A', b'E', 3, 0, 0], false)
        .unwrap();
    writer.start_file("bad_aes.txt", bad_opts).unwrap();
    writer.write_all(b"2").unwrap();
    let bytes = writer.finish().unwrap().into_inner();

    assert!(matches!(
        ZipArchive::new(Cursor::new(&bytes)),
        Err(ZipError::InvalidArchive(_))
    ));
}

#[test]
fn fallback_eocd_after_trailing_fake_eocds() {
    #[cfg(miri)]
    const COUNT: usize = 30;
    #[cfg(not(miri))]
    const COUNT: usize = 300;

    let mut bytes = build_multi_chunk_archive(COUNT);
    let garbage_start = bytes.len() as u32;
    bytes.extend_from_slice(&[0xEEu8; 256]);
    for k in 0..40u32 {
        bytes.extend_from_slice(&build_eocd(10, 100, garbage_start + (k % 128)));
    }

    let mut archive = ZipArchive::new(Cursor::new(&bytes)).unwrap();
    assert_eq!(archive.len(), COUNT);
    let mut out = Vec::new();
    archive
        .by_index(COUNT - 1)
        .unwrap()
        .read_to_end(&mut out)
        .unwrap();
    assert_eq!(out, format!("p{}", COUNT - 1).as_bytes());
}

#[test]
fn optimized_zip_layout_does_not_read_past_central_directory() {
    #[derive(Debug)]
    struct BlockedRangeReader<'a> {
        inner: Cursor<&'a [u8]>,
        blocked_start: u64,
        blocked_end: u64,
    }
    impl Read for BlockedRangeReader<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let pos = self.inner.position();
            let req_end = pos.saturating_add(buf.len() as u64);
            if pos < self.blocked_end && req_end > self.blocked_start {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!(
                        "read [{pos}..{req_end}) crossed into blocked range [{}..{})",
                        self.blocked_start, self.blocked_end
                    ),
                ));
            }
            self.inner.read(buf)
        }
    }
    impl Seek for BlockedRangeReader<'_> {
        fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
            self.inner.seek(pos)
        }
    }

    // Optimized ZIP layout: CD at [0..cd_len), local headers + 8 KiB body, EOCD at end.
    let lfh0 = build_stored_lfh(b"a.txt", b"", 0);
    let lfh1 = build_stored_lfh(b"b.txt", b"", 0);
    let cd_len = (build_stored_cdfh(b"a.txt", b"", b"", 0, 0).len()
        + build_stored_cdfh(b"b.txt", b"", b"", 0, 0).len()) as u32;
    let cd0 = build_stored_cdfh(b"a.txt", b"", b"", 0, cd_len);
    let cd1 = build_stored_cdfh(b"b.txt", b"", b"", 0, cd_len + lfh0.len() as u32);

    let mut archive_bytes = Vec::new();
    archive_bytes.extend_from_slice(&cd0);
    archive_bytes.extend_from_slice(&cd1);
    archive_bytes.extend_from_slice(&lfh0);
    archive_bytes.extend_from_slice(&lfh1);
    archive_bytes.resize(archive_bytes.len() + 8192, 0xCC);
    let eocd_start = archive_bytes.len() as u64;
    archive_bytes.extend_from_slice(&build_eocd(2, cd_len, 0));

    let reader = BlockedRangeReader {
        inner: Cursor::new(&archive_bytes),
        blocked_start: u64::from(cd_len),
        blocked_end: eocd_start - 1024,
    };

    let res = ZipArchive::with_config(
        Config {
            archive_offset: ArchiveOffset::Known(0),
        },
        reader,
    );
    assert!(
        res.is_ok(),
        "opening archive must not read past CD end ({cd_len}): {res:?}"
    );
}

#[test]
fn comment_io_error_precedes_malformed_extra_field_error() {
    #[derive(Debug)]
    struct FailInRangeReader<'a> {
        inner: Cursor<&'a [u8]>,
        start: u64,
        end: u64,
    }
    impl Read for FailInRangeReader<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let pos = self.inner.position();
            if pos >= self.start && pos < self.end {
                return Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "injected comment IO error",
                ));
            }
            self.inner.read(buf)
        }
    }
    impl Seek for FailInRangeReader<'_> {
        fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
            self.inner.seek(pos)
        }
    }

    let bad_extra = [0xFF, 0xFF, 10, 0];
    let comment = b"0123456789";
    let lfh = build_stored_lfh(b"x", b"", 0);
    let cd_start = lfh.len() as u32;
    let cd = build_stored_cdfh(b"x", &bad_extra, comment, 0, 0);
    let comment_offset = u64::from(cd_start) + 46 + 1 + bad_extra.len() as u64;

    let mut bytes = Vec::new();
    bytes.extend_from_slice(&lfh);
    bytes.extend_from_slice(&cd);
    bytes.extend_from_slice(&build_eocd(1, cd.len() as u32, cd_start));

    let reader = FailInRangeReader {
        inner: Cursor::new(&bytes),
        start: comment_offset,
        end: comment_offset + comment.len() as u64,
    };
    let res = ZipArchive::new(reader);
    assert!(
        matches!(&res, Err(ZipError::Io(e)) if e.kind() == io::ErrorKind::BrokenPipe),
        "expected comment I/O error before ExtraFields::parse, got: {res:?}"
    );
}

#[test]
fn fake_non_abutting_eocd_respects_read_ratio_budget() {
    struct CountingCursor<'a> {
        inner: Cursor<&'a [u8]>,
        bytes_read: u64,
    }
    impl Read for CountingCursor<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let n = self.inner.read(buf)?;
            self.bytes_read += n as u64;
            Ok(n)
        }
    }
    impl Seek for CountingCursor<'_> {
        fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
            self.inner.seek(pos)
        }
    }

    let mut v = Vec::new();
    for _ in 0..2 {
        v.extend_from_slice(&build_stored_cdfh(b"a", b"", b"", 0, 0));
    }
    for _ in 0..1000 {
        v.extend_from_slice(&build_eocd(3, 65536, 1));
    }
    let mut reader = CountingCursor {
        inner: Cursor::new(&v),
        bytes_read: 0,
    };
    assert!(ZipArchive::new(&mut reader).is_err());
    let limit = ((302 * v.len()) / 100 + 1024) as u64;
    assert!(
        reader.bytes_read <= limit,
        "read {} bytes on {}-byte input, exceeds 3.02x + 1024 limit ({})",
        reader.bytes_read,
        v.len(),
        limit
    );
}

#[test]
fn short_read_boundaries_and_oversized_entry() {
    struct FixedChunkReader<'a> {
        inner: Cursor<&'a [u8]>,
        chunk: usize,
        inject_eintr: bool,
        calls: usize,
    }
    impl Read for FixedChunkReader<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.calls += 1;
            if self.inject_eintr && self.calls % 2 == 1 {
                return Err(io::Error::new(io::ErrorKind::Interrupted, "eintr"));
            }
            let len = buf.len().min(self.chunk);
            self.inner.read(&mut buf[..len])
        }
    }
    impl Seek for FixedChunkReader<'_> {
        fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
            self.inner.seek(pos)
        }
    }

    let mut out = Vec::new();
    let mut cd = Vec::new();

    // Entry 0: exact 46-byte CDFH (empty name)
    let off0 = out.len() as u32;
    out.extend_from_slice(&build_stored_lfh(b"", b"", 0));
    cd.extend_from_slice(&build_stored_cdfh(b"", b"", b"", 0, off0));

    // Entry 1: > 64 KiB CDFH
    #[cfg(not(miri))]
    let (big_name_len, big_extra_payload, big_comment_len) =
        (25_000usize, 24_996usize, 25_000usize);
    #[cfg(miri)]
    let (big_name_len, big_extra_payload, big_comment_len) = (500usize, 496usize, 500usize);

    let big_name = vec![b'n'; big_name_len];
    let mut big_extra = Vec::with_capacity(4 + big_extra_payload);
    big_extra.extend_from_slice(&0xBEEFu16.to_le_bytes());
    big_extra.extend_from_slice(&(big_extra_payload as u16).to_le_bytes());
    big_extra.resize(4 + big_extra_payload, 0x42);
    let big_comment = vec![b'c'; big_comment_len];
    let off1 = out.len() as u32;
    out.extend_from_slice(&build_stored_lfh(&big_name, b"", 0));
    cd.extend_from_slice(&build_stored_cdfh(
        &big_name,
        &big_extra,
        &big_comment,
        0,
        off1,
    ));

    // Entry 2: UnicodePath + UnicodeComment over CP437 name & comment
    let raw_name2 = b"caf\x82.txt";
    let raw_comment2 = b"hi_\x82";
    let decoded_cp437_comment2 = "hi_é";
    let mut extra2 = Vec::new();
    let uni_name2 = "café_uni.txt".as_bytes();
    extra2.extend_from_slice(&0x7075u16.to_le_bytes());
    extra2.extend_from_slice(&((5 + uni_name2.len()) as u16).to_le_bytes());
    extra2.push(1u8);
    extra2.extend_from_slice(&crc32fast::hash(raw_name2).to_le_bytes());
    extra2.extend_from_slice(uni_name2);
    let uni_comment2 = "unicode_comment_é".as_bytes();
    extra2.extend_from_slice(&0x6375u16.to_le_bytes());
    extra2.extend_from_slice(&((5 + uni_comment2.len()) as u16).to_le_bytes());
    extra2.push(1u8);
    extra2.extend_from_slice(&crc32fast::hash(decoded_cp437_comment2.as_bytes()).to_le_bytes());
    extra2.extend_from_slice(uni_comment2);
    let off2 = out.len() as u32;
    out.extend_from_slice(&build_stored_lfh(raw_name2, b"", 0));
    cd.extend_from_slice(&build_stored_cdfh(
        raw_name2,
        &extra2,
        raw_comment2,
        0,
        off2,
    ));

    // Entry 3: LanguageEncoding set with invalid UTF-8 comment bytes
    let off3 = out.len() as u32;
    out.extend_from_slice(&build_stored_lfh(b"inv_utf8.txt", b"", 0x0800));
    cd.extend_from_slice(&build_stored_cdfh(
        b"inv_utf8.txt",
        b"",
        &[0xFF, 0xFE, b'x'],
        0x0800,
        off3,
    ));

    let cd_start = out.len() as u32;
    let cd_size = cd.len() as u32;
    out.extend_from_slice(&cd);
    out.extend_from_slice(&build_eocd(4, cd_size, cd_start));

    let mut iterable = ZipIterable::try_new(Cursor::new(&out), Config::default()).unwrap();
    let iter_entries: Vec<_> = iterable.files().unwrap().map(|r| r.unwrap()).collect();
    assert_eq!(iter_entries.len(), 4);

    #[cfg(not(miri))]
    let chunks: &[usize] = &[1, 45, 46, 47, 50, 1024, 65536];
    #[cfg(miri)]
    let chunks: &[usize] = &[45, 46, 47];

    for &chunk in chunks {
        let reader = FixedChunkReader {
            inner: Cursor::new(&out),
            chunk,
            inject_eintr: chunk <= 47,
            calls: 0,
        };
        let mut archive = ZipArchive::new(reader).unwrap();
        assert_eq!(archive.len(), 4, "chunk={chunk}");
        for (i, ie) in iter_entries.iter().enumerate() {
            let ae = archive.by_index(i).unwrap();
            assert_eq!(ae.name_raw(), ie.name_raw(), "chunk={chunk} entry={i}");
            assert_eq!(
                ae.name().unwrap(),
                ie.name().unwrap(),
                "chunk={chunk} entry={i}"
            );
            assert_eq!(ae.comment(), ie.comment(), "chunk={chunk} entry={i}");
            assert_eq!(
                ae.comment_raw(),
                ie.comment_raw(),
                "chunk={chunk} entry={i}"
            );
            assert_eq!(
                ae.header_start(),
                ie.header_start(),
                "chunk={chunk} entry={i}"
            );
            assert_eq!(
                ae.central_header_start(),
                ie.central_header_start(),
                "chunk={chunk} entry={i}"
            );
            assert_eq!(ae.flags(), ie.flags(), "chunk={chunk} entry={i}");
        }
    }
}

#[test]
fn new_append_after_buffered_central_directory_read() {
    #[cfg(miri)]
    const COUNT: usize = 70;
    #[cfg(not(miri))]
    const COUNT: usize = 900;

    let mut writer = ZipWriter::new(Cursor::new(Vec::new()));
    let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
    for i in 0..COUNT {
        writer
            .start_file(format!("dir/f_{i:04}.txt"), opts)
            .unwrap();
        writer.write_all(b"hi").unwrap();
    }
    let bytes = writer.finish().unwrap().into_inner();

    let mut append_writer = ZipWriter::new_append(Cursor::new(bytes)).unwrap();
    append_writer.start_file("appended.txt", opts).unwrap();
    append_writer.write_all(b"new").unwrap();
    let updated = append_writer.finish().unwrap().into_inner();

    let mut archive = ZipArchive::new(Cursor::new(updated)).unwrap();
    assert_eq!(archive.len(), COUNT + 1);
    let mut buf = String::new();
    archive
        .by_name("appended.txt")
        .unwrap()
        .read_to_string(&mut buf)
        .unwrap();
    assert_eq!(buf, "new");
    buf.clear();
    archive
        .by_name("dir/f_0000.txt")
        .unwrap()
        .read_to_string(&mut buf)
        .unwrap();
    assert_eq!(buf, "hi");
}

#[test]
fn central_header_offset_overflow_rejected() {
    #[derive(Debug)]
    struct HighOffsetReader {
        data: Vec<u8>,
        base: u64,
        pos: u64,
        max_chunk: usize,
    }
    impl Read for HighOffsetReader {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let end = self.base + self.data.len() as u64;
            if self.pos < self.base || self.pos >= end {
                return Ok(0);
            }
            let off = (self.pos - self.base) as usize;
            let n = (self.data.len() - off).min(buf.len()).min(self.max_chunk);
            buf[..n].copy_from_slice(&self.data[off..off + n]);
            self.pos += n as u64;
            Ok(n)
        }
    }
    impl Seek for HighOffsetReader {
        fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
            let end = self.base + self.data.len() as u64;
            let new_pos = match pos {
                SeekFrom::Start(p) => p,
                SeekFrom::End(d) => end
                    .checked_add_signed(d)
                    .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "seek overflow"))?,
                SeekFrom::Current(d) => self
                    .pos
                    .checked_add_signed(d)
                    .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "seek overflow"))?,
            };
            self.pos = new_pos;
            Ok(new_pos)
        }
    }

    let mut data = Vec::new();
    let mut cd = build_stored_cdfh(&vec![b'a'; 500], b"", b"", 0, 0);
    cd.truncate(46 + 30);
    data.extend_from_slice(&cd);
    data.extend_from_slice(&build_eocd(2, cd.len() as u32, 0));

    let base = u64::MAX - data.len() as u64 - 10;
    for max_chunk in [46usize, 65536] {
        let reader = HighOffsetReader {
            data: data.clone(),
            base,
            pos: 0,
            max_chunk,
        };
        let res = ZipArchive::with_config(
            Config {
                archive_offset: ArchiveOffset::Known(base),
            },
            reader,
        );
        assert!(matches!(res, Err(ZipError::InvalidArchive(_))));
    }
}

#[test]
fn unicode_path_consistency_across_chunk_boundary() {
    #[cfg(miri)]
    const COUNT: usize = 80;
    #[cfg(not(miri))]
    const COUNT: usize = 900;

    let mut writer = ZipWriter::new(Cursor::new(Vec::new()));
    for i in 0..COUNT {
        let name = format!("cafe_{i:04}.txt");
        let mut opts = FullFileOptions::default().compression_method(CompressionMethod::Stored);
        if i % 4 == 0 {
            let uni = format!("café_{i:04}.txt");
            let mut upath = Vec::with_capacity(5 + uni.len());
            upath.push(1u8);
            upath.extend_from_slice(&crc32fast::hash(name.as_bytes()).to_le_bytes());
            upath.extend_from_slice(uni.as_bytes());
            opts.add_extra_field(0x7075, upath, false).unwrap();
        }
        writer.start_file(name, opts).unwrap();
        writer.write_all(b"z").unwrap();
    }
    let bytes = writer.finish().unwrap().into_inner();
    let mut archive = ZipArchive::new(Cursor::new(&bytes)).unwrap();
    archive.validate_header_consistency().unwrap();

    // Cloaked UnicodePath sitting past the 64 KiB boundary must still fail consistency checks.
    let mut writer2 = ZipWriter::new(Cursor::new(Vec::new()));
    for i in 0..COUNT {
        let name = format!("safe_{i:04}.txt");
        let mut opts = FullFileOptions::default().compression_method(CompressionMethod::Stored);
        if i == COUNT - 1 {
            let evil = "malware.exe";
            let mut upath = Vec::with_capacity(5 + evil.len());
            upath.push(1u8);
            upath.extend_from_slice(&crc32fast::hash(name.as_bytes()).to_le_bytes());
            upath.extend_from_slice(evil.as_bytes());
            opts.add_extra_field(0x7075, upath, false).unwrap();
        }
        writer2.start_file(name, opts).unwrap();
        writer2.write_all(b"z").unwrap();
    }
    let bytes2 = writer2.finish().unwrap().into_inner();
    let mut archive2 = ZipArchive::new(Cursor::new(&bytes2)).unwrap();
    assert!(matches!(
        archive2.validate_header_consistency(),
        Err(ZipError::InvalidArchive(_))
    ));
    assert!(matches!(
        archive2.by_index_with_options(
            COUNT - 1,
            ZipReadOptions::new().enforce_header_consistency(true)
        ),
        Err(ZipError::InvalidArchive(_))
    ));
}
