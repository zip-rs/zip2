#![allow(unexpected_cfgs)] // Needed for cfg(fuzzing) on nightly as of 2024-05-06

#[cfg(fuzzing)]
use afl::fuzz;
use arbitrary::{Arbitrary, Unstructured};
use replace_with::replace_with_or_abort;
use std::fmt::Write;
use std::io::{Cursor, Seek, SeekFrom};
use std::io::{Write as IoWrite, copy, sink};
use std::ops;
use std::path::PathBuf;
#[cfg(fuzzing)]
use tikv_jemallocator::Jemalloc;
use zip::read::{Config, read_zipfile_from_stream};
use zip::result::{ZipError, ZipResult};
use zip::unstable::format::blocks::{ZipCentralEntryBlock, ZipLocalEntryBlock};
use zip::unstable::format::magic::Magic;
use zip::unstable::path_to_string;
use zip::unstable::read::ZipIterable;
use zip::write::FullFileOptions;
use zip::{ZipArchive, ZipReadOptions, ZipWriter};

#[cfg(fuzzing)]
#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;

#[derive(Arbitrary, Clone, Debug)]
pub enum BasicFileOperation<'k, 'n> {
    WriteNormalFile {
        contents: Box<[Box<[u8]>]>,
        options: FullFileOptions<'k, 'n>,
    },
    WriteDirectory(FullFileOptions<'k, 'n>),
    WriteSymlinkWithTarget {
        target: PathBuf,
        options: FullFileOptions<'k, 'n>,
    },
    ShallowCopy(Box<FileOperation<'k, 'n>>),
    DeepCopy(Box<FileOperation<'k, 'n>>),
    MergeWithOtherFile {
        initial_junk: Box<[u8]>,
        operations: Box<[(FileOperation<'k, 'n>, bool)]>,
    },
    SetArchiveComment(Box<[u8]>),
}

impl<'k, 'n> BasicFileOperation<'k, 'n> {
    fn options(&self) -> Option<&FullFileOptions<'k, 'n>> {
        match self {
            BasicFileOperation::WriteNormalFile { options, .. } => Some(options),
            BasicFileOperation::WriteDirectory(options) => Some(options),
            BasicFileOperation::WriteSymlinkWithTarget { options, .. } => Some(options),
            BasicFileOperation::ShallowCopy(base) => base.basic.options(),
            BasicFileOperation::DeepCopy(base) => base.basic.options(),
            BasicFileOperation::MergeWithOtherFile { .. } => None,
            BasicFileOperation::SetArchiveComment(_) => None,
        }
    }
}

#[derive(Arbitrary, Copy, Clone, Debug, Eq, PartialEq)]
pub enum ReopenOption {
    DoNotReopen,
    ViaFinish,
    ViaFinishIntoReadable,
}

/// How deeply copies and merges may nest. The derived `Arbitrary`, `Debug` and `Drop` all recurse
/// once per level, so an unbounded chain overflows the stack (one 87 KB input nested ~2,400 deep).
const MAX_OPERATION_DEPTH: usize = 64;

thread_local! {
    static OPERATION_DEPTH: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

fn arbitrary_bounded_basic<'a, 'k, 'n>(
    u: &mut Unstructured<'a>,
) -> arbitrary::Result<BasicFileOperation<'k, 'n>>
where
    BasicFileOperation<'k, 'n>: Arbitrary<'a>,
{
    struct DepthGuard;
    impl Drop for DepthGuard {
        fn drop(&mut self) {
            OPERATION_DEPTH.set(OPERATION_DEPTH.get() - 1);
        }
    }
    let depth = OPERATION_DEPTH.with(|depth| {
        depth.set(depth.get() + 1);
        depth.get()
    });
    let _guard = DepthGuard;
    if depth > MAX_OPERATION_DEPTH {
        return Err(arbitrary::Error::IncorrectFormat);
    }
    BasicFileOperation::arbitrary(u)
}

#[derive(Clone, Debug)]
pub struct FileOperation<'k, 'n> {
    basic: BasicFileOperation<'k, 'n>,
    path: PathBuf,
    reopen: ReopenOption,
    // 'abort' flag is separate, to prevent trying to copy an aborted file
}

fn truncate_to_char_boundary(s: &mut String, max_bytes: usize) {
    let mut end = max_bytes.min(s.len());
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    s.truncate(end);
}

fn max_path_len_for(basic: &BasicFileOperation<'_, '_>) -> Option<usize> {
    let local_entry_len_without_path = basic
        .options()
        .map(|options| {
            options
                .extra_fields()
                .iter()
                .map(|x| x.full_size(true))
                .sum::<usize>()
        })
        .unwrap_or(0)
        + size_of::<Magic>()
        + size_of::<ZipLocalEntryBlock>();
    let central_entry_len_without_path = basic
        .options()
        .map(|options| {
            options
                .extra_fields()
                .iter()
                .map(|x| x.full_size(false))
                .sum::<usize>()
                + options.file_comment().map_or(0, |c| c.len())
        })
        .unwrap_or(0)
        + size_of::<Magic>()
        + size_of::<ZipCentralEntryBlock>();
    let suffix_reserve = match basic {
        BasicFileOperation::WriteDirectory(_) => 1, // trailing slash added
        BasicFileOperation::ShallowCopy(_) | BasicFileOperation::DeepCopy(_) => 5, // trailing "_copy" added
        _ => 0,
    };
    // `FileOptions::large_file(true)` forces a 20-byte ZIP64 extra field into both headers (see
    // `Zip64ExtendedInformation::local_header` and `central_header`), on top of the extra fields
    // counted above.
    let header_overhead = local_entry_len_without_path
        .max(central_entry_len_without_path)
        .checked_add(suffix_reserve)?
        .checked_add(20)?;
    // ZipWriter::start_entry rejects entry_len > u16::MAX.
    usize::from(u16::MAX).checked_sub(header_overhead)
}

impl<'k, 'n, 'a: 'k + 'n> Arbitrary<'a> for FileOperation<'k, 'n> {
    fn arbitrary(u: &mut Unstructured<'a>) -> arbitrary::Result<Self> {
        let basic = arbitrary_bounded_basic(u)?;
        let Some(max_path_len) = max_path_len_for(&basic) else {
            return Err(arbitrary::Error::IncorrectFormat);
        };
        let mut path: String = u.arbitrary()?;
        let reopen = u.arbitrary()?;
        truncate_to_char_boundary(&mut path, max_path_len);
        Ok(FileOperation {
            basic,
            path: path.into(),
            reopen,
        })
    }
}

impl FileOperation<'_, '_> {
    fn get_path(&self) -> Option<PathBuf> {
        let mut pending = vec![self];
        while let Some(operation) = pending.pop() {
            match &operation.basic {
                BasicFileOperation::SetArchiveComment(_) => {}
                BasicFileOperation::WriteDirectory(_) => {
                    return Some(operation.path.join(""));
                }
                BasicFileOperation::MergeWithOtherFile { operations, .. } => {
                    pending.extend(
                        operations
                            .iter()
                            .rev()
                            .filter_map(|(operation, abort)| (!abort).then_some(operation)),
                    );
                }
                _ => return Some(operation.path.to_owned()),
            }
        }
        None
    }

    fn get_copy_path(&self) -> Option<PathBuf> {
        let mut pending = vec![(self, None)];
        while let Some((operation, copy_path)) = pending.pop() {
            match &operation.basic {
                BasicFileOperation::WriteNormalFile { .. }
                | BasicFileOperation::WriteSymlinkWithTarget { .. } => {
                    return Some(copy_path.unwrap_or_else(|| operation.path.clone()));
                }
                BasicFileOperation::WriteDirectory(_)
                | BasicFileOperation::SetArchiveComment(_) => {}
                BasicFileOperation::ShallowCopy(base) | BasicFileOperation::DeepCopy(base) => {
                    pending.push((
                        base,
                        Some(copy_path.unwrap_or_else(|| operation.path.clone())),
                    ));
                }
                BasicFileOperation::MergeWithOtherFile { operations, .. } => {
                    pending.extend(operations.iter().rev().filter_map(|(operation, abort)| {
                        (!abort).then_some((operation, copy_path.clone()))
                    }));
                }
            }
        }
        None
    }

    /// Whether this operation, or the base of any copy it makes, reopens the writer it runs on.
    /// Operations inside a `MergeWithOtherFile` run on a sub-writer, so they don't count.
    fn reopens(&self) -> bool {
        let mut operation = self;
        loop {
            if operation.reopen != ReopenOption::DoNotReopen {
                return true;
            }
            match &operation.basic {
                BasicFileOperation::ShallowCopy(base) | BasicFileOperation::DeepCopy(base) => {
                    operation = base;
                }
                _ => return false,
            }
        }
    }

    fn is_streamable(&self) -> bool {
        // The flag records whether the operation runs on a sub-writer that is later merged.
        let mut pending = vec![(self, false)];
        while let Some((operation, in_sub_writer)) = pending.pop() {
            match &operation.basic {
                BasicFileOperation::WriteNormalFile { options, .. }
                | BasicFileOperation::WriteDirectory(options)
                | BasicFileOperation::WriteSymlinkWithTarget { options, .. } => {
                    if options.has_encryption() || central_extra_fields_shrink_on_reopen(options) {
                        return false;
                    }
                }
                BasicFileOperation::ShallowCopy(base) | BasicFileOperation::DeepCopy(base) => {
                    pending.push((base, in_sub_writer));
                }
                BasicFileOperation::MergeWithOtherFile {
                    operations,
                    initial_junk,
                } => {
                    if !initial_junk.is_empty() {
                        return false;
                    }
                    // An aborted file's bytes stay in the stream (see below).
                    if operations.iter().any(|(_, abort)| *abort) {
                        return false;
                    }
                    pending.extend(operations.iter().map(|(operation, _)| (operation, true)));
                }
                // A sub-writer reopened after its comment shrinks can pad the start of its
                // archive with junk (see `finalize_operation`), which `merge_archive` copies in.
                // The top-level writer tracks this for its own comment, but not for sub-writers.
                BasicFileOperation::SetArchiveComment(_) => {
                    if in_sub_writer {
                        return false;
                    }
                }
            }
        }
        true
    }
}

/// Whether `options` carries a custom extra field whose central-directory representation shrinks
/// when parsed back by `ZipArchive` (on `ZipWriter::new_append`) and written out again. A shorter
/// central directory makes `finalize` zero the old header at `dir_start` and move the footer to
/// EOF, which breaks sequential `read_zipfile_from_stream`.
fn central_extra_fields_shrink_on_reopen(options: &FullFileOptions<'_, '_>) -> bool {
    use zip::extra_fields::ExtraFieldId;
    options
        .extra_fields()
        .iter()
        .any(|field| match field.header_id {
            // `ExtraFields::central_extra_fields` omits parsed alignment fields, and
            // `replace_zip64_extra_field` replaces parsed ZIP64 fields.
            id if id == ExtraFieldId::DataStreamAlignment.as_u16()
                || id == ExtraFieldId::AndroidZipAlignment.as_u16()
                || id == ExtraFieldId::Zip64ExtendedInfo.as_u16() =>
            {
                true
            }
            // `ExtendedTimestamp::parse_central_header` keeps only the 4-byte `mtime` (when at
            // least 4 bytes follow `flags`) and re-serializes as 1 byte (`[0]`) or 5 bytes
            // (`[1, mtime..]`), dropping any other bytes.
            id if id == ExtraFieldId::ExtendedTimestamp.as_u16() => {
                field.data.len() != 1 && (field.data.len() != 5 || field.data[0] & 1 == 0)
            }
            _ => false,
        })
}

#[derive(Arbitrary, Clone, Debug)]
pub struct FuzzTestCase<'k, 'n> {
    initial_junk: Box<[u8]>,
    operations: Box<[(FileOperation<'k, 'n>, bool)]>,
    flush_on_finish_file: bool,
}

fn deduplicate_paths(
    copy: &mut PathBuf,
    original: &PathBuf,
) -> Result<(), Box<dyn core::error::Error>> {
    if path_to_string(&**copy)? == path_to_string(original)? {
        let new_path = match original.file_name() {
            Some(name) => {
                let mut new_name = name.to_owned();
                new_name.push("_copy");
                copy.with_file_name(new_name)
            }
            None => copy.with_file_name("copy"),
        };
        *copy = new_path;
    }
    Ok(())
}

/// Errors that `ZipWriter` returns by design for an arbitrary `FileOptions` or path, rather
/// than because of a bug. Each one is returned before the writer's state changes.
fn is_expected_new_entry_error(e: &ZipError) -> bool {
    match e {
        // `GenericZipWriter::prepare_next_writer` (src/write.rs): the compression method or
        // level isn't available for writing with the enabled features.
        ZipError::UnsupportedArchive(msg) => matches!(
            *msg,
            "Unsupported compression"
                | "Unsupported compression level"
                | "Compressing Deflate64 is not supported"
                | "LZMA isn't supported for compression"
                | "AES encryption is enabled through FileOptions::with_aes_encryption"
                | "Shrink compression unsupported"
                | "Reduce compression unsupported"
                | "Implode compression unsupported"
        ),
        // `ZipWriter::insert_file_data`: two arbitrary paths can normalize to the same name.
        // `ZipWriter::start_entry` with `validate_extra_fields(true)`: the arbitrary options
        // contain an extra field that the reader would reject.
        ZipError::InvalidArchive(msg) => {
            msg.starts_with("Duplicate filename: ")
                || (msg.starts_with("Extra field ")
                    && (msg.ends_with(" would not be readable: malformed data")
                        || msg.ends_with(" would not be readable: renames the entry")))
        }
        _ => false,
    }
}

/// Errors from `deep_copy_file`/`shallow_copy_file` that are expected when the source was never
/// written (an expected error above skipped it) or the destination name is already taken.
fn is_expected_copy_error(e: &ZipError) -> bool {
    match e {
        ZipError::FileNotFound => true,
        ZipError::InvalidArchive(msg) => {
            msg == "That file already exists"
                || msg == "Trying to copy a file to itself"
                || msg.starts_with("Duplicate filename: ")
        }
        _ => is_expected_new_entry_error(e),
    }
}

/// Turns an expected error into `Ok(false)` (logging it to the transcript) so the caller can skip
/// updating its model; any other error is passed through.
fn accept_expected(
    result: ZipResult<()>,
    expected: fn(&ZipError) -> bool,
    stringifier: &mut impl Write,
) -> Result<bool, Box<dyn core::error::Error>> {
    match result {
        Ok(()) => Ok(true),
        Err(e) if expected(&e) => {
            writeln!(stringifier, "// expected error: {e}")?;
            Ok(false)
        }
        Err(e) => Err(e.into()),
    }
}

enum OperationWork<'k, 'n> {
    Run {
        operation: FileOperation<'k, 'n>,
        abort: bool,
        flush_on_finish_file: bool,
        writer_index: usize,
    },
    Copy {
        base_path: PathBuf,
        path: PathBuf,
        deep: bool,
        writer_index: usize,
    },
    Merge {
        parent_index: usize,
    },
    Finalize {
        abort: bool,
        reopen: ReopenOption,
        writer_index: usize,
    },
}

fn finalize_operation(
    writer: &mut ZipWriter<Cursor<Vec<u8>>>,
    abort: bool,
    reopen: ReopenOption,
    files_added: &mut usize,
    stringifier: &mut impl Write,
    allow_reopen_failure: bool,
) -> Result<bool, Box<dyn core::error::Error>> {
    if abort && *files_added != 0 {
        writeln!(stringifier, "writer.abort_file()?;")?;
        writer.abort_file()?;
        *files_added -= 1;
    }

    fn try_into_new_writer(
        old_writer: ZipWriter<Cursor<Vec<u8>>>,
    ) -> ZipResult<ZipWriter<Cursor<Vec<u8>>>> {
        ZipWriter::new_append(old_writer.finish()?)
    }

    // Reopening after setting a shorter comment can leave junk after the new comment.
    match reopen {
        ReopenOption::DoNotReopen => writeln!(stringifier, "writer")?,
        ReopenOption::ViaFinish => {
            let old_comment = writer.get_raw_comment().to_owned();
            writeln!(
                stringifier,
                "let mut writer = ZipWriter::new_append(writer.finish()?)?;"
            )?;
            let mut failed_replace = None;
            replace_with_or_abort(writer, |old_writer: ZipWriter<Cursor<Vec<u8>>>| {
                match try_into_new_writer(old_writer) {
                    Ok(writer) => writer,
                    Err(e) => {
                        failed_replace = Some(e);
                        ZipWriter::new(Cursor::new(Vec::new()))
                    }
                }
            });
            if let Some(e) = failed_replace {
                if allow_reopen_failure {
                    return Ok(false);
                }
                return Err(e.into());
            }
            if !writer.get_raw_comment().starts_with(&old_comment) {
                // A reader may pick an EOCD inside the comment (GHSA-wjr6-mhvj-cjvm).
                if allow_reopen_failure {
                    return Ok(false);
                }
                return Err(ZipError::InvalidArchive(
                    "Comment unexpectedly changed after reopening".into(),
                )
                .into());
            }
        }
        ReopenOption::ViaFinishIntoReadable => {
            let old_comment = writer.get_raw_comment().to_owned();
            writeln!(
                stringifier,
                "let mut writer = ZipWriter::new_append(writer.finish_into_readable()?.into_inner())?;"
            )?;
            let mut failed_replace = None;
            replace_with_or_abort(
                writer,
                |old_writer: ZipWriter<Cursor<Vec<u8>>>| match old_writer
                    .finish_into_readable()
                    .and_then(|archive| ZipWriter::new_append(archive.into_inner()))
                {
                    Ok(writer) => writer,
                    Err(e) => {
                        failed_replace = Some(e);
                        ZipWriter::new(Cursor::new(Vec::new()))
                    }
                },
            );
            if let Some(e) = failed_replace {
                if allow_reopen_failure {
                    return Ok(false);
                }
                return Err(e.into());
            }
            if !writer.get_raw_comment().starts_with(&old_comment) {
                // A reader may pick an EOCD inside the comment (GHSA-wjr6-mhvj-cjvm).
                if allow_reopen_failure {
                    return Ok(false);
                }
                return Err(ZipError::InvalidArchive(
                    "Comment unexpectedly changed after reopening".into(),
                )
                .into());
            }
        }
    }
    Ok(true)
}

/// Whether a comment contains an EOCD, ZIP64 EOCD or ZIP64 EOCD locator signature with enough
/// bytes after it for the fixed part of that record, so that a reader may pick it
/// (GHSA-wjr6-mhvj-cjvm).
fn contains_eocd_signature(comment: &[u8]) -> bool {
    let has = |magic: &[u8; 4], record_len: usize| {
        comment.len() >= record_len
            && comment[..=comment.len() - (record_len - 4)]
                .windows(4)
                .any(|w| w == magic)
    };
    has(b"PK\x05\x06", 22) || has(b"PK\x06\x06", 56) || has(b"PK\x06\x07", 20)
}

/// Returns Ok(true) if everything went okay, Ok(false) if an allowed reopen failure occurred, or
/// Err if any other failure occurred.
fn do_operation(
    writer: &mut ZipWriter<Cursor<Vec<u8>>>,
    operation: FileOperation<'_, '_>,
    abort: bool,
    flush_on_finish_file: bool,
    files_added: &mut usize,
    stringifier: &mut impl Write,
    comment_has_signature: &mut bool,
) -> Result<bool, Box<dyn core::error::Error>> {
    let mut pending = vec![OperationWork::Run {
        operation,
        abort,
        flush_on_finish_file,
        writer_index: 0,
    }];
    let mut sub_writers = Vec::new();
    let mut files_added_by_writer = vec![*files_added];
    // Per writer: whether its comment has held an EOCD signature, so that reopening its archive
    // may legitimately fail or change the comment (GHSA-wjr6-mhvj-cjvm). A merge only copies
    // entries, so the source's comment never reaches the parent.
    let mut signature_by_writer = vec![*comment_has_signature];

    while let Some(work) = pending.pop() {
        match work {
            OperationWork::Run {
                operation,
                abort,
                flush_on_finish_file,
                writer_index,
            } => {
                let writer = if writer_index == 0 {
                    &mut *writer
                } else {
                    &mut sub_writers[writer_index - 1]
                };
                writer.set_flush_on_finish_file(flush_on_finish_file);
                let FileOperation {
                    basic,
                    mut path,
                    reopen,
                } = operation;
                let copy = matches!(
                    &basic,
                    BasicFileOperation::DeepCopy(_) | BasicFileOperation::ShallowCopy(_)
                );

                match basic {
                    BasicFileOperation::ShallowCopy(base) | BasicFileOperation::DeepCopy(base) => {
                        let base_path = if copy {
                            base.get_copy_path()
                        } else {
                            base.get_path()
                        };
                        let Some(base_path) = base_path else {
                            continue;
                        };
                        deduplicate_paths(&mut path, &base_path)?;
                        pending.push(OperationWork::Finalize {
                            abort,
                            reopen,
                            writer_index,
                        });
                        pending.push(OperationWork::Copy {
                            base_path,
                            path,
                            deep: copy,
                            writer_index,
                        });
                        pending.push(OperationWork::Run {
                            operation: *base,
                            abort: false,
                            flush_on_finish_file,
                            writer_index,
                        });
                    }
                    BasicFileOperation::MergeWithOtherFile {
                        operations,
                        initial_junk,
                    } => {
                        if initial_junk.is_empty() {
                            writeln!(
                                stringifier,
                                "let sub_writer = {{\n\
                                 let mut writer = ZipWriter::new(Cursor::new(Vec::new()));"
                            )?;
                        } else {
                            writeln!(
                                stringifier,
                                "let sub_writer = {{\n\
                                      let mut initial_junk = Cursor::new(vec!{initial_junk:?});\n\
                                      initial_junk.seek(SeekFrom::End(0))?;\n\
                                      let mut writer = ZipWriter::new(initial_junk);",
                            )?;
                        }
                        let mut initial_junk = Cursor::new(initial_junk.into_vec());
                        initial_junk.seek(SeekFrom::End(0))?;
                        sub_writers.push(ZipWriter::new(initial_junk));
                        files_added_by_writer.push(0);
                        signature_by_writer.push(false);

                        pending.push(OperationWork::Finalize {
                            abort,
                            reopen,
                            writer_index,
                        });
                        pending.push(OperationWork::Merge {
                            parent_index: writer_index,
                        });
                        pending.extend(operations.into_vec().into_iter().rev().map(
                            |(operation, abort)| OperationWork::Run {
                                operation,
                                abort,
                                flush_on_finish_file: false,
                                writer_index: writer_index + 1,
                            },
                        ));
                    }
                    basic => {
                        pending.push(OperationWork::Finalize {
                            abort,
                            reopen,
                            writer_index,
                        });
                        let writer = if writer_index == 0 {
                            &mut *writer
                        } else {
                            &mut sub_writers[writer_index - 1]
                        };
                        match basic {
                            BasicFileOperation::WriteNormalFile { contents, options } => {
                                let mut options = options.validate_extra_fields(true);
                                let uncompressed_size =
                                    contents.iter().map(|chunk| chunk.len()).sum::<usize>();
                                if uncompressed_size >= u32::MAX as usize {
                                    options = options.large_file(true);
                                }
                                if options == FullFileOptions::default().validate_extra_fields(true)
                                {
                                    writeln!(
                                        stringifier,
                                        "writer.start_file_from_path({path:?}, \
                                         FullFileOptions::default().validate_extra_fields(true))?;"
                                    )?;
                                } else {
                                    writeln!(
                                        stringifier,
                                        "writer.start_file_from_path({path:?}, {options:?})?;"
                                    )?;
                                }
                                if !accept_expected(
                                    writer.start_file_from_path(&*path, options),
                                    is_expected_new_entry_error,
                                    stringifier,
                                )? {
                                    continue;
                                }
                                for chunk in contents.iter() {
                                    writeln!(stringifier, "writer.write_all(&{chunk:?})?;")?;
                                    writer.write_all(chunk)?;
                                }
                                files_added_by_writer[writer_index] += 1;
                            }
                            BasicFileOperation::WriteDirectory(options) => {
                                let options = options.validate_extra_fields(true);
                                writeln!(
                                    stringifier,
                                    "writer.add_directory_from_path(&{path:?}, {options:?})?;"
                                )?;
                                if !accept_expected(
                                    writer.add_directory_from_path(&*path, options),
                                    is_expected_new_entry_error,
                                    stringifier,
                                )? {
                                    continue;
                                }
                                files_added_by_writer[writer_index] += 1;
                            }
                            BasicFileOperation::WriteSymlinkWithTarget { target, options } => {
                                let options = options.validate_extra_fields(true);
                                writeln!(
                                    stringifier,
                                    "writer.add_symlink_from_path(&{path:?}, {target:?}, {options:?});"
                                )?;
                                if !accept_expected(
                                    writer.add_symlink_from_path(&*path, target, options),
                                    is_expected_new_entry_error,
                                    stringifier,
                                )? {
                                    continue;
                                }
                                files_added_by_writer[writer_index] += 1;
                            }
                            BasicFileOperation::SetArchiveComment(comment) => {
                                writeln!(stringifier, "writer.set_raw_comment({comment:?})?;")?;
                                signature_by_writer[writer_index] |=
                                    contains_eocd_signature(&comment);
                                writer.set_raw_comment(comment)?;
                            }
                            BasicFileOperation::ShallowCopy(_)
                            | BasicFileOperation::DeepCopy(_)
                            | BasicFileOperation::MergeWithOtherFile { .. } => unreachable!(),
                        }
                    }
                }
            }
            OperationWork::Copy {
                base_path,
                path,
                deep,
                writer_index,
            } => {
                let writer = if writer_index == 0 {
                    &mut *writer
                } else {
                    &mut sub_writers[writer_index - 1]
                };
                if deep {
                    writeln!(
                        stringifier,
                        "writer.deep_copy_file_from_path({base_path:?}, {path:?});"
                    )?;
                    if !accept_expected(
                        writer.deep_copy_file_from_path(&*base_path, path),
                        is_expected_copy_error,
                        stringifier,
                    )? {
                        continue;
                    }
                } else {
                    writeln!(
                        stringifier,
                        "writer.shallow_copy_file_from_path({base_path:?}, {path:?});"
                    )?;
                    if !accept_expected(
                        writer.shallow_copy_file_from_path(&*base_path, &*path),
                        is_expected_copy_error,
                        stringifier,
                    )? {
                        continue;
                    }
                }
                files_added_by_writer[writer_index] += 1;
            }
            OperationWork::Merge { parent_index } => {
                writeln!(
                    stringifier,
                    "writer\n}};\nwriter.merge_archive(sub_writer.finish_into_readable()?)?"
                )?;
                let other_writer = sub_writers.pop().expect("merge writer was pushed");
                let inner_files_added =
                    files_added_by_writer.pop().expect("merge count was pushed");
                let inner_signature = signature_by_writer.pop().expect("merge flag was pushed");
                let parent_writer = if parent_index == 0 {
                    &mut *writer
                } else {
                    &mut sub_writers[parent_index - 1]
                };
                // Both archives can contain the same (normalized) name.
                // Reading back a source whose comment holds a signature may fail (see above).
                let source = match other_writer.finish_into_readable() {
                    Ok(source) => source,
                    Err(_) if inner_signature => return Ok(false),
                    Err(e) => return Err(e.into()),
                };
                if accept_expected(
                    parent_writer.merge_archive(source),
                    is_expected_new_entry_error,
                    stringifier,
                )? {
                    files_added_by_writer[parent_index] += inner_files_added;
                }
            }
            OperationWork::Finalize {
                abort,
                reopen,
                writer_index,
            } => {
                let writer = if writer_index == 0 {
                    &mut *writer
                } else {
                    &mut sub_writers[writer_index - 1]
                };
                if !finalize_operation(
                    writer,
                    abort,
                    reopen,
                    &mut files_added_by_writer[writer_index],
                    stringifier,
                    signature_by_writer[writer_index],
                )? {
                    return Ok(false);
                }
            }
        }
    }

    *files_added = files_added_by_writer[0];
    *comment_has_signature = signature_by_writer[0];
    Ok(true)
}

impl FuzzTestCase<'_, '_> {
    fn execute<W: Write>(self, mut stringifier: impl ops::DerefMut<Target = W>) -> ZipResult<()> {
        // Indicates the starting position if we use read_zipfile_from_stream at the end.
        let junk_len = self.initial_junk.len();

        let mut initial_junk = Cursor::new(self.initial_junk.into_vec());
        initial_junk.seek(SeekFrom::End(0))?;
        let mut writer = ZipWriter::new(initial_junk);
        let mut files_added = 0;
        let mut final_reopen = false;
        if let Some((last_op, _)) = self.operations.last()
            && last_op.reopen != ReopenOption::ViaFinishIntoReadable
        {
            final_reopen = true;
        }
        let mut streamable = true;

        // If the comment is set, the archive is reopened and then a smaller comment is set, there
        // may be more leading junk than planned, so streaming reading may produce an error. But it
        // still shouldn't panic, and ZipArchive::new should still work.
        let mut comment_len = 0;
        let mut comment_len_at_reopen = 0;

        // If the comment contains an EOCD or EOCD64, opening the archive for read may return an error,
        // but still shouldn't panic.
        let mut comment_contains_signature = false;

        #[allow(unknown_lints)]
        #[allow(boxed_slice_into_iter)]
        for (operation, abort) in self.operations.into_vec().into_iter() {
            // `abort_file` can't truncate the inner writer, so an aborted file's bytes stay where a
            // local header is expected and `finalize` moves the footer past them; only the central
            // directory (`ZipArchive::new`) can be relied on afterwards.
            if streamable && (abort || !operation.is_streamable()) {
                streamable = false;
            }
            // An empty comment counts too: it's the shortest possible one after a reopen.
            if let BasicFileOperation::SetArchiveComment(ref comment) = operation.basic {
                comment_len = comment.len();
                if streamable && comment_len_at_reopen > comment_len {
                    streamable = false;
                }
            }
            // A copy's base can reopen the writer too, so look through copies.
            if operation.reopens() {
                comment_len_at_reopen = comment_len;
            }
            let completed = do_operation(
                &mut writer,
                operation,
                abort,
                self.flush_on_finish_file,
                &mut files_added,
                stringifier.deref_mut(),
                &mut comment_contains_signature,
            )
            .map_err(|e| ZipError::InvalidArchive(format!("Error during operation: {e}").into()))?;
            if !completed {
                return Ok(());
            }
        }
        let mut stream = if final_reopen {
            writeln!(
                stringifier,
                "let mut stream = writer.finish_into_readable()?;"
            )
            .map_err(|_| ZipError::InvalidArchive("".into()))?;
            writer.finish_into_readable()?.into_inner()
        } else {
            if !comment_contains_signature {
                writeln!(
                    stringifier,
                    "let mut stream = ZipArchive::new(writer.finish()?)?.into_inner();"
                )
                .map_err(|_| ZipError::InvalidArchive("".into()))?;
                ZipArchive::new(writer.finish()?)?.into_inner()
            } else {
                writeln!(stringifier, "let mut stream = writer.finish()?;")
                    .map_err(|_| ZipError::InvalidArchive("".into()))?;
                writer.finish()?
            }
        };
        writeln!(stringifier, "stream.seek(SeekFrom::Start({junk_len}))?;\n").unwrap();
        stream.seek(SeekFrom::Start(junk_len as u64))?;
        if streamable {
            writeln!(
                stringifier,
                "while read_zipfile_from_stream(&mut stream)?.is_some() {{}}\n"
            )
            .unwrap();
        } else {
            writeln!(
                stringifier,
                "while matches!(read_zipfile_from_stream(&mut stream), Ok(Some(_))) {{}}\n"
            )
            .unwrap();
        }
        loop {
            match read_zipfile_from_stream(&mut stream) {
                Ok(None) => break,
                Ok(Some(mut file)) => {
                    let _ = copy(&mut file, &mut sink())?;
                }
                Err(e) => {
                    if streamable {
                        return Err(e);
                    } else {
                        break;
                    }
                }
            }
        }
        stream.seek(SeekFrom::Start(junk_len as u64))?;
        // Reading back an archive whose comment contains an EOCD / EOCD64 signature may
        // legitimately fail (GHSA-wjr6-mhvj-cjvm: readers must not fall back past a trailing
        // abutting EOCD candidate), matching `ZipArchive::new` and `merge_archive` above.
        let mut iterable = match ZipIterable::try_new(stream, Config::default()) {
            Ok(iterable) => iterable.enforce_header_consistency(!comment_contains_signature),
            Err(_) if comment_contains_signature => return Ok(()),
            Err(e) => return Err(e),
        };
        let mut iterable_with_files = iterable
            .files_with_cloned_reader(ZipReadOptions::default().enforce_header_consistency(true))?;
        // https://github.com/zip-rs/zip2/issues/1337: This isn't an actual Iterator
        while let Some(file_result) = iterable_with_files.next() {
            // FIXME: Find conditions under which we can expect this to succeed (e.g. no encryption).
            if let Ok(mut file) = file_result {
                let _ = copy(&mut file, &mut sink())?;
            }
        }
        Ok(())
    }
}

/// Discards the Rust-source transcript of a test case. The transcript is only
/// needed to explain a failure, so on the hot path it is not built at all.
struct NullWriter;

impl Write for NullWriter {
    fn write_str(&mut self, _: &str) -> std::fmt::Result {
        Ok(())
    }
}

fn fuzz_one(data: &[u8]) {
    let u = Unstructured::new(data);
    if let Ok(it) = u.arbitrary_take_rest_iter::<FuzzTestCase>() {
        for (index, test_case) in it.flatten().enumerate() {
            if let Err(e) = test_case.execute(&mut NullWriter) {
                report_failure(data, index, e);
            }
        }
    }
}

/// Decoding is deterministic, so decode the failing test case again and rerun it
/// with a real transcript before panicking.
#[cold]
fn report_failure(data: &[u8], index: usize, error: ZipError) -> ! {
    let mut w = String::new();
    if let Some(test_case) = Unstructured::new(data)
        .arbitrary_take_rest_iter::<FuzzTestCase>()
        .ok()
        .and_then(|mut it| it.by_ref().flatten().nth(index))
    {
        let _ = test_case.execute(&mut w);
    }
    panic!("Test case failed:\n{w}\n{error}");
}

fn main() {
    // backtrace_on_stack_overflow is not enabled here: its signal handler also
    // intercepts the SIGABRT that afl::fuzz! raises on panic and loops. A real
    // stack overflow still aborts via Rust's own guard-page handler.
    #[cfg(fuzzing)]
    fuzz!(|data: &[u8]| fuzz_one(data));

    #[cfg(not(fuzzing))]
    {
        use std::io::Read;
        let mut v = Vec::new();
        std::io::stdin().read_to_end(&mut v).unwrap();
        fuzz_one(&v);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file_operation(
        basic: BasicFileOperation<'static, 'static>,
        path: impl Into<PathBuf>,
    ) -> FileOperation<'static, 'static> {
        FileOperation {
            basic,
            path: path.into(),
            reopen: ReopenOption::DoNotReopen,
        }
    }

    fn write_file(path: impl Into<PathBuf>) -> FileOperation<'static, 'static> {
        file_operation(
            BasicFileOperation::WriteNormalFile {
                contents: Vec::new().into_boxed_slice(),
                options: FullFileOptions::default(),
            },
            path,
        )
    }

    #[test]
    fn eocd_signature_comment_is_tracked_per_writer() {
        let mut comment = b"PK\x05\x06".to_vec();
        comment.extend_from_slice(&[0; 18]);
        assert!(contains_eocd_signature(&comment));
        assert!(!contains_eocd_signature(&comment[..21]));

        // A merged sub-writer's comment doesn't reach the parent archive.
        let set_comment = file_operation(
            BasicFileOperation::SetArchiveComment(comment.clone().into_boxed_slice()),
            "",
        );
        let merge = file_operation(
            BasicFileOperation::MergeWithOtherFile {
                initial_junk: Box::new([]),
                operations: vec![(set_comment, false)].into_boxed_slice(),
            },
            "",
        );
        let mut writer = ZipWriter::new(Cursor::new(Vec::new()));
        let mut signature = false;
        do_operation(
            &mut writer,
            merge,
            false,
            false,
            &mut 0,
            &mut String::new(),
            &mut signature,
        )
        .unwrap();
        assert!(!signature);

        let set_comment = file_operation(
            BasicFileOperation::SetArchiveComment(comment.into_boxed_slice()),
            "",
        );
        do_operation(
            &mut writer,
            set_comment,
            false,
            false,
            &mut 0,
            &mut String::new(),
            &mut signature,
        )
        .unwrap();
        assert!(signature);
    }

    #[test]
    fn deeply_nested_copy_operations_use_a_heap_work_stack() {
        let mut operation = write_file("base");
        for depth in 0..4096 {
            let basic = if depth % 2 == 0 {
                BasicFileOperation::ShallowCopy(Box::new(operation))
            } else {
                BasicFileOperation::DeepCopy(Box::new(operation))
            };
            operation = file_operation(basic, format!("copy-{depth}"));
        }

        assert!(operation.is_streamable());
        let mut writer = ZipWriter::new(Cursor::new(Vec::new()));
        let mut files_added = 0;
        do_operation(
            &mut writer,
            operation,
            false,
            false,
            &mut files_added,
            &mut String::new(),
            &mut false,
        )
        .unwrap();

        let archive = writer.finish_into_readable().unwrap();
        assert_eq!(archive.len(), 4097);
    }

    #[test]
    fn deeply_nested_merges_use_a_heap_work_stack() {
        let mut operation = write_file("base");
        for _ in 0..2048 {
            operation = file_operation(
                BasicFileOperation::MergeWithOtherFile {
                    initial_junk: Vec::new().into_boxed_slice(),
                    operations: vec![(operation, false)].into_boxed_slice(),
                },
                "merged",
            );
        }

        assert!(operation.is_streamable());
        let mut writer = ZipWriter::new(Cursor::new(Vec::new()));
        let mut files_added = 0;
        do_operation(
            &mut writer,
            operation,
            false,
            false,
            &mut files_added,
            &mut String::new(),
            &mut false,
        )
        .unwrap();

        let archive = writer.finish_into_readable().unwrap();
        assert_eq!(archive.len(), 1);
    }

    #[test]
    fn deep_copy_skips_operations_that_do_not_write_a_file() {
        let operation = file_operation(
            BasicFileOperation::DeepCopy(Box::new(file_operation(
                BasicFileOperation::WriteDirectory(FullFileOptions::default()),
                "",
            ))),
            "copy",
        );
        let mut writer = ZipWriter::new(Cursor::new(Vec::new()));
        let mut files_added = 0;
        do_operation(
            &mut writer,
            operation,
            false,
            false,
            &mut files_added,
            &mut String::new(),
            &mut false,
        )
        .unwrap();

        let archive = writer.finish_into_readable().unwrap();
        assert_eq!(archive.len(), 0);
    }

    #[test]
    fn shallow_copy_skips_operations_that_do_not_write_a_file() {
        let operation = file_operation(
            BasicFileOperation::ShallowCopy(Box::new(file_operation(
                BasicFileOperation::WriteDirectory(FullFileOptions::default()),
                "",
            ))),
            "copy",
        );
        let mut writer = ZipWriter::new(Cursor::new(Vec::new()));
        let mut files_added = 0;
        do_operation(
            &mut writer,
            operation,
            false,
            false,
            &mut files_added,
            &mut String::new(),
            &mut false,
        )
        .unwrap();

        let archive = writer.finish_into_readable().unwrap();
        assert_eq!(archive.len(), 0);
    }

    #[test]
    fn shrinking_central_extra_fields_mark_operation_non_streamable() {
        for (header_id, data, expected_streamable) in [
            (0x5455, &[0u8][..], true),
            (0x5455, &[1, 10, 0, 0, 0][..], true),
            (0x5455, &[47, 117, 255, 255][..], false),
            (0x5455, &[43, 117][..], false),
            (0x5455, &[2, 1, 2, 3, 4][..], false),
            (0x5455, &[3, 10, 0, 0, 0, 20, 0, 0, 0][..], false),
            (0xa11e, &[4, 0, 0, 0][..], false),
            (0xd935, &[4, 0, 0, 0][..], false),
        ] {
            let mut options = FullFileOptions::default()
                .compression_method(zip::CompressionMethod::Stored)
                .validate_extra_fields(true);
            options.add_extra_field(header_id, data, true).unwrap();
            let mut op = file_operation(
                BasicFileOperation::WriteNormalFile {
                    contents: vec![b"hello".to_vec().into_boxed_slice()].into_boxed_slice(),
                    options,
                },
                "a.txt",
            );
            op.reopen = ReopenOption::ViaFinishIntoReadable;
            assert_eq!(
                op.is_streamable(),
                expected_streamable,
                "header_id={header_id:#06x} data={data:?}"
            );

            let case = FuzzTestCase {
                initial_junk: Box::new([]),
                operations: vec![(op, false)].into_boxed_slice(),
                flush_on_finish_file: false,
            };
            case.execute(&mut String::new()).unwrap();
        }
    }

    #[test]
    fn path_clamping_respects_utf8_boundaries_and_entry_header_limits() {
        for (max_bytes, expected) in [(0, ""), (1, "a"), (2, "a"), (3, "a"), (4, "a"), (5, "a🦀")]
        {
            let mut s = String::from("a🦀b");
            truncate_to_char_boundary(&mut s, max_bytes);
            assert_eq!(s, expected);
        }

        let mut options = FullFileOptions::default()
            .compression_method(zip::CompressionMethod::Stored)
            .validate_extra_fields(true);
        options
            .add_extra_field(0x1234, vec![0xAA; 100], true)
            .unwrap();
        let file_op_basic = BasicFileOperation::WriteNormalFile {
            contents: Box::new([]),
            options,
        };
        let max_file_path_len = max_path_len_for(&file_op_basic).unwrap();
        let file_case = FuzzTestCase {
            initial_junk: Box::new([]),
            operations: vec![(
                file_operation(file_op_basic, "a".repeat(max_file_path_len)),
                false,
            )]
            .into_boxed_slice(),
            flush_on_finish_file: false,
        };
        file_case.execute(&mut String::new()).unwrap();

        let dir_op_basic = BasicFileOperation::WriteDirectory(
            FullFileOptions::default().compression_method(zip::CompressionMethod::Stored),
        );
        let max_dir_path_len = max_path_len_for(&dir_op_basic).unwrap();
        let dir_case = FuzzTestCase {
            initial_junk: Box::new([]),
            operations: vec![(
                file_operation(dir_op_basic, "b".repeat(max_dir_path_len)),
                false,
            )]
            .into_boxed_slice(),
            flush_on_finish_file: false,
        };
        dir_case.execute(&mut String::new()).unwrap();
    }

    #[test]
    fn zip_iterable_allows_error_when_comment_contains_abutting_eocd() {
        // Reproduces the fuzz_write_with_no_features crash (run 46165830876 / artifact 15273075375):
        // an archive comment containing a fake EOCD whose declared central directory points at a
        // real CDFH signature and abuts its own file offset (`cd_offset + cd_size == fake_eocd_pos`).
        // `ZipIterable::try_new` must reject it per GHSA-wjr6-mhvj-cjvm, so `fuzz_write` must
        // allow `ZipIterable::try_new` to return `Err` when `comment_contains_signature` is true.
        let mut probe_writer = ZipWriter::new(Cursor::new(Vec::new()));
        probe_writer
            .start_file(
                "a",
                FullFileOptions::default().compression_method(zip::CompressionMethod::Stored),
            )
            .unwrap();
        let probe_archive = probe_writer.finish_into_readable().unwrap();
        let cd_start = probe_archive.central_directory_start() as u32;
        let fake_eocd_pos = probe_archive.into_inner().into_inner().len() as u32;
        let abutting_cd_size = fake_eocd_pos - cd_start;

        let mut fake_eocd = Vec::with_capacity(22);
        fake_eocd.extend_from_slice(b"PK\x05\x06");
        fake_eocd.extend_from_slice(&0u16.to_le_bytes()); // disk number
        fake_eocd.extend_from_slice(&0u16.to_le_bytes()); // disk with CD
        fake_eocd.extend_from_slice(&u16::MAX.to_le_bytes()); // entries on disk (exceeds max_entries)
        fake_eocd.extend_from_slice(&u16::MAX.to_le_bytes()); // total entries
        fake_eocd.extend_from_slice(&abutting_cd_size.to_le_bytes()); // cd_size -> abuts fake_eocd_pos
        fake_eocd.extend_from_slice(&cd_start.to_le_bytes()); // cd_offset -> points to real CDFH
        fake_eocd.extend_from_slice(&0u16.to_le_bytes()); // trailing comment len = 0

        assert!(contains_eocd_signature(&fake_eocd));

        // Verify directly that `ZipIterable::try_new` rejects this abutting fake EOCD.
        let mut raw_writer = ZipWriter::new(Cursor::new(Vec::new()));
        raw_writer
            .start_file(
                "a",
                FullFileOptions::default().compression_method(zip::CompressionMethod::Stored),
            )
            .unwrap();
        raw_writer
            .set_raw_comment(fake_eocd.clone().into_boxed_slice())
            .unwrap();
        let bytes = raw_writer.finish().unwrap().into_inner();
        assert!(ZipIterable::try_new(Cursor::new(&bytes), Config::default()).is_err());

        // `FuzzTestCase::execute` must accept that rejection without panicking.
        // Use `Stored` so the test also passes under write-only `deflate-zopfli` builds.
        let stored_file = file_operation(
            BasicFileOperation::WriteNormalFile {
                contents: Vec::new().into_boxed_slice(),
                options: FullFileOptions::default()
                    .compression_method(zip::CompressionMethod::Stored),
            },
            "a",
        );
        let case = FuzzTestCase {
            initial_junk: Box::new([]),
            operations: vec![
                (stored_file, false),
                (
                    file_operation(
                        BasicFileOperation::SetArchiveComment(fake_eocd.into_boxed_slice()),
                        "",
                    ),
                    false,
                ),
            ]
            .into_boxed_slice(),
            flush_on_finish_file: false,
        };
        case.execute(&mut String::new()).unwrap();
    }
}
