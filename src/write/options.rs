//! Write Options

use crate::extra_fields::ExtendedTimestamp;
use core::fmt::Debug;
use core::marker::PhantomData;
use std::sync::Arc;

use crate::CompressionMethod;
use crate::datetime::DateTime;
use crate::extra_fields::CustomExtraField;
use crate::format::extra_fields::ExtraFieldId;
use crate::format::ffi;
use crate::format::system::System;
use crate::result::{ZipResult, invalid};
use crate::write::FileOptionExtension;
use crate::zipcrypto::ZipCryptoKeys;

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub(crate) enum EncryptWith<'k> {
    #[cfg(feature = "aes-crypto")]
    Aes {
        mode: crate::format::aes::AesMode,
        vendor_version: crate::format::aes::AesVendorVersion,
        // When the password is None, it means that we are reusing the previous encryption
        password: Option<&'k [u8]>,
        salt: Option<crate::aes::AesSalt>,
    },
    ZipCrypto(ZipCryptoKeys, PhantomData<&'k ()>),
}

#[cfg(feature = "_arbitrary")]
impl<'a> arbitrary::Arbitrary<'a> for EncryptWith<'a> {
    fn arbitrary(u: &mut arbitrary::Unstructured<'a>) -> arbitrary::Result<Self> {
        #[cfg(feature = "aes-crypto")]
        if bool::arbitrary(u)? {
            return Ok(EncryptWith::Aes {
                mode: crate::format::aes::AesMode::arbitrary(u)?,
                password: Some(u.arbitrary::<&[u8]>()?),
                vendor_version: crate::format::aes::AesVendorVersion::Ae2,
                salt: None, // We don't need to test with random salt. It's only for testing or reproducible zips
            });
        }

        Ok(EncryptWith::ZipCrypto(
            ZipCryptoKeys::arbitrary(u)?,
            PhantomData,
        ))
    }
}

/// Metadata for a file to be written
#[non_exhaustive]
#[derive(Clone, Debug, Copy, Eq, PartialEq)]
pub struct FileOptions<'k, 'n, T: sealed::FileOptionExtension> {
    pub(crate) compression_method: CompressionMethod,
    pub(crate) compression_level: Option<i64>,
    pub(crate) external_attributes: Option<u32>,
    pub(crate) last_modified_time: DateTime,
    pub(crate) permissions: Option<u32>,
    pub(crate) large_file: bool,
    pub(crate) encrypt_with: Option<EncryptWith<'k>>,
    pub(crate) extended_options: T,
    pub(crate) alignment: u16,
    pub(crate) alignment_header_id: u16,
    #[cfg(feature = "deflate-zopfli")]
    pub(super) zopfli_buffer_size: Option<usize>,
    pub(crate) system: Option<System>,
    pub(crate) name: Option<&'n [u8]>,
}
/// Simple File Options. Can be copied and good for simple writing zip files
pub type SimpleFileOptions = FileOptions<'static, 'static, ()>;

impl FileOptions<'static, 'static, ()> {
    pub(crate) const DEFAULT_FILE_PERMISSION: u32 = 0o644 | ffi::S_IFREG;
    pub(crate) const DEFAULT_DIR_PERMISSIONS: u32 = 0o755 | ffi::S_IFDIR; // rwxr-xr-x default for directories
    pub(crate) const DEFAULT_SYMLINK_PERMISSIONS: u32 = 0o777 | ffi::S_IFLNK;
}

pub(crate) mod sealed {
    use super::ExtendedFileOptions;
    use crate::extra_fields::CustomExtraField;
    use std::sync::Arc;

    pub trait Sealed {}
    /// File options Extensions
    #[doc(hidden)]
    pub trait FileOptionExtension: Default + Sealed {
        /// Extra Data
        fn extra_fields(&self) -> Option<&Arc<Vec<CustomExtraField>>>;
        /// File Comment
        fn file_comment(&self) -> Option<&str>;
        /// Take File Comment (moves ownership)
        fn take_file_comment(&mut self) -> Option<Box<str>>;
        /// Whether to check the extra fields with the reader's parser before writing
        fn validate_extra_fields(&self) -> bool {
            false
        }
    }
    impl Sealed for () {}
    impl FileOptionExtension for () {
        fn extra_fields(&self) -> Option<&Arc<Vec<CustomExtraField>>> {
            None
        }
        fn file_comment(&self) -> Option<&str> {
            None
        }
        fn take_file_comment(&mut self) -> Option<Box<str>> {
            None
        }
    }
    impl Sealed for ExtendedFileOptions {}

    impl FileOptionExtension for ExtendedFileOptions {
        fn extra_fields(&self) -> Option<&Arc<Vec<CustomExtraField>>> {
            Some(&self.extra_fields)
        }
        fn file_comment(&self) -> Option<&str> {
            self.file_comment.as_ref().map(Box::as_ref)
        }
        fn take_file_comment(&mut self) -> Option<Box<str>> {
            self.file_comment.take()
        }
        fn validate_extra_fields(&self) -> bool {
            self.validate_extra_fields
        }
    }
}

/// Adds Extra Data and Central Extra Data. It does not implement copy.
pub type FullFileOptions<'k, 'n> = FileOptions<'k, 'n, ExtendedFileOptions>;
/// The Extension for Extra Data and Central Extra Data
#[cfg_attr(feature = "_arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Clone, Default, Eq, PartialEq)]
pub struct ExtendedFileOptions {
    pub(crate) extra_fields: Arc<Vec<CustomExtraField>>,
    pub(crate) file_comment: Option<Box<str>>,
    pub(crate) validate_extra_fields: bool,
}

impl ExtendedFileOptions {
    /// Adds an extra data field, unless we detect that it's invalid.
    ///
    /// # Parameters
    ///
    /// * `header_id` – The 2‑byte identifier of the ZIP extra field to add.
    ///   This value determines the type/format of `data` and should either be
    ///   one of the standard ZIP extra field IDs defined by the ZIP
    ///   specification or an application‑specific (vendor) ID.
    /// * `data` – The raw payload for the extra field, without the leading
    ///   header ID or length; those are derived from `header_id` and
    ///   `data.len()` and written automatically.
    /// * `central_only` – Controls where the extra field is stored:
    ///   * When `true`, the field is appended only to the central directory
    ///     extra data (`central_extra_data`), and the corresponding local file
    ///     header is left unchanged.
    ///   * When `false`, the field is appended to the local file header extra
    ///     data (`extra_data`) and may also be reflected in the central
    ///     directory, depending on how the ZIP is written.
    ///
    /// The combined size of all extra data (local + central) must not exceed
    /// `u16::MAX`. If adding this field would exceed that limit or produce an
    /// invalid extra data structure, an error is returned and no data is
    /// added.
    #[deprecated = "use add_extra_field()"]
    pub fn add_extra_data<D: AsRef<[u8]>>(
        &mut self,
        header_id: u16,
        data: D,
        central_only: bool,
    ) -> ZipResult<()> {
        self.add_extra_field(header_id, data, central_only)
    }
    /// Whether the reader's own extra-field parser accepts this field in every header it will be
    /// written to (local and central, or central only).
    pub(crate) fn extra_field_parses(header_id: u16, data: &[u8], central_only: bool) -> bool {
        use crate::extra_fields::{ExtraField, UsedExtraField};
        use crate::format::blocks::{Pod, ZipLocalEntryBlock};
        use std::io::Cursor;

        if header_id == UsedExtraField::Zip64ExtendedInfo.as_u16() {
            return false;
        }
        let Ok(size) = u16::try_from(data.len()) else {
            return false;
        };
        let mut serialized = Vec::with_capacity(data.len() + 4);
        serialized.extend_from_slice(&header_id.to_le_bytes());
        serialized.extend_from_slice(&size.to_le_bytes());
        serialized.extend_from_slice(data);
        let block = ZipLocalEntryBlock::zeroed();
        if ExtraField::parse(&mut Cursor::new(&serialized), &block, false).is_err() {
            return false;
        }
        // Only extended timestamps interpret their payload differently in local and central headers.
        central_only
            || header_id != UsedExtraField::ExtendedTimestamp.as_u16()
            || ExtendedTimestamp::try_from_reader(&mut Cursor::new(data), size, true).is_ok()
    }

    /// Adds an extra field, unless we detect that it's invalid.
    ///
    /// # Parameters
    ///
    /// * `header_id` – The 2‑byte identifier of the ZIP extra field to add.
    ///   This value determines the type/format of `data` and should either be
    ///   one of the standard ZIP extra field IDs defined by the ZIP
    ///   specification or an application‑specific (vendor) ID.
    /// * `data` – The raw payload for the extra field, without the leading
    ///   header ID or length; those are derived from `header_id` and
    ///   `data.len()` and written automatically.
    /// * `central_only` – Controls where the extra field is stored:
    ///   * When `true`, the field is appended only to the central directory
    ///     extra data (`central_extra_data`), and the corresponding local file
    ///     header is left unchanged.
    ///   * When `false`, the field is appended to the local file header extra
    ///     data (`extra_data`) and may also be reflected in the central
    ///     directory, depending on how the ZIP is written.
    ///
    /// The combined size of all extra data (local + central) must not exceed
    /// `u16::MAX`; if adding this field would exceed that limit, an error is
    /// returned and no data is added.
    ///
    /// By default `data` is otherwise stored verbatim, even for a header ID
    /// that this crate's reader interprets (such as `0x7075`, Info-ZIP Unicode
    /// Path) and would reject when the archive is read back. Opt in to
    /// checking it with [`FileOptions::validate_extra_fields`].
    pub fn add_extra_field<D: AsRef<[u8]>>(
        &mut self,
        header_id: u16,
        data: D,
        central_only: bool,
    ) -> ZipResult<()> {
        let data = data.as_ref();
        let len = data
            .len()
            .checked_add(4)
            .ok_or_else(|| invalid!("Extra data field would be longer than allowed"))?;
        let extra_fields_len: usize = self
            .extra_fields
            .iter()
            .map(|x| x.full_size(true).max(x.full_size(false)))
            .sum();
        if extra_fields_len.saturating_add(len) > u16::MAX as usize {
            Err(invalid!("Extra data field would be longer than allowed"))
        } else if self.validate_extra_fields
            && !Self::extra_field_parses(header_id, data, central_only)
        {
            // Otherwise the archive is written, but `ZipArchive` (and `ZipWriter::new_append`)
            // reject it, e.g. an Info-ZIP Unicode Path field shorter than its 5-byte header.
            Err(invalid!(
                "Extra field {header_id:#06x} would not be readable: malformed data"
            ))
        } else {
            Arc::make_mut(&mut self.extra_fields).push(CustomExtraField::new(
                central_only,
                header_id,
                data.to_vec().into_boxed_slice(),
            ));
            Ok(())
        }
    }

    /// Encodes an Extended Timestamp (`0x5455`) extra-field payload into fixed stack buffers,
    /// returning `(local_buf, local_len, central_buf, central_len)`.
    #[inline]
    fn encode_extended_timestamp_payloads(
        modified: Option<u32>,
        accessed: Option<u32>,
        created: Option<u32>,
    ) -> ([u8; 13], usize, [u8; 5], usize) {
        let flags = u8::from(modified.is_some())
            | (u8::from(accessed.is_some()) << 1)
            | (u8::from(created.is_some()) << 2);

        let mut local = [0u8; 13];
        local[0] = flags;
        let mut local_len = 1usize;
        if let Some(m) = modified {
            local[local_len..local_len + 4].copy_from_slice(&m.to_le_bytes());
            local_len += 4;
        }
        if let Some(a) = accessed {
            local[local_len..local_len + 4].copy_from_slice(&a.to_le_bytes());
            local_len += 4;
        }
        if let Some(c) = created {
            local[local_len..local_len + 4].copy_from_slice(&c.to_le_bytes());
            local_len += 4;
        }

        let mut central = [0u8; 5];
        central[0] = flags;
        let central_len = if let Some(m) = modified {
            central[1..5].copy_from_slice(&m.to_le_bytes());
            5
        } else {
            1
        };

        (local, local_len, central, central_len)
    }

    /// Encodes an NTFS (`0x000A`) extra-field 32-byte payload on the stack.
    #[inline]
    fn encode_ntfs_payload(mtime: u64, atime: u64, ctime: u64) -> [u8; 32] {
        let mut buf = [0u8; 32];
        // bytes 0..4: reserved (0u32)
        buf[4..6].copy_from_slice(&0x0001u16.to_le_bytes()); // attribute tag: file times
        buf[6..8].copy_from_slice(&24u16.to_le_bytes()); // attribute size
        buf[8..16].copy_from_slice(&mtime.to_le_bytes());
        buf[16..24].copy_from_slice(&atime.to_le_bytes());
        buf[24..32].copy_from_slice(&ctime.to_le_bytes());
        buf
    }

    /// Adds an Extended Timestamp extra field (0x5455).
    ///
    /// If `modified` is provided, it will be written to both the local file header and central directory.
    /// `accessed` and `created` will only be stored in the local header.
    pub fn add_extended_timestamp(
        &mut self,
        modified: Option<u32>,
        accessed: Option<u32>,
        created: Option<u32>,
    ) -> ZipResult<()> {
        let (local_buf, local_len, central_buf, central_len) =
            Self::encode_extended_timestamp_payloads(modified, accessed, created);
        let local_payload = &local_buf[..local_len];
        let central_payload = &central_buf[..central_len];
        let header_id = crate::extra_fields::UsedExtraField::ExtendedTimestamp.as_u16();
        if local_payload == central_payload {
            self.add_extra_field(header_id, local_payload, false)
        } else {
            let extra_fields_len: usize = self
                .extra_fields
                .iter()
                .map(|x| x.full_size(true).max(x.full_size(false)))
                .sum();
            let field_len = 4 + local_len.max(central_len);
            if extra_fields_len.saturating_add(field_len) > u16::MAX as usize {
                return Err(invalid!("Extra data field would be longer than allowed"));
            }
            if self.validate_extra_fields
                && (!Self::extra_field_parses(header_id, local_payload, false)
                    || !Self::extra_field_parses(header_id, central_payload, true))
            {
                return Err(invalid!(
                    "Extra field {header_id:#06x} would not be readable: malformed data"
                ));
            }
            Arc::make_mut(&mut self.extra_fields).push(CustomExtraField::new_with_central_data(
                header_id,
                Box::from(local_payload),
                Box::from(central_payload),
            ));
            Ok(())
        }
    }

    /// Adds an NTFS extra field (0x000a) with Windows file times (100-nanosecond intervals since 1601-01-01).
    pub fn add_ntfs_times(&mut self, mtime: u64, atime: u64, ctime: u64) -> ZipResult<()> {
        let payload = Self::encode_ntfs_payload(mtime, atime, ctime);
        self.add_extra_field(
            crate::extra_fields::UsedExtraField::Ntfs.as_u16(),
            payload,
            false,
        )
    }

    #[cfg(feature = "nt-time")]
    /// Adds an NTFS extra field (0x000a) using [`nt_time::FileTime`] timestamps.
    pub fn add_ntfs_file_times(
        &mut self,
        mtime: nt_time::FileTime,
        atime: nt_time::FileTime,
        ctime: nt_time::FileTime,
    ) -> ZipResult<()> {
        self.add_ntfs_times(mtime.to_raw(), atime.to_raw(), ctime.to_raw())
    }

    /// Adds high-precision timestamp extra fields for the provided [`std::time::SystemTime`]
    /// values, replacing any previously added Extended Timestamp (`0x5455`) or NTFS (`0x000A`)
    /// extra fields atomically.
    ///
    /// * Writes an Extended Timestamp (`0x5455`) extra field if at least one provided
    ///   timestamp fits in unsigned 32-bit UNIX epoch seconds.
    /// * Writes an NTFS (`0x000A`) extra field (100-nanosecond precision) if at least one
    ///   provided timestamp converts to a non-zero Windows FILETIME, encoding omitted or
    ///   out-of-range fields as `0`.
    ///
    /// If validation or extra-field size limits fail, `self` is left unchanged.
    pub fn add_system_times(
        &mut self,
        modified: Option<std::time::SystemTime>,
        accessed: Option<std::time::SystemTime>,
        created: Option<std::time::SystemTime>,
    ) -> ZipResult<()> {
        use crate::extra_fields::{
            UsedExtraField, system_time_to_filetime, system_time_to_unix_u32,
        };

        const EXT_ID: u16 = UsedExtraField::ExtendedTimestamp.as_u16();
        const NTFS_ID: u16 = UsedExtraField::Ntfs.as_u16();

        let ext_mod = modified.and_then(system_time_to_unix_u32);
        let ext_acc = accessed.and_then(system_time_to_unix_u32);
        let ext_cre = created.and_then(system_time_to_unix_u32);
        let has_ext = ext_mod.is_some() || ext_acc.is_some() || ext_cre.is_some();

        let ntfs_mod = modified.and_then(system_time_to_filetime).unwrap_or(0);
        let ntfs_acc = accessed.and_then(system_time_to_filetime).unwrap_or(0);
        let ntfs_cre = created.and_then(system_time_to_filetime).unwrap_or(0);
        let has_ntfs = ntfs_mod != 0 || ntfs_acc != 0 || ntfs_cre != 0;

        let ext_encoded =
            has_ext.then(|| Self::encode_extended_timestamp_payloads(ext_mod, ext_acc, ext_cre));
        let ext_full_len = ext_encoded.map_or(0, |(_, l, _, c)| 4 + l.max(c));
        let ntfs_full_len = if has_ntfs { 4 + 32 } else { 0 };

        // Validate total extra-field length before mutating `self.extra_fields` so failures
        // remain strictly atomic without cloning the underlying `Arc<Vec<_>>`.
        let mut retained_len = 0usize;
        let mut has_existing_ts = false;
        for field in self.extra_fields.iter() {
            if field.header_id == EXT_ID || field.header_id == NTFS_ID {
                has_existing_ts = true;
            } else {
                retained_len =
                    retained_len.saturating_add(field.full_size(true).max(field.full_size(false)));
            }
        }
        let total_len = retained_len
            .saturating_add(ext_full_len)
            .saturating_add(ntfs_full_len);
        if total_len > u16::MAX as usize {
            return Err(invalid!("Extra data field would be longer than allowed"));
        }

        let new_count = usize::from(has_ext) + usize::from(has_ntfs);
        if new_count == 0 && !has_existing_ts {
            return Ok(());
        }

        let fields = Arc::make_mut(&mut self.extra_fields);
        if has_existing_ts {
            fields.retain(|field| field.header_id != EXT_ID && field.header_id != NTFS_ID);
        }
        fields.reserve(new_count);

        if let Some((local_buf, local_len, central_buf, central_len)) = ext_encoded {
            let local_payload = &local_buf[..local_len];
            let central_payload = &central_buf[..central_len];
            debug_assert!(
                Self::extra_field_parses(EXT_ID, local_payload, false)
                    && Self::extra_field_parses(EXT_ID, central_payload, true)
            );
            if local_payload == central_payload {
                fields.push(CustomExtraField::new(
                    false,
                    EXT_ID,
                    Box::from(local_payload),
                ));
            } else {
                fields.push(CustomExtraField::new_with_central_data(
                    EXT_ID,
                    Box::from(local_payload),
                    Box::from(central_payload),
                ));
            }
        }

        if has_ntfs {
            let payload = Self::encode_ntfs_payload(ntfs_mod, ntfs_acc, ntfs_cre);
            debug_assert!(Self::extra_field_parses(NTFS_ID, &payload, false));
            fields.push(CustomExtraField::new(false, NTFS_ID, Box::from(payload)));
        }

        Ok(())
    }
}

impl Debug for ExtendedFileOptions {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> Result<(), core::fmt::Error> {
        f.debug_struct("ExtendedFileOptions")
            .field("extra_fields", &self.extra_fields)
            .field("file_comment", &self.file_comment)
            .field("validate_extra_fields", &self.validate_extra_fields)
            .finish()
    }
}

#[cfg(feature = "_arbitrary")]
impl<'k, 'n, 'a: 'k + 'n> arbitrary::Arbitrary<'a> for FileOptions<'k, 'n, ExtendedFileOptions> {
    fn arbitrary(u: &mut arbitrary::Unstructured<'a>) -> arbitrary::Result<Self> {
        use crate::extra_fields::EXTRA_FIELD_MAPPING;
        use crate::extra_fields::UsedExtraField;
        use crate::format::blocks::ZipLocalEntryBlock;
        use crate::format::magic::Magic;

        let mut options = FullFileOptions {
            compression_method: CompressionMethod::arbitrary(u)?,
            compression_level: if bool::arbitrary(u)? {
                Some(u.int_in_range(0..=24)?)
            } else {
                None
            },
            last_modified_time: DateTime::arbitrary(u)?,
            permissions: Option::<u32>::arbitrary(u)?,
            large_file: bool::arbitrary(u)?,
            encrypt_with: Option::<EncryptWith<'_>>::arbitrary(u)?,
            alignment: u16::arbitrary(u)?,
            #[cfg(feature = "deflate-zopfli")]
            zopfli_buffer_size: None,
            ..Default::default()
        };
        #[cfg(feature = "deflate-zopfli")]
        if options.compression_method == CompressionMethod::Deflated && bool::arbitrary(u)? {
            options.zopfli_buffer_size =
                Some(if bool::arbitrary(u)? { 2 } else { 3 } << u.int_in_range(8..=20)?);
        }
        u.arbitrary_loop(Some(0), Some(10), |u| {
            let header_id = u.int_in_range(2..=u16::MAX)?;
            if UsedExtraField::try_from(header_id).is_err()
                && EXTRA_FIELD_MAPPING.contains(&header_id)
            {
                return Err(arbitrary::Error::IncorrectFormat);
            }
            let data = Box::<[u8]>::arbitrary(u)?;
            options
                .add_extra_field(header_id, data, bool::arbitrary(u)?)
                .map_err(|_| arbitrary::Error::IncorrectFormat)?;
            Ok(core::ops::ControlFlow::Continue(()))
        })?;
        let entry_len: usize = size_of::<Magic>()
            + size_of::<ZipLocalEntryBlock>()
            + options
                .extended_options
                .extra_fields
                .iter()
                .map(|x| x.full_size(true))
                .sum::<usize>();
        let Some(max_name_len) = (u16::MAX as usize).checked_sub(entry_len) else {
            return Err(arbitrary::Error::IncorrectFormat);
        };
        let len = u.arbitrary_len::<u8>()?.min(max_name_len);
        options.name = Some(u.bytes(len)?);
        Ok(options)
    }
}

impl<'k, 'n, T: sealed::FileOptionExtension> FileOptions<'k, 'n, T> {
    pub(crate) fn normalize(&mut self) {
        if !self.last_modified_time.is_valid() {
            self.last_modified_time = FileOptions::<T>::default().last_modified_time;
        }
        // The permissions set by the user
        if let Some(perms) = &mut self.permissions
            && (*perms & !0o777 == 0)
        {
            *perms |= ffi::S_IFREG;
        }
    }

    /// Set the raw name for the new file. The name need not be UTF-8.
    #[must_use]
    pub fn name<'name>(self, name: &'name [u8]) -> FileOptions<'k, 'name, T> {
        FileOptions {
            name: Some(name),
            ..self
        }
    }

    /// Indicates whether this file will be encrypted (whether with AES or `ZipCrypto`).
    pub const fn has_encryption(&self) -> bool {
        self.encrypt_with.is_some()
    }

    /// Set the compression method for the new file
    ///
    /// The default is `CompressionMethod::Deflated` if it is enabled. If not,
    /// `CompressionMethod::Bzip2` is the default if it is enabled. If neither `bzip2` nor `deflate`
    /// is enabled, [`CompressionMethod::Stored`] becomes the default and files are written uncompressed.
    #[must_use]
    pub const fn compression_method(mut self, method: CompressionMethod) -> Self {
        self.compression_method = method;
        self
    }

    /// Set the `system` field for the new file
    ///
    /// If not set, the `zip` crate will use the current system
    #[must_use]
    pub const fn system(mut self, system: System) -> Self {
        self.system = Some(system);
        self
    }

    /// Set the compression level for the new file
    ///
    /// `None` value specifies default compression level.
    ///
    /// Range of values depends on compression method:
    /// * `Deflated`: 10 - 264 for Zopfli, 1 - 9 for other encoders. Default is 24 if Zopfli is the
    ///   only encoder, or 6 otherwise.
    /// * `Bzip2`: 1 - 9. Default is 6
    /// * `Zstd`: -7 - 22, with zero being mapped to default level. Default is 3
    /// * others: only `None` is allowed
    #[must_use]
    pub const fn compression_level(mut self, level: Option<i64>) -> Self {
        self.compression_level = level;
        self
    }

    /// Set the last modified time
    ///
    /// The default is the current timestamp if the 'time' feature is enabled, and 1980-01-01
    /// otherwise
    #[must_use]
    pub const fn last_modified_time(mut self, mod_time: DateTime) -> Self {
        self.last_modified_time = mod_time;
        self
    }

    /// Set the permissions for the new file.
    ///
    /// The format is represented with unix-style permissions.
    /// The default is `0o644`, which represents `rw-r--r--` for files,
    /// and `0o755`, which represents `rwxr-xr-x` for directories.
    ///
    /// This method only preserves the file permissions bits (via a `& 0o777`) and discards
    /// higher file mode bits. So it cannot be used to denote an entry as a directory,
    /// symlink, or other special file type.
    #[must_use]
    pub const fn unix_permissions(mut self, mode: u32) -> Self {
        self.permissions = Some(mode & 0o777);
        self
    }

    /// Set the external attributes for the file.
    ///
    /// If you use both [`Self::unix_permissions`] and [`Self::external_attributes`], only external
    /// attributes are going to be used
    #[must_use]
    pub const fn external_attributes(mut self, external_perms: u32) -> Self {
        self.external_attributes = Some(external_perms);
        self
    }

    /// Set whether the new file's compressed and uncompressed size is less than 4 GiB.
    ///
    /// If set to `false` and the file exceeds the limit, an I/O error is thrown and the file is
    /// aborted. If set to `true`, readers will require ZIP64 support and if the file does not
    /// exceed the limit, 20 B are wasted. The default is `false`.
    #[must_use]
    pub const fn large_file(mut self, large: bool) -> Self {
        self.large_file = large;
        self
    }

    pub(crate) fn with_deprecated_encryption(self, password: &'k [u8]) -> FileOptions<'k, 'n, T> {
        FileOptions {
            encrypt_with: Some(EncryptWith::ZipCrypto(
                ZipCryptoKeys::derive(password),
                PhantomData,
            )),
            ..self
        }
    }

    /// Set the AES encryption parameters.
    /// The `salt` must be at least 8 bytes long for AES-128, and at least 16 bytes long for AES-256.
    /// This method is not recommended, since having a fixed salt is not secure.
    /// Consider using `with_aes_encryption` instead, which uses a random salt and is more secure.
    ///
    /// # Security Warning
    /// Reusing a fixed salt across multiple files (or cloning a [`FileOptions`] configured with a fixed salt)
    /// causes keystream reuse in AES-CTR mode, enabling two-time pad / crib-dragging attacks if plaintexts
    /// share common prefixes or predictable headers. Note that because ZIP archives compress each file
    /// independently without sharing a dictionary across entries, the pseudorandomness of compressed data
    /// cannot be relied upon to prevent keystream correlation attacks across multiple files.
    #[cfg(feature = "aes-crypto")]
    pub fn with_aes_encryption_and_salt(
        self,
        password: &'k [u8],
        salt: crate::aes::AesSalt,
    ) -> FileOptions<'k, 'n, T> {
        FileOptions {
            encrypt_with: Some(EncryptWith::Aes {
                mode: salt.mode(),
                password: Some(password),
                vendor_version: crate::format::aes::AesVendorVersion::Ae2,
                salt: Some(salt),
            }),
            ..self
        }
    }

    /// Set the AES encryption parameters.
    #[cfg(feature = "aes-crypto")]
    pub fn with_aes_encryption(
        self,
        mode: crate::AesMode,
        password: &'k str,
    ) -> FileOptions<'k, 'n, T> {
        self.with_aes_encryption_bytes(mode, password.as_bytes())
    }

    /// Set the AES encryption parameters.
    #[cfg(feature = "aes-crypto")]
    pub fn with_aes_encryption_bytes(
        self,
        mode: crate::AesMode,
        password: &'k [u8],
    ) -> FileOptions<'k, 'n, T> {
        FileOptions {
            encrypt_with: Some(EncryptWith::Aes {
                mode,
                password: Some(password),
                vendor_version: crate::format::aes::AesVendorVersion::Ae2,
                salt: None,
            }),
            ..self
        }
    }

    /// Sets the size of the buffer used to hold the next block that Zopfli will compress. The
    /// larger the buffer, the more effective the compression, but the more memory is required.
    /// A value of `None` indicates no buffer, which is recommended only when all non-empty writes
    /// are larger than about 32 KiB.
    #[must_use]
    #[cfg(feature = "deflate-zopfli")]
    pub const fn with_zopfli_buffer(mut self, size: Option<usize>) -> Self {
        self.zopfli_buffer_size = size;
        self
    }

    /// Returns the compression level currently set.
    pub const fn get_compression_level(&self) -> Option<i64> {
        self.compression_level
    }

    /// Sets the alignment to the given number of bytes using the default header ID (`0xa11e`).
    #[must_use]
    pub const fn with_alignment(mut self, alignment: u16) -> Self {
        self.alignment = alignment;
        self.alignment_header_id = ExtraFieldId::DataStreamAlignment.as_u16();
        self
    }

    /// Sets the alignment to the given number of bytes using Android's alignment extra field header ID (`0xd935`).
    #[must_use]
    pub const fn with_android_alignment(mut self, alignment: u16) -> Self {
        self.alignment = alignment;
        self.alignment_header_id = ExtraFieldId::AndroidZipAlignment.as_u16();
        self
    }

    /// Sets the alignment to the given number of bytes with a specified extra field header ID.
    #[must_use]
    pub const fn with_alignment_and_header_id(mut self, alignment: u16, header_id: u16) -> Self {
        self.alignment = alignment;
        self.alignment_header_id = header_id;
        self
    }

    /// Returns the alignment multiple.
    #[must_use]
    pub const fn alignment(&self) -> u16 {
        self.alignment
    }

    /// Returns the alignment extra field header ID.
    #[must_use]
    pub const fn alignment_header_id(&self) -> u16 {
        self.alignment_header_id
    }
}
impl FileOptions<'_, '_, ExtendedFileOptions> {
    /// Check every extra field with this crate's own extra-field parser, and
    /// return an error instead of writing a field that [`ZipArchive`] would
    /// reject (for example an Info-ZIP Unicode Path field `0x7075` shorter than
    /// its 5-byte version and CRC-32 header).
    ///
    /// Opt-in and off by default, so fields are written verbatim as before:
    /// the parser rejects some fields that other software may accept. This
    /// is likely to become the default in 10.0.0.
    ///
    /// When enabled, [`Self::add_extra_field`] rejects a malformed field
    /// immediately, and starting an entry (for example with
    /// [`ZipWriter::start_file`]) rejects any malformed field added before
    /// this was enabled.
    ///
    /// [`ZipArchive`]: crate::ZipArchive
    /// [`ZipWriter::start_file`]: crate::ZipWriter::start_file
    #[must_use]
    pub fn validate_extra_fields(mut self, validate: bool) -> Self {
        self.extended_options.validate_extra_fields = validate;
        self
    }

    /// Set the file comment.
    #[must_use]
    pub fn with_file_comment<S: Into<Box<str>>>(mut self, comment: S) -> Self {
        self.extended_options.file_comment = Some(comment.into());
        self
    }

    /// Adds an extra data field.
    #[deprecated = "use add_extra_field()"]
    pub fn add_extra_data<D: AsRef<[u8]>>(
        &mut self,
        header_id: u16,
        data: D,
        central_only: bool,
    ) -> ZipResult<()> {
        self.add_extra_field(header_id, data, central_only)
    }

    /// Adds an extra field; see [`ExtendedFileOptions::add_extra_field`] for
    /// what is checked.
    pub fn add_extra_field<D: AsRef<[u8]>>(
        &mut self,
        header_id: u16,
        data: D,
        central_only: bool,
    ) -> ZipResult<()> {
        self.extended_options
            .add_extra_field(header_id, data, central_only)
    }

    /// Removes the extra fields.
    #[must_use]
    #[deprecated = "use clear_extra_fields"]
    pub fn clear_extra_data(self) -> Self {
        self.clear_extra_fields()
    }

    /// Removes the extra fields.
    #[must_use]
    pub fn clear_extra_fields(mut self) -> Self {
        if !self.extended_options.extra_fields.is_empty() {
            self.extended_options.extra_fields = Arc::new(vec![]);
        }
        self
    }

    /// Returns the custom extra fields added to this entry's options.
    #[must_use]
    pub fn extra_fields(&self) -> &[CustomExtraField] {
        &self.extended_options.extra_fields
    }

    /// Adds an Extended Timestamp extra field (0x5455) to this entry's options.
    ///
    /// The timestamps are specified as UNIX epoch seconds. If `modified` is provided,
    /// it will be written to both the local file header and the central directory.
    /// `accessed` and `created` will only be stored in the local header.
    pub fn with_extended_timestamp(
        mut self,
        modified: Option<u32>,
        accessed: Option<u32>,
        created: Option<u32>,
    ) -> ZipResult<Self> {
        self.extended_options
            .add_extended_timestamp(modified, accessed, created)?;
        Ok(self)
    }

    /// Adds an NTFS extra field (0x000a) with Windows file times (100-nanosecond intervals since 1601-01-01).
    pub fn with_ntfs_times(mut self, mtime: u64, atime: u64, ctime: u64) -> ZipResult<Self> {
        self.extended_options.add_ntfs_times(mtime, atime, ctime)?;
        Ok(self)
    }

    #[cfg(feature = "nt-time")]
    /// Adds an NTFS extra field (0x000a) using [`nt_time::FileTime`] timestamps.
    pub fn with_ntfs_file_times(
        mut self,
        mtime: nt_time::FileTime,
        atime: nt_time::FileTime,
        ctime: nt_time::FileTime,
    ) -> ZipResult<Self> {
        self.extended_options
            .add_ntfs_file_times(mtime, atime, ctime)?;
        Ok(self)
    }

    /// Sets the entry's modification, access, and creation timestamps from [`std::time::SystemTime`].
    ///
    /// * Updates the MS-DOS [`last_modified_time`](Self::last_modified_time) field when `modified`
    ///   is `Some` and falls within the MS-DOS range (`1980-01-01` through `2107-12-31`).
    /// * Writes an Extended Timestamp (`0x5455`) extra field if at least one timestamp fits in
    ///   unsigned 32-bit UNIX epoch seconds.
    /// * Writes an NTFS (`0x000A`) extra field (100-nanosecond precision) if at least one
    ///   timestamp converts to a non-zero Windows FILETIME (encoding omitted fields as `0`).
    pub fn with_system_times(
        mut self,
        modified: Option<std::time::SystemTime>,
        accessed: Option<std::time::SystemTime>,
        created: Option<std::time::SystemTime>,
    ) -> ZipResult<Self> {
        self.extended_options
            .add_system_times(modified, accessed, created)?;
        if let Some(mod_time) = modified
            && let Ok(dos_dt) = DateTime::try_from(mod_time)
        {
            self.last_modified_time = dos_dt;
        }
        Ok(self)
    }

    /// Copies the modification, access, and creation timestamps from a filesystem
    /// [`std::fs::Metadata`] value into this entry's options via [`Self::with_system_times`].
    ///
    /// Only timestamps are copied; permissions and other file options are left unchanged.
    pub fn with_file_times_from_metadata(self, metadata: &std::fs::Metadata) -> ZipResult<Self> {
        self.with_system_times(
            metadata.modified().ok(),
            metadata.accessed().ok(),
            metadata.created().ok(),
        )
    }
}

impl<T: FileOptionExtension> FileOptions<'_, '_, T> {
    /// Returns the file comment if one is set.
    pub fn file_comment(&self) -> Option<&str> {
        self.extended_options.file_comment()
    }
}

impl FileOptions<'static, 'static, ()> {
    /// Constructs a const `FileOptions` object.
    ///
    /// Note: This value is different than the return value of [`FileOptions::default()`]:
    ///
    /// - The `last_modified_time` is [`DateTime::DEFAULT`]. This corresponds to 1980-01-01 00:00:00
    pub const DEFAULT: Self = Self {
        compression_method: CompressionMethod::DEFAULT,
        compression_level: None,
        last_modified_time: DateTime::DEFAULT,
        large_file: false,
        permissions: None,
        encrypt_with: None,
        extended_options: (),
        alignment: 1,
        alignment_header_id: ExtraFieldId::DataStreamAlignment.as_u16(),
        #[cfg(feature = "deflate-zopfli")]
        zopfli_buffer_size: Some(1 << 15),
        system: None,
        name: None,
        external_attributes: None,
    };
}

impl<'k, 'n> FileOptions<'k, 'n, ()> {
    /// Convert to `FullFileOptions`.
    #[must_use]
    pub fn into_full_options(self) -> FullFileOptions<'k, 'n> {
        FileOptions {
            compression_method: self.compression_method,
            compression_level: self.compression_level,
            last_modified_time: self.last_modified_time,
            permissions: self.permissions,
            large_file: self.large_file,
            encrypt_with: self.encrypt_with,
            extended_options: ExtendedFileOptions::default(),
            alignment: self.alignment,
            alignment_header_id: self.alignment_header_id,
            #[cfg(feature = "deflate-zopfli")]
            zopfli_buffer_size: self.zopfli_buffer_size,
            system: self.system,
            name: self.name,
            external_attributes: self.external_attributes,
        }
    }

    /// Converts to [`FullFileOptions`] and adds an Extended Timestamp extra field (0x5455).
    pub fn with_extended_timestamp(
        self,
        modified: Option<u32>,
        accessed: Option<u32>,
        created: Option<u32>,
    ) -> ZipResult<FullFileOptions<'k, 'n>> {
        self.into_full_options()
            .with_extended_timestamp(modified, accessed, created)
    }

    /// Converts to [`FullFileOptions`] and adds an NTFS extra field (0x000a).
    pub fn with_ntfs_times(
        self,
        mtime: u64,
        atime: u64,
        ctime: u64,
    ) -> ZipResult<FullFileOptions<'k, 'n>> {
        self.into_full_options()
            .with_ntfs_times(mtime, atime, ctime)
    }

    #[cfg(feature = "nt-time")]
    /// Converts to [`FullFileOptions`] and adds an NTFS extra field (0x000a) using [`nt_time::FileTime`].
    pub fn with_ntfs_file_times(
        self,
        mtime: nt_time::FileTime,
        atime: nt_time::FileTime,
        ctime: nt_time::FileTime,
    ) -> ZipResult<FullFileOptions<'k, 'n>> {
        self.into_full_options()
            .with_ntfs_file_times(mtime, atime, ctime)
    }

    /// Converts to [`FullFileOptions`] and sets modification, access, and creation timestamps
    /// from [`std::time::SystemTime`]. See [`FullFileOptions::with_system_times`].
    pub fn with_system_times(
        self,
        modified: Option<std::time::SystemTime>,
        accessed: Option<std::time::SystemTime>,
        created: Option<std::time::SystemTime>,
    ) -> ZipResult<FullFileOptions<'k, 'n>> {
        self.into_full_options()
            .with_system_times(modified, accessed, created)
    }

    /// Converts to [`FullFileOptions`] and copies modification, access, and creation timestamps
    /// from [`std::fs::Metadata`]. See [`FullFileOptions::with_file_times_from_metadata`].
    pub fn with_file_times_from_metadata(
        self,
        metadata: &std::fs::Metadata,
    ) -> ZipResult<FullFileOptions<'k, 'n>> {
        self.into_full_options()
            .with_file_times_from_metadata(metadata)
    }
}

impl<T: sealed::FileOptionExtension> Default for FileOptions<'_, '_, T> {
    /// Construct a new `FileOptions` object
    fn default() -> Self {
        Self {
            compression_method: CompressionMethod::default(),
            compression_level: None,
            last_modified_time: DateTime::default_for_write(),
            permissions: None,
            large_file: false,
            encrypt_with: None,
            extended_options: T::default(),
            alignment: 1,
            alignment_header_id: ExtraFieldId::DataStreamAlignment.as_u16(),
            #[cfg(feature = "deflate-zopfli")]
            zopfli_buffer_size: Some(1 << 15),
            system: None,
            name: None,
            external_attributes: None,
        }
    }
}
