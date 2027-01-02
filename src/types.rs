//! Types that specify what is contained in a ZIP.

use crate::datetime::DateTime;
use crate::extra_fields::{ExtraField, ExtraFields};
use crate::format::aes::{AesMode, AesVendorVersion};
use crate::format::blocks::ZipLocalEntryBlock;
use crate::format::data_descriptor::{
    Zip64DataDescriptorBlock, ZipDataDescriptor, ZipDataDescriptorBlock,
};
use crate::format::ffi;
use crate::format::flags::ZipFileFlags;
use crate::format::flags::ZipFlags;
use crate::format::functions::{
    get_flags, get_unix_mode, get_version_needed, is_dir, needs_language_encoding,
};
use crate::format::magic::Magic;
use crate::format::system::System;
use crate::format::{ZIP64_BYTES_THR, ZIP64_BYTES_THR_U32};
use crate::path::{enclosed_name, file_name_sanitized};
use crate::read::readers::{SeekableTake, ZipFileReader, make_crypto_reader, make_reader};
use crate::read::{HeaderConsistencyMetadata, HeaderDataDescriptorMetadata};
use crate::result::{ZipError, ZipResult, invalid};
use crate::write::FileOptionExtension;
use crate::write::FileOptions;
use crate::{CompressionMethod, ZipReadOptions};

use indexmap::IndexMap;
use std::borrow::Cow;
use std::ffi::OsStr;
use std::io::{Read, Seek, SeekFrom, Take};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

pub(crate) struct ZipRawValues {
    pub(crate) crc32: u32,
    pub(crate) compressed_size: u64,
    pub(crate) uncompressed_size: u64,
    /// The copied entry's own language encoding flag, for a copy that keeps the
    /// entry's name bytes as stored. `None` derives the flag from the name.
    pub(crate) language_encoding: Option<bool>,
    /// `Some` for a copy of an encrypted entry, which keeps its encrypted flag;
    /// `Some(true)` keeps its data descriptor flag too. For ZipCrypto that flag
    /// picks the password's check byte (the DOS time's high byte, not the CRC's),
    /// which sits encrypted in the copied bytes. `None` derives both from the options.
    pub(crate) encrypted_with_descriptor: Option<bool>,
    /// The copied entry's comment as stored, for a copy that keeps it: see
    /// `ZipFileData::file_comment_raw`. `None` writes the comment from the options.
    pub(crate) file_comment_raw: Option<Box<[u8]>>,
}

/// re-export
pub use crate::format::{DEFAULT_VERSION, MIN_VERSION};

/// Structure representing a ZIP file.
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub struct ZipFileData {
    /// Compatibility of the file attribute information
    pub system: System,
    /// Specification version
    pub version_made_by: u8,
    /// ZIP flags
    pub flags: ZipFileFlags,
    /// Compression method used to store the file (get the inner compression method if encryption is used)
    pub compression_method: CompressionMethod,
    /// Last modified time. This will only have a 2 second precision.
    pub last_modified_time: Option<DateTime>,
    /// CRC32 checksum
    pub crc32: u32,
    /// Size of the file in the ZIP
    pub compressed_size: u64,
    /// Size of the file when extracted
    pub uncompressed_size: u64,
    /// File comment
    pub file_comment: Box<str>,
    /// The file comment as stored, when its bytes differ from `file_comment`'s: a comment in a
    /// legacy code page, or one an Info-ZIP Unicode Comment extra field replaced.
    pub(crate) file_comment_raw: Option<Box<[u8]>>,
    /// Specifies where the local header of the file starts
    pub header_start: u64,
    /// Specifies where the central header of the file starts
    ///
    /// Note that when this is not known, it is set to 0
    pub central_header_start: u64,
    /// Specifies where the compressed data of the file starts
    pub data_start: OnceLock<u64>,
    /// External file attributes
    pub external_attributes: u32,
    /// Reserve local ZIP64 extra field
    pub large_file: bool,
    /// extra fields, see <https://libzip.org/specifications/extrafld.txt>
    pub extra_fields: ExtraFields,
    /// The file name as stored in the header, before applying a Unicode Path extra field.
    pub(crate) overridden_header_name: Option<Box<[u8]>>,
    pub(crate) header_language_encoding: bool,
    /// Whether this metadata was synthesized solely from a local file header without a central directory.
    pub(crate) is_local_only: bool,
}

impl ZipFileData {
    pub(crate) fn make_reader<'a, R: Read>(
        &self,
        limit_reader: Take<&'a mut R>,
        mut options: ZipReadOptions<'_>,
    ) -> ZipResult<ZipFileReader<'a, R>> {
        if options.ignore_encryption_flag {
            // Always use no password when we're ignoring the encryption flag.
            options.password = None;
        } else {
            // Require and use the password only if the file is encrypted.
            match (options.password, self.is_encrypted()) {
                (None, true) => {
                    return Err(ZipError::UnsupportedArchive(ZipError::PASSWORD_REQUIRED));
                }
                // Password supplied, but none needed! Discard.
                (Some(_), false) => options.password = None,
                _ => {}
            }
        }
        let compression_method = self.compression_method;
        let uncompressed_size = self.uncompressed_size;
        let crc32 = if options.ignore_crc {
            None
        } else {
            Some(self.crc32)
        };
        // The declared size bounds the output, unless it is not known (a streamed entry with
        // a data descriptor, see `read_zipfile_from_stream`).
        let size_limit = (!options.size_unknown).then_some(uncompressed_size);
        let crypto_reader = make_crypto_reader(self, limit_reader, options.password)?;
        let aes_vendor_version = self.aes_settings().map(|aes| aes.1);
        make_reader(
            compression_method,
            uncompressed_size,
            size_limit,
            crc32,
            aes_vendor_version,
            crypto_reader,
            #[cfg(feature = "legacy-zip")]
            self.flags.as_u16(),
        )
    }

    #[inline]
    pub(crate) fn name<'a>(&self, file_name_raw: &'a [u8]) -> ZipResult<Cow<'a, str>> {
        use crate::cp437::FromCp437;
        Ok(
            if let Ok(file_name_utf8) = std::str::from_utf8(file_name_raw) {
                file_name_utf8.into()
            } else {
                file_name_raw.from_cp437().map_err(std::io::Error::other)?
            },
        )
    }

    pub fn aes_settings(&self) -> Option<(AesMode, AesVendorVersion)> {
        #[cfg(feature = "aes-crypto")]
        {
            use crate::ExtraField;
            for one_extra in self.extra_fields.inner.as_ref() {
                if let ExtraField::AeXEncryption(aes) = one_extra {
                    return Some((aes.aes_mode, aes.aes_vendor_version));
                }
            }
            None
        }
        #[cfg(not(feature = "aes-crypto"))]
        {
            None
        }
    }

    /// Check if the encrypted flag is set
    #[inline]
    pub fn is_encrypted(&self) -> bool {
        self.flags.is_encrypted()
    }

    /// Check if the data descriptor flag is set
    #[inline]
    pub fn is_using_data_descriptor(&self) -> bool {
        self.flags.is_using_data_descriptor()
    }

    /// The file comment as stored.
    pub(crate) fn file_comment_raw(&self) -> &[u8] {
        self.file_comment_raw
            .as_deref()
            .unwrap_or(self.file_comment.as_bytes())
    }

    /// Get the starting offset of the data of the compressed file
    pub fn data_start(&self, reader: &mut (impl Read + Seek + ?Sized)) -> ZipResult<u64> {
        match self.data_start.get() {
            Some(data_start) => Ok(*data_start),
            None => {
                // Go to start of data.
                reader.seek(SeekFrom::Start(self.header_start))?;

                // Parse static-sized fields and check the magic value.
                let block = ZipLocalEntryBlock::parse(reader)?;

                // Each of these fields must be converted to u64 before adding, as the result may
                // easily overflow a u16.
                let variable_fields_len =
                    u64::from(block.file_name_length) + u64::from(block.extra_field_length);
                // Calculate the end of the local header from the fields we just parsed.
                let data_start = self
                    .header_start
                    .checked_add((size_of::<Magic>() + size_of::<ZipLocalEntryBlock>()) as u64)
                    .and_then(|v| v.checked_add(variable_fields_len))
                    .ok_or(ZipError::InvalidArchive(Cow::Borrowed(
                        "Local header end offset overflows u64",
                    )))?;

                // Set the value so we don't have to read it again.
                match self.data_start.set(data_start) {
                    Ok(()) => (),
                    // If the value was already set in the meantime, ensure it matches (this is probably
                    // unnecessary).
                    Err(existing_value) => {
                        debug_assert_eq!(existing_value, data_start);
                    }
                }

                Ok(data_start)
            }
        }
    }

    pub(crate) fn find_content<'a, R: Read + Seek + ?Sized>(
        &self,
        reader: &'a mut R,
    ) -> ZipResult<Take<&'a mut R>> {
        // TODO: use .get_or_try_init() once stabilized to provide a closure returning a Result!
        let data_start = self.data_start(reader)?;
        self.check_data_end(data_start)?;
        reader.seek(SeekFrom::Start(data_start))?;

        Ok(reader.take(self.compressed_size))
    }

    pub(crate) fn find_content_seek<'a, R: Read + Seek + ?Sized>(
        &self,
        reader: &'a mut R,
    ) -> ZipResult<SeekableTake<'a, R>> {
        // Parse local header
        let data_start = self.data_start(reader)?;
        self.check_data_end(data_start)?;
        reader.seek(SeekFrom::Start(data_start))?;

        // Explicit Ok and ? are needed to convert io::Error to ZipError
        Ok(SeekableTake::new(reader, self.compressed_size)?)
    }

    /// Checks that `data_start + compressed_size` fits in u64 (ZIP64 sizes can be any u64).
    fn check_data_end(&self, data_start: u64) -> ZipResult<u64> {
        data_start
            .checked_add(self.compressed_size)
            .ok_or(invalid!("File data end offset overflows u64"))
    }

    pub(crate) fn consistency_metadata<'a>(
        &'a self,
        name: &'a [u8],
        is_local: bool,
    ) -> HeaderConsistencyMetadata<&'a [u8]> {
        const AES_HEADER_ID: u16 =
            crate::format::extra_fields::ExtraFieldId::AeXEncryption.as_u16();
        let is_using_data_descriptor = self.is_using_data_descriptor();
        let mut upath: Option<&'a [u8]> = None;
        let mut upath_crc32: Option<u32> = None;
        let mut has_duplicate_upath = false;
        let mut seen_zip64 = false;
        let mut has_duplicate_zip64 = false;
        let mut seen_aes = false;
        let mut has_duplicate_aes = false;
        #[cfg(feature = "aes-crypto")]
        let mut aes = None;

        for field in self.extra_fields.inner.iter() {
            match field {
                ExtraField::UnicodePath(u) => {
                    if upath.is_some() {
                        has_duplicate_upath = true;
                    }
                    upath = Some(&*u.content);
                    upath_crc32 = Some(u.crc32);
                }
                ExtraField::Zip64ExtendedInformation(_) => {
                    if seen_zip64 {
                        has_duplicate_zip64 = true;
                    } else {
                        seen_zip64 = true;
                    }
                }
                #[cfg(feature = "aes-crypto")]
                ExtraField::AeXEncryption(aex) => {
                    if seen_aes {
                        has_duplicate_aes = true;
                    } else {
                        seen_aes = true;
                    }
                    aes = Some(*aex);
                }
                ExtraField::Custom(c) if c.header_id == AES_HEADER_ID => {
                    if seen_aes {
                        has_duplicate_aes = true;
                    } else {
                        seen_aes = true;
                    }
                }
                _ => {}
            }
        }
        // Only the flag bits that change how the data is decoded.
        let decoder_flags = if self.compression_method == CompressionMethod::IMPLODE {
            self.flags.as_u16()
                & (ZipFlags::CompressionSetting.as_u16() | ZipFlags::CompressionSetting2.as_u16())
        } else {
            0
        };
        HeaderConsistencyMetadata {
            name,
            overridden_header_name: self.overridden_header_name.as_deref(),
            is_directory: self.is_dir(name),
            has_language_encoding: self.header_language_encoding,
            upath,
            upath_crc32,
            has_duplicate_upath,
            has_duplicate_zip64,
            has_duplicate_aes,
            compression_method: self.compression_method.serialize_to_u16(),
            is_encrypted: self.is_encrypted(),
            is_using_data_descriptor,
            decoder_flags,
            last_modified_time: self.last_modified_time,
            data: HeaderDataDescriptorMetadata {
                crc32: self.crc32,
                compressed_size: self.compressed_size,
                uncompressed_size: self.uncompressed_size,
                is_pending_data_descriptor: is_local && is_using_data_descriptor,
            },
            #[cfg(feature = "aes-crypto")]
            aes,
        }
    }

    fn parse_local_header_metadata<R: Read + Seek + ?Sized>(
        &self,
        reader: &mut R,
    ) -> ZipResult<(Self, Vec<u8>)> {
        let current_pos = reader.stream_position()?;
        reader.seek(SeekFrom::Start(self.header_start))?;

        let block = match ZipLocalEntryBlock::parse(reader) {
            Ok(b) => b,
            Err(e) => {
                let _ = reader.seek(SeekFrom::Start(current_pos));
                return Err(e);
            }
        };

        let mut local_name = vec![0u8; block.file_name_length as usize];
        if let Err(e) = reader.read_exact(&mut local_name) {
            let _ = reader.seek(SeekFrom::Start(current_pos));
            return Err(e.into());
        }

        let mut local_extra = vec![0u8; block.extra_field_length as usize];
        if let Err(e) = reader.read_exact(&mut local_extra) {
            let _ = reader.seek(SeekFrom::Start(current_pos));
            return Err(e.into());
        }

        // Restore reader position
        reader.seek(SeekFrom::Start(current_pos))?;

        let variable_fields_len =
            u64::from(block.file_name_length) + u64::from(block.extra_field_length);
        let data_start = self
            .header_start
            .checked_add((size_of::<Magic>() + size_of::<ZipLocalEntryBlock>()) as u64)
            .and_then(|v| v.checked_add(variable_fields_len))
            .ok_or(ZipError::InvalidArchive(Cow::Borrowed(
                "Local header end offset overflows u64",
            )))?;
        let _ = self.data_start.set(data_start);

        let local_extra_fields = ExtraFields::parse(&local_extra, &block, true)?;
        let mut local_data = Self::from_local_block(block, local_extra_fields)?;
        local_data.apply_extra_fields(&mut local_name)?;

        Ok((local_data, local_name))
    }

    /// Validates self-consistency of the local file header without checking central directory fields.
    pub(crate) fn validate_local_header_consistency<R: Read + Seek + ?Sized>(
        &self,
        reader: &mut R,
    ) -> ZipResult<()> {
        let (local_data, local_name) = self.parse_local_header_metadata(reader)?;
        local_data
            .consistency_metadata(&local_name, true)
            .validate_self_consistency()
    }

    /// Validates that the local file header matches this central directory entry.
    pub(crate) fn validate_header_consistency<R: Read + Seek + ?Sized>(
        &self,
        reader: &mut R,
        expected_name: &[u8],
    ) -> ZipResult<()> {
        let (local_data, local_name) = self.parse_local_header_metadata(reader)?;

        let local_meta = local_data.consistency_metadata(&local_name, true);
        let central_meta = self.consistency_metadata(expected_name, false);

        local_meta.validate_matches(&central_meta)
    }

    /// Check if the file is a directory based on the file name.
    pub(crate) fn is_dir(&self, file_name: &[u8]) -> bool {
        is_dir(file_name)
    }

    pub(crate) fn is_non_dir_based_on_unix_mode(&self) -> bool {
        self.unix_mode()
            .is_some_and(|p| p & ffi::S_IFDIR != ffi::S_IFDIR)
    }

    /// Check if the file is a symbolic link.
    pub(crate) fn is_symlink(&self) -> bool {
        self.unix_mode()
            .is_some_and(|mode| mode & crate::format::ffi::S_IFLNK == crate::format::ffi::S_IFLNK)
    }

    pub(crate) fn file_name_sanitized(&self, file_name: &str) -> PathBuf {
        let no_null_filename = match file_name.find('\0') {
            Some(index) => &file_name[0..index],
            None => file_name,
        };

        file_name_sanitized(no_null_filename)
    }

    /// Simplify the file name by removing the prefix and parent directories and only return normal components
    pub(crate) fn simplified_components<'a>(&self, file_name: &'a str) -> Option<Vec<&'a OsStr>> {
        if file_name.contains('\0') {
            return None;
        }
        let input: &'a Path = Path::new(file_name);
        crate::path::simplified_components(input)
    }

    pub(crate) fn enclosed_name(&self, file_name: &str) -> Option<PathBuf> {
        if file_name.contains('\0') {
            return None;
        }
        let enclosed = enclosed_name(file_name)?;
        Some(enclosed)
    }

    /// Returns the extern compression - if AES is used, returns AES
    pub(crate) fn extern_compression(&self) -> u16 {
        #[cfg(feature = "aes-crypto")]
        {
            // without feature, aes_settings() returns None
            if self.aes_settings().is_some() {
                CompressionMethod::AES.serialize_to_u16()
            } else {
                self.compression_method.serialize_to_u16()
            }
        }
        #[cfg(not(feature = "aes-crypto"))]
        {
            self.compression_method.serialize_to_u16()
        }
    }

    /// Get unix mode for the file
    pub(crate) const fn unix_mode(&self) -> Option<u32> {
        get_unix_mode(self.system, self.external_attributes)
    }

    /// PKZIP version needed to open this file (from APPNOTE 4.4.3.2).
    pub fn version_needed(&self) -> u16 {
        get_version_needed(
            self.compression_method,
            self.aes_settings(),
            self.is_encrypted(),
            self.large_file,
            self.unix_mode(),
        )
    }

    pub(crate) fn initialize_local_block<T: FileOptionExtension>(
        file_name_raw: &[u8],
        options: &FileOptions<'_, '_, T>,
        raw_values: &ZipRawValues,
        header_start: u64,
        #[cfg_attr(not(feature = "aes-crypto"), allow(unused_mut))] mut extra_fields: Vec<
            ExtraField,
        >,
    ) -> ZipFileData {
        // Figure out the underlying compression_method and aes mode when using
        // AES encryption.
        // Preserve AES method for raw copies without needing a password
        let compression_method = options.compression_method;
        match options.encrypt_with {
            #[cfg(feature = "aes-crypto")]
            Some(crate::write::options::EncryptWith::Aes {
                mode,
                vendor_version,
                ..
            }) => {
                use crate::extra_fields::AexEncryption;
                // Write AES encryption extra data.
                // For raw copies of AES entries, write the correct AES extra data immediately
                extra_fields.push(ExtraField::AeXEncryption(AexEncryption::new(
                    vendor_version,
                    mode,
                    compression_method,
                )));
            }
            _ => {}
        }
        let permissions = options
            .permissions
            .unwrap_or(FileOptions::DEFAULT_FILE_PERMISSION);
        let system = if (permissions & ffi::S_IFLNK) == ffi::S_IFLNK {
            // DOS/FAT filesystems have no concept of symlinks
            // We force to System::Unix
            System::Unix
        } else if let Some(system_option) = options.system {
            // user provided
            system_option
        } else if cfg!(windows) {
            System::Dos
        } else {
            System::Unix
        };
        let external_attributes = if let Some(external_attr) = options.external_attributes {
            external_attr
        } else {
            let mut external_attributes = permissions << 16;
            if system == System::Dos {
                if is_dir(file_name_raw) {
                    // DOS directory bit
                    external_attributes |= 0x10;
                }
                if options
                    .permissions
                    .is_some_and(|permissions| permissions & 0o444 == 0)
                {
                    // DOS read-only bit
                    external_attributes |= 0x01;
                }
            }
            external_attributes
        };
        let mut flags = ZipFileFlags(0);
        if options.has_encryption() {
            // encrypt_with is AES or ZipCrypto
            flags |= ZipFlags::Encrypted.as_u16();
        }
        if std::str::from_utf8(file_name_raw).is_ok() && !file_name_raw.is_ascii() {
            flags |= ZipFlags::LanguageEncoding.as_u16();
        }
        let mut local_block = ZipFileData {
            system,
            version_made_by: DEFAULT_VERSION,
            flags,
            compression_method,
            last_modified_time: Some(options.last_modified_time),
            crc32: raw_values.crc32,
            compressed_size: raw_values.compressed_size,
            uncompressed_size: raw_values.uncompressed_size,
            file_comment: String::with_capacity(0).into_boxed_str(),
            file_comment_raw: None,
            header_start,
            data_start: OnceLock::new(),
            central_header_start: 0,
            external_attributes,
            large_file: options.large_file,
            extra_fields: ExtraFields {
                inner: extra_fields.into_boxed_slice(),
            },
            overridden_header_name: None,
            header_language_encoding: flags.matching(ZipFlags::LanguageEncoding),
            is_local_only: false,
        };
        local_block.version_made_by = local_block.version_needed() as u8;
        local_block
    }

    pub(crate) fn from_local_block(
        block: ZipLocalEntryBlock,
        extra_fields: ExtraFields,
    ) -> ZipResult<ZipFileData> {
        let ZipLocalEntryBlock {
            version_made_by,
            flags,
            compression_method,
            last_mod_time,
            last_mod_date,
            crc32,
            compressed_size,
            uncompressed_size,
            ..
        } = block;

        let compression_method = CompressionMethod::parse_from_u16(compression_method);
        let (version_made_by, system) = System::extract_bytes(version_made_by);
        let data = ZipFileData {
            system,
            version_made_by,
            flags: ZipFileFlags(flags),
            compression_method,
            last_modified_time: DateTime::try_from_msdos(last_mod_date, last_mod_time).ok(),
            crc32,
            compressed_size: compressed_size.into(),
            uncompressed_size: uncompressed_size.into(),
            file_comment: String::with_capacity(0).into_boxed_str(), // file comment is only available in the central directory
            file_comment_raw: None,
            // header_start and data start are not available, but also don't matter, since seeking is
            // not available.
            header_start: 0,
            data_start: OnceLock::new(),
            central_header_start: 0,
            // The external_attributes field is only available in the central directory.
            // We set this to zero, which should be valid as the docs state 'If input came
            // from standard input, this field is set to zero.'
            external_attributes: 0,
            large_file: false,
            extra_fields,
            overridden_header_name: None,
            header_language_encoding: ZipFlags::matching(flags, ZipFlags::LanguageEncoding),
            is_local_only: true,
        };
        Ok(data)
    }

    /// The general purpose flags to write for this entry under `file_name_raw`. The language
    /// encoding bit is as stored, except that a non-ASCII comment written as UTF-8 (one not kept
    /// as stored) sets it when the name bytes are valid UTF-8 too; written unflagged, a reader
    /// would decode it as CP437 and it would grow on every reopen.
    pub(crate) fn flags(&self, file_name_raw: &[u8]) -> u16 {
        let mut flags = self.flags;
        if self.file_comment_raw.is_none()
            && !self.file_comment.is_ascii()
            && core::str::from_utf8(file_name_raw).is_ok()
        {
            flags.set(ZipFlags::LanguageEncoding, true);
        }
        get_flags(flags)
    }

    /// Drops any Info-ZIP Unicode Path extra field that a reader would apply to `file_name_raw`
    /// (its CRC-32 matches) but that names something else. A copy under a new name keeps the
    /// source's extra fields, and such a field would otherwise rename the copy on read-back
    /// (APPNOTE 4.6.9), e.g. back to the source's name.
    pub(crate) fn drop_unicode_path_renaming(&mut self, file_name_raw: &[u8]) {
        const UNICODE_PATH: u16 = crate::format::extra_fields::ExtraFieldId::UnicodePath.as_u16();
        let crc = crc32fast::hash(file_name_raw);
        let mut inner = std::mem::take(&mut self.extra_fields.inner).into_vec();
        inner.retain(|field| match field {
            ExtraField::UnicodePath(unicode) => {
                unicode.crc32 != crc || *unicode.content == *file_name_raw
            }
            ExtraField::Custom(custom) if custom.header_id == UNICODE_PATH => {
                custom.data.len() < 5
                    || custom.data[1..5] != crc.to_le_bytes()
                    || custom.data[5..] == *file_name_raw
            }
            _ => true,
        });
        self.extra_fields.inner = inner.into_boxed_slice();
    }

    /// Sets the language encoding flag for this entry written under a new name, which writes its
    /// comment as UTF-8 too.
    pub(crate) fn set_language_encoding_for(&mut self, file_name_raw: &[u8]) {
        self.file_comment_raw = None;
        let on = needs_language_encoding(file_name_raw, &self.file_comment);
        self.flags.set(ZipFlags::LanguageEncoding, on);
    }

    pub(crate) fn clamp_size_field(&self, field: u64) -> Result<u32, std::io::Error> {
        if self.large_file {
            Ok(ZIP64_BYTES_THR_U32)
        } else {
            let size: u32 = field.try_into().map_err(|_| {
                std::io::Error::other(format!(
                    "File size {field} exceeds maximum size for non-ZIP64 files"
                ))
            })?;
            Ok(size.min(ZIP64_BYTES_THR_U32 - 1))
        }
    }

    pub(crate) fn write_data_descriptor<W: std::io::Write>(
        &self,
        writer: &mut W,
        auto_large_file: bool,
    ) -> Result<(), ZipError> {
        if self.large_file {
            self.zip64_data_descriptor_block().write(writer)?;
            return Ok(());
        }
        if self.compressed_size >= ZIP64_BYTES_THR || self.uncompressed_size >= ZIP64_BYTES_THR {
            if auto_large_file {
                self.zip64_data_descriptor_block().write(writer)?;
                return Ok(());
            }
            return Err(ZipError::Io(std::io::Error::other(
                "Large file option has not been set - use .large_file(true) in options",
            )));
        }
        self.data_descriptor_block().write(writer)?;
        Ok(())
    }

    /// Returns the on-disk size of the data descriptor that follows the compressed data,
    /// bounded by `max_end`, by peeking at `data_start + compressed_size` and matching against
    /// the expected layouts (with and without the optional leading signature).
    ///
    /// Per APPNOTE 4.3.9.3 the leading `PK\x07\x08` signature on a data descriptor is optional.
    /// Comparing the full block content (CRC-32 and sizes, not just the first four bytes)
    /// disambiguates both forms even when `crc32 == 0x08074b50`.
    pub(crate) fn data_descriptor_len<R: Read + Seek + ?Sized>(
        &self,
        reader: &mut R,
        data_start: u64,
        max_end: u64,
    ) -> ZipResult<usize> {
        const MIN_DESCRIPTOR_SIZE: u64 = (ZipDataDescriptorBlock::SIZE - size_of::<Magic>()) as u64;

        if !self.is_using_data_descriptor() {
            return Ok(0);
        }
        let desc_start = self.check_data_end(data_start)?;
        let available = max_end.saturating_sub(desc_start);
        if available < MIN_DESCRIPTOR_SIZE {
            return Ok(0);
        }

        fn peek_bytes<R: Read + Seek + ?Sized>(
            reader: &mut R,
            start: u64,
            dst: &mut [u8],
        ) -> std::io::Result<usize> {
            reader.seek(SeekFrom::Start(start))?;
            let mut filled = 0;
            while filled < dst.len() {
                match reader.read(&mut dst[filled..]) {
                    Ok(0) => break,
                    Ok(n) => filled += n,
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(e) => return Err(e),
                }
            }
            Ok(filled)
        }

        let to_read = available.min(Zip64DataDescriptorBlock::SIZE as u64) as usize;
        let mut buf = [0u8; Zip64DataDescriptorBlock::SIZE];
        let saved_pos = reader.stream_position()?;
        let read_res = peek_bytes(reader, desc_start, &mut buf[..to_read]);
        let seek_res = reader.seek(SeekFrom::Start(saved_pos));
        let n = match (read_res, seek_res) {
            (Ok(n), Ok(_)) => n,
            (Err(e), _) => return Err(e.into()),
            (Ok(_), Err(e)) => return Err(e.into()),
        };

        let is_zip64 = self.large_file
            || self.compressed_size >= ZIP64_BYTES_THR
            || self.uncompressed_size >= ZIP64_BYTES_THR
            || self
                .extra_fields
                .inner
                .iter()
                .any(|e| matches!(e, ExtraField::Zip64ExtendedInformation(_)));

        if is_zip64 {
            let mut expected64 = [0u8; Zip64DataDescriptorBlock::SIZE];
            expected64[0..4].copy_from_slice(&Zip64DataDescriptorBlock::MAGIC.to_le_bytes());
            expected64[4..8].copy_from_slice(&self.crc32.to_le_bytes());
            expected64[8..16].copy_from_slice(&self.compressed_size.to_le_bytes());
            expected64[16..24].copy_from_slice(&self.uncompressed_size.to_le_bytes());

            if n >= Zip64DataDescriptorBlock::SIZE
                && buf[..Zip64DataDescriptorBlock::SIZE] == expected64
            {
                return Ok(Zip64DataDescriptorBlock::SIZE);
            }
            let without_sig_len = Zip64DataDescriptorBlock::SIZE - size_of::<Magic>();
            if n >= without_sig_len && buf[..without_sig_len] == expected64[size_of::<Magic>()..] {
                return Ok(without_sig_len);
            }
        }

        if let (Ok(comp32), Ok(uncomp32)) = (
            u32::try_from(self.compressed_size),
            u32::try_from(self.uncompressed_size),
        ) {
            let mut expected32 = [0u8; ZipDataDescriptorBlock::SIZE];
            expected32[0..4].copy_from_slice(&ZipDataDescriptorBlock::MAGIC.to_le_bytes());
            expected32[4..8].copy_from_slice(&self.crc32.to_le_bytes());
            expected32[8..12].copy_from_slice(&comp32.to_le_bytes());
            expected32[12..16].copy_from_slice(&uncomp32.to_le_bytes());

            if n >= ZipDataDescriptorBlock::SIZE
                && buf[..ZipDataDescriptorBlock::SIZE] == expected32
            {
                return Ok(ZipDataDescriptorBlock::SIZE);
            }
            let without_sig_len = ZipDataDescriptorBlock::SIZE - size_of::<Magic>();
            if n >= without_sig_len && buf[..without_sig_len] == expected32[size_of::<Magic>()..] {
                return Ok(without_sig_len);
            }
        }

        // No matching descriptor found (e.g. a 0-byte directory entry with the DD flag set).
        Ok(0)
    }

    pub(crate) fn data_descriptor_block(&self) -> ZipDataDescriptorBlock {
        ZipDataDescriptorBlock {
            crc32: self.crc32,
            compressed_size: self.compressed_size as u32,
            uncompressed_size: self.uncompressed_size as u32,
        }
    }

    pub(crate) fn zip64_data_descriptor_block(&self) -> Zip64DataDescriptorBlock {
        Zip64DataDescriptorBlock {
            crc32: self.crc32,
            compressed_size: self.compressed_size,
            uncompressed_size: self.uncompressed_size,
        }
    }

    pub(crate) fn get_data_descriptor<R: Read + Seek>(
        &self,
        mut reader: &mut R,
    ) -> ZipResult<Option<ZipDataDescriptor>> {
        if !self.is_using_data_descriptor() {
            return Ok(None);
        }
        let current = reader.stream_position()?;
        match self.data_start(&mut reader) {
            Ok(data_start) => {
                let is_zip64 = self.compressed_size >= ZIP64_BYTES_THR
                    || self.uncompressed_size >= ZIP64_BYTES_THR
                    || self.extra_fields.inner.iter().any(|e| {
                        matches!(
                            e,
                            ExtraField::Zip64ExtendedInformation(zip64) if zip64.sizes.is_some()
                        )
                    });
                let desc_start = data_start.checked_add(self.compressed_size).ok_or(
                    ZipError::InvalidArchive(Cow::Borrowed("Data descriptor offset overflows u64")),
                )?;
                reader.seek(SeekFrom::Start(desc_start))?;
                let res = if is_zip64 {
                    let mut buff: [u8; 24] = [0; Zip64DataDescriptorBlock::SIZE];
                    if let Err(err) = reader.read_exact(&mut buff) {
                        Err(err)
                    } else {
                        Ok(ZipDataDescriptor::Zip64DataDescriptorBlock(
                            Zip64DataDescriptorBlock::parse(&buff)
                                .map_err(|s| ZipError::InvalidArchive(Cow::Borrowed(s)))?,
                        ))
                    }
                } else {
                    let mut buff: [u8; 16] = [0; ZipDataDescriptorBlock::SIZE];
                    if let Err(err) = reader.read_exact(&mut buff) {
                        Err(err)
                    } else {
                        Ok(ZipDataDescriptor::ZipDataDescriptorBlock(
                            ZipDataDescriptorBlock::parse(&buff)
                                .map_err(|s| ZipError::InvalidArchive(Cow::Borrowed(s)))?,
                        ))
                    }
                };
                match res {
                    Ok(data_desc) => {
                        reader.seek(SeekFrom::Start(current))?;
                        Ok(Some(data_desc))
                    }
                    Err(err) => {
                        reader.seek(SeekFrom::Start(current))?;
                        Err(err.into())
                    }
                }
            }
            Err(_err) => Ok(None),
        }
    }
}

pub(crate) type FilesByNameMap = IndexMap<Box<[u8]>, ZipFileData>;

#[cfg(test)]
mod tests {
    #[test]
    fn sanitize() {
        use super::{CompressionMethod, System, ZipFileData};
        use std::{path::PathBuf, sync::OnceLock};

        let file_name = "/path/../../../../etc/./passwd\0/etc/shadow".to_string();
        let data = ZipFileData {
            system: System::Dos,
            compression_method: CompressionMethod::Stored,
            file_comment: String::with_capacity(0).into_boxed_str(),
            header_start: 0,
            data_start: OnceLock::new(),
            large_file: false,
            ..ZipFileData::default()
        };
        assert_eq!(
            data.file_name_sanitized(&file_name),
            PathBuf::from("path/etc/passwd")
        );
    }

    #[test]
    fn consistency_metadata_flags_duplicate_aes_extra_fields() {
        use super::{ExtraField, ExtraFields, ZipFileData};
        use crate::extra_fields::CustomExtraField;

        let custom_aes = ExtraField::Custom(CustomExtraField::new(
            false,
            0x9901,
            Box::new([2, 0, b'A', b'E', 3, 0, 0]),
        ));
        let clean = ZipFileData::default();
        let dup_custom = ZipFileData {
            extra_fields: ExtraFields {
                inner: Box::new([custom_aes.clone(), custom_aes]),
            },
            ..ZipFileData::default()
        };
        let clean_meta = clean.consistency_metadata(b"a.txt", false);
        let dup_meta = dup_custom.consistency_metadata(b"a.txt", true);
        assert!(dup_meta.has_duplicate_aes);
        assert!(dup_meta.validate_identity_matches(&clean_meta).is_err());

        #[cfg(feature = "aes-crypto")]
        {
            use crate::CompressionMethod;
            use crate::extra_fields::AexEncryption;
            use crate::format::aes::{AesMode, AesVendorVersion};

            let aex = ExtraField::AeXEncryption(AexEncryption::new(
                AesVendorVersion::Ae2,
                AesMode::Aes256,
                CompressionMethod::Stored,
            ));
            let dup_aex = ZipFileData {
                extra_fields: ExtraFields {
                    inner: Box::new([aex.clone(), aex]),
                },
                ..ZipFileData::default()
            };
            let dup_aex_meta = dup_aex.consistency_metadata(b"a.txt", true);
            assert!(dup_aex_meta.has_duplicate_aes);
            assert!(dup_aex_meta.validate_identity_matches(&clean_meta).is_err());
        }
    }
}
