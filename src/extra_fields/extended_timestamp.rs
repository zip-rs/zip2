//! Extended Timestamp extra field
//! Defined in <https://libzip.org/specifications/extrafld.txt>

use crate::extra_fields::UsedExtraField;
use crate::result::invalid;
use crate::result::{ZipError, ZipResult};
use crate::unstable::LittleEndianReadExt;
use core::mem;
use std::io::{Read, Write};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Converts a [`SystemTime`] to unsigned 32-bit UNIX epoch seconds for [`ExtendedTimestamp`],
/// returning `None` if before `1970-01-01 00:00:00 UTC` or after `u32::MAX`.
pub(crate) fn system_time_to_unix_u32(time: SystemTime) -> Option<u32> {
    let secs = time.duration_since(UNIX_EPOCH).ok()?.as_secs();
    u32::try_from(secs).ok()
}

/// `ExtendedTimestamp` Flags
#[rustfmt::skip]
#[repr(u8)]
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
enum ExtendedTimestampFlags {
    /// modification time is present
    Modified = 0b0000_0001_u8,
    /// access time is present
    Accessed = 0b0000_0010_u8,
    /// creation time is present
    Created  = 0b0000_0100_u8,
    // others bytes reversed
}

impl ExtendedTimestampFlags {
    #[inline(always)]
    fn matching(flags: u8, matching_flag: Self) -> bool {
        flags & u8::from(matching_flag) != 0
    }
}

impl From<ExtendedTimestampFlags> for u8 {
    fn from(extended_timestamp: ExtendedTimestampFlags) -> u8 {
        extended_timestamp as u8
    }
}

/// Extended timestamp, as described in <https://libzip.org/specifications/extrafld.txt>
#[derive(Debug, Clone, PartialEq)]
pub struct ExtendedTimestamp {
    // Central-directory flags describe the local header, including local-only timestamps.
    flags: u8,
    modified: Option<u32>,
    accessed: Option<u32>,
    created: Option<u32>,
}

impl ExtendedTimestamp {
    const MAX_LENGTH: u16 = (mem::size_of::<u8>()
        + mem::size_of::<u32>()
        + mem::size_of::<u32>()
        + mem::size_of::<u32>()) as u16;

    const fn local_flags(&self) -> u8 {
        (self.modified.is_some() as u8 * ExtendedTimestampFlags::Modified as u8)
            | (self.accessed.is_some() as u8 * ExtendedTimestampFlags::Accessed as u8)
            | (self.created.is_some() as u8 * ExtendedTimestampFlags::Created as u8)
    }

    pub(crate) fn update_local_header_flags(&mut self) {
        self.flags = self.local_flags();
    }

    /// creates an extended timestamp struct by reading the required bytes from the reader.
    ///
    /// This method assumes that the length has already been read, therefore
    /// it must be passed as an argument
    ///
    /// # Errors
    ///
    /// Fails if the len is empty or a read fails
    ///
    pub fn try_from_reader<R: Read>(
        reader: &mut R,
        len: u16,
        is_local_header: bool,
    ) -> ZipResult<Self> {
        if len == 0 {
            return Err(invalid!("Extended timestamp field is empty"));
        }
        let mut flags = [0u8];
        reader.read_exact(&mut flags)?;
        let bytes_to_read = (len as usize)
            .checked_sub(flags.len())
            .ok_or_else(|| invalid!("Extended timestamp field too short for flags"))?;

        if is_local_header {
            let flags = flags[0];
            return Self::parse_local_header(reader, len, flags, bytes_to_read);
        }
        // the flags field refer to the local header
        Self::parse_central_header(reader, flags[0], bytes_to_read)
    }

    /// parse the local header
    fn parse_local_header<R: Read>(
        reader: &mut R,
        len: u16,
        flags: u8,
        mut bytes_to_read: usize,
    ) -> ZipResult<Self> {
        // the `flags` field refers to the local headers and might not correspond
        // to the len field. If the length field is 1+4, we assume that only
        // the modification time has been set

        // > Those times that are present will appear in the order indicated, but
        // > any combination of times may be omitted.  (Creation time may be
        // > present without access time, for example.)  TSize should equal
        // > (1 + 4*(number of set bits in Flags)), as the block is currently
        // > defined.
        if len != 5 && u32::from(len) != 1 + 4 * flags.count_ones() {
            return Err(ZipError::Io(std::io::Error::other(format!(
                "flags and len don't match in extended timestamp field len={len} flags={flags:08b}"
            ))));
        }

        let modified =
            if (ExtendedTimestampFlags::matching(flags, ExtendedTimestampFlags::Modified)
                && bytes_to_read >= mem::size_of::<u32>())
                || len == Self::MAX_LENGTH
            {
                bytes_to_read = bytes_to_read.checked_sub(mem::size_of::<u32>()).ok_or_else(||
                    invalid!(
                        "Extended timestamp field too short for mod_time len={} flags={flags:08b}",
                        len
                    ),
                )?;
                Some(reader.read_u32_le()?)
            } else {
                None
            };

        let accessed =
            if (ExtendedTimestampFlags::matching(flags, ExtendedTimestampFlags::Accessed)
                && bytes_to_read >= mem::size_of::<u32>())
                || len == Self::MAX_LENGTH
            {
                bytes_to_read = bytes_to_read.checked_sub(mem::size_of::<u32>()).ok_or_else(||
                    invalid!(
                        "Extended timestamp field too short for ac_time len={} flags={flags:08b}",
                        len
                    ),
                )?;
                Some(reader.read_u32_le()?)
            } else {
                None
            };

        let created =
            if (ExtendedTimestampFlags::matching(flags, ExtendedTimestampFlags::Created)
                && bytes_to_read >= mem::size_of::<u32>())
                || len == Self::MAX_LENGTH
            {
                bytes_to_read = bytes_to_read
                .checked_sub(mem::size_of::<u32>())
                .ok_or_else(|| invalid!(
                    "Extended timestamp field too short for cr_time len={} flags={flags:08b}",
                    len
                ))?;
                Some(reader.read_u32_le()?)
            } else {
                None
            };

        if bytes_to_read > 0 {
            // ignore undocumented bytes
            let n = std::io::copy(&mut reader.take(bytes_to_read as u64), &mut std::io::sink())?;

            if n != bytes_to_read as u64 {
                return Err(invalid!(
                    "unexpected EOF in local header of Extended Timestamp extra field"
                ));
            }
        }

        Ok(Self {
            flags,
            modified,
            accessed,
            created,
        })
    }

    /// parse the central header
    fn parse_central_header<R: Read>(
        reader: &mut R,
        flags: u8,
        mut bytes_to_read: usize,
    ) -> ZipResult<Self> {
        let modified = if bytes_to_read >= mem::size_of::<u32>() {
            bytes_to_read -= mem::size_of::<u32>();
            Some(reader.read_u32_le()?)
        } else {
            None
        };
        if bytes_to_read > 0 {
            // ignore undocumented bytes
            let n = std::io::copy(&mut reader.take(bytes_to_read as u64), &mut std::io::sink())?;

            if n != bytes_to_read as u64 {
                return Err(invalid!(
                    "unexpected EOF in central header of Extended Timestamp extra field"
                ));
            }
        }
        Ok(Self {
            flags,
            modified,
            accessed: None,
            created: None,
        })
    }

    /// returns the last modification timestamp, if defined, as UNIX epoch seconds
    #[must_use]
    pub fn mod_time(&self) -> Option<u32> {
        self.modified
    }

    /// returns the last access timestamp, if defined, as UNIX epoch seconds
    #[must_use]
    pub fn ac_time(&self) -> Option<u32> {
        self.accessed
    }

    /// returns the creation timestamp, if defined, as UNIX epoch seconds
    #[must_use]
    pub fn cr_time(&self) -> Option<u32> {
        self.created
    }

    /// Returns `true` if the flags byte indicates local-header-only access or creation
    /// timestamps that are omitted from the central directory representation.
    #[inline]
    pub(crate) const fn has_local_only_timestamps(&self) -> bool {
        (self.flags
            & (ExtendedTimestampFlags::Accessed as u8 | ExtendedTimestampFlags::Created as u8))
            != 0
    }

    /// Returns the last modification timestamp as a [`SystemTime`], if defined and
    /// representable on the current platform.
    #[must_use]
    pub fn modified_system_time(&self) -> Option<SystemTime> {
        self.modified
            .and_then(|ts| UNIX_EPOCH.checked_add(Duration::from_secs(u64::from(ts))))
    }

    /// Returns the last access timestamp as a [`SystemTime`], if defined and
    /// representable on the current platform.
    #[must_use]
    pub fn accessed_system_time(&self) -> Option<SystemTime> {
        self.accessed
            .and_then(|ts| UNIX_EPOCH.checked_add(Duration::from_secs(u64::from(ts))))
    }

    /// Returns the creation timestamp as a [`SystemTime`], if defined and
    /// representable on the current platform.
    #[must_use]
    pub fn created_system_time(&self) -> Option<SystemTime> {
        self.created
            .and_then(|ts| UNIX_EPOCH.checked_add(Duration::from_secs(u64::from(ts))))
    }

    /// Creates a new `ExtendedTimestamp` extra field with optional modification, access,
    /// and creation timestamps (in UNIX epoch seconds).
    #[must_use]
    pub const fn new(modified: Option<u32>, accessed: Option<u32>, created: Option<u32>) -> Self {
        let mut new_self = Self {
            flags: 0,
            modified,
            accessed,
            created,
        };
        new_self.flags = new_self.local_flags();
        new_self
    }

    /// Creates a new `ExtendedTimestamp` extra field with only the modification timestamp set.
    #[must_use]
    pub const fn from_mod_time(modified: u32) -> Self {
        Self::new(Some(modified), None, None)
    }

    /// Number of timestamps the serialized field contains.
    ///
    /// The central header only stores the modification time, so the access and
    /// creation times are left out there.
    fn time_count(&self, is_local_header: bool) -> usize {
        let mut count = usize::from(self.modified.is_some());
        if is_local_header {
            count += usize::from(self.accessed.is_some());
            count += usize::from(self.created.is_some());
        }
        count
    }

    /// Size of the serialized extra field, including its 4-byte extra field
    /// header (tag and data size).
    pub(crate) fn full_size(&self, is_local_header: bool) -> usize {
        mem::size_of::<u16>() // magic
            + mem::size_of::<u16>() // length
            + self.size(is_local_header)
    }

    /// Size of the serialized extra field
    pub(crate) fn size(&self, is_local_header: bool) -> usize {
        mem::size_of::<u8>() + mem::size_of::<u32>() * self.time_count(is_local_header)
    }

    /// Serializes the extra field, including its tag and data size.
    ///
    /// This keeps the timestamps of a copied entry, whose local header would
    /// otherwise only carry the rounded, local-time DOS date-time.
    pub(crate) fn write<W: Write>(&self, write: &mut W, is_local_header: bool) -> ZipResult<()> {
        write.write_all(&UsedExtraField::ExtendedTimestamp.as_u16().to_le_bytes())?;
        write.write_all(&(self.size(is_local_header) as u16).to_le_bytes())?;
        let flags = if is_local_header {
            self.local_flags()
        } else {
            self.flags
        };
        write.write_all(&[flags])?;
        if let Some(modified) = self.modified {
            write.write_all(&modified.to_le_bytes())?;
        }
        if is_local_header {
            if let Some(accessed) = self.accessed {
                write.write_all(&accessed.to_le_bytes())?;
            }
            if let Some(created) = self.created {
                write.write_all(&created.to_le_bytes())?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::ExtendedTimestamp;

    use std::io::Cursor;

    #[test]
    fn write_extended_timestamp() {
        for flags in 0u8..8 {
            let timestamp = ExtendedTimestamp {
                flags,
                modified: (flags & 1 != 0).then_some(1_715_000_001),
                accessed: (flags & 2 != 0).then_some(1_715_000_003),
                created: (flags & 4 != 0).then_some(1_715_000_005),
            };
            for is_local_header in [true, false] {
                let field = crate::ExtraField::ExtendedTimestamp(timestamp.clone());
                let mut bytes = Vec::new();
                field.write(&mut bytes, is_local_header).unwrap();
                let count = if is_local_header {
                    flags.count_ones() as usize
                } else {
                    usize::from(timestamp.modified.is_some())
                };
                assert_eq!(bytes.len(), 5 + count * 4);
                assert_eq!(field.size(is_local_header), bytes.len());
                assert_eq!(&bytes[..2], &[0x55, 0x54]);
                assert_eq!(
                    u16::from_le_bytes([bytes[2], bytes[3]]) as usize,
                    bytes.len() - 4
                );
                assert_eq!(bytes[4], flags);
                let parsed = ExtendedTimestamp::try_from_reader(
                    &mut Cursor::new(&bytes[4..]),
                    (bytes.len() - 4) as u16,
                    is_local_header,
                )
                .unwrap();
                assert_eq!(parsed.modified, timestamp.modified);
                assert_eq!(
                    parsed.accessed,
                    if is_local_header {
                        timestamp.accessed
                    } else {
                        None
                    }
                );
                assert_eq!(
                    parsed.created,
                    if is_local_header {
                        timestamp.created
                    } else {
                        None
                    }
                );
                let mut rewritten = Vec::new();
                parsed.write(&mut rewritten, is_local_header).unwrap();
                assert_eq!(rewritten, bytes);
            }
        }
    }

    /// Ensure we don't panic or read garbage data if the field body is empty
    #[test]
    pub fn test_bad_extended_timestamp() {
        use crate::ZipArchive;

        assert!(
            ZipArchive::new(Cursor::new(include_bytes!(
                "../../tests/data/extended_timestamp_bad.zip"
            )))
            .is_err()
        );
    }

    /// Ensure that a truncated extended timestamp (len too short for flags)
    /// returns an error instead of panicking from a subtraction overflow.
    #[test]
    fn test_extended_timestamp_overflow() {
        let tests_args = [
            (vec![0b0000_0001_u8, 0x00, 0x00, 0x00], 0), // len is 0
            (vec![0b0000_0001_u8, 0x00, 0x00, 0x00], 2), // len is 2 (not enough)
            (vec![0b0000_0010_u8, 0x00, 0x00, 0x00], 3), // len is 3 (not enough)
            (vec![0b0000_0100_u8, 0x00, 0x00, 0x00], 4), // len is 4 (not enough)
            // len is 8 (not enough)
            (
                vec![
                    0b0000_0011_u8,
                    0x00,
                    0x00,
                    0x00,
                    0x00,
                    0x00,
                    0x00,
                    0x00,
                    0x00,
                ],
                8,
            ),
            // len is too long and missing 4 bytes
            (vec![0b0000_0011_u8, 0x00, 0x00, 0x00, 0x00], 8),
            (vec![0b0000_0000_u8], 5), // too long len
        ];
        for (data, len) in tests_args {
            let mut cursor = Cursor::new(data);
            let result = ExtendedTimestamp::try_from_reader(&mut cursor, len, true);
            assert!(result.is_err());
        }
    }

    #[test]
    fn check_extended_timestamp_value() {
        let mut cursor = Cursor::new(&[0b0000_0001_u8, 0x00, 0x00, 0x00, 0x01]);
        let result = ExtendedTimestamp::try_from_reader(&mut cursor, 5, true).unwrap();
        assert_eq!(result.mod_time(), Some(1 << 24));
        assert_eq!(result.ac_time(), None);
        assert_eq!(result.cr_time(), None);

        let mut cursor = Cursor::new(&[0b0000_0010_u8, 0x00, 0x00, 0x00, 0x02]);
        let result = ExtendedTimestamp::try_from_reader(&mut cursor, 5, true).unwrap();
        assert_eq!(result.mod_time(), None);
        assert_eq!(result.ac_time(), Some(2 << 24));
        assert_eq!(result.cr_time(), None);

        let mut cursor = Cursor::new(&[0b0000_0100_u8, 0x00, 0x00, 0x00, 0x03]);
        let result = ExtendedTimestamp::try_from_reader(&mut cursor, 5, true).unwrap();
        assert_eq!(result.mod_time(), None);
        assert_eq!(result.ac_time(), None);
        assert_eq!(result.cr_time(), Some(3 << 24));

        let mut cursor = Cursor::new(&[
            0b0000_0011_u8,
            0x00,
            0x00,
            0x00,
            0x01,
            0x00,
            0x00,
            0x00,
            0x02,
        ]);
        let result = ExtendedTimestamp::try_from_reader(&mut cursor, 9, true).unwrap();
        assert_eq!(result.mod_time(), Some(1 << 24));
        assert_eq!(result.ac_time(), Some(2 << 24));
        assert_eq!(result.cr_time(), None);

        let mut cursor = Cursor::new(&[
            0b0000_0111_u8,
            0x00,
            0x00,
            0x00,
            0x01,
            0x00,
            0x00,
            0x00,
            0x02,
            0x00,
            0x00,
            0x00,
            0x03,
        ]);
        let result = ExtendedTimestamp::try_from_reader(&mut cursor, 13, true).unwrap();
        assert_eq!(result.mod_time(), Some(1 << 24));
        assert_eq!(result.ac_time(), Some(2 << 24));
        assert_eq!(result.cr_time(), Some(3 << 24));
    }

    #[test]
    fn test_extended_timestamp() {
        let mut cursor = Cursor::new(&[0b0000_0111_u8, 0x00, 0x00, 0x00, 0x01]);
        let result = ExtendedTimestamp::try_from_reader(&mut cursor, 5, true).unwrap();
        assert_eq!(result.mod_time(), Some(1 << 24));
        assert_eq!(result.ac_time(), None);
        assert_eq!(result.cr_time(), None);

        // in the local header
        let mut cursor = Cursor::new(&[
            0b0000_0111_u8,
            0x00,
            0x00,
            0x00,
            0x01,
            0x00,
            0x00,
            0x00,
            0x02,
            0x00,
            0x00,
            0x00,
            0x03,
        ]);
        let result = ExtendedTimestamp::try_from_reader(&mut cursor, 13, true).unwrap();
        assert_eq!(result.mod_time(), Some(1 << 24));
        assert_eq!(result.ac_time(), Some(2 << 24));
        assert_eq!(result.cr_time(), Some(3 << 24));
    }

    #[test]
    fn test_extended_timestamp_in_central_header() {
        let mut cursor = Cursor::new(&[0b0000_0111_u8]);
        let result = ExtendedTimestamp::try_from_reader(&mut cursor, 1, false).unwrap();
        assert_eq!(result.mod_time(), None);
        assert_eq!(result.ac_time(), None);
        assert_eq!(result.cr_time(), None);

        let mut cursor = Cursor::new(&[0b0000_0100_u8, 0x00, 0xF1, 0x53, 0x65]);
        let result = ExtendedTimestamp::try_from_reader(&mut cursor, 5, false).unwrap();
        assert_eq!(result.mod_time(), Some(1700000000));
        assert_eq!(result.ac_time(), None);
        assert_eq!(result.cr_time(), None);

        // a writer that copies the local field into the central directory
        let data = [
            0b0000_0011_u8,
            0x00,
            0xF1,
            0x53,
            0x65,
            0x01,
            0xF1,
            0x53,
            0x65,
        ];
        let mut cursor = Cursor::new(&data);
        let result = ExtendedTimestamp::try_from_reader(&mut cursor, 9, false).unwrap();
        assert_eq!(result.mod_time(), Some(1700000000));
        assert_eq!(result.ac_time(), None); // not in central
        assert_eq!(result.cr_time(), None); // not in central
        assert_eq!(cursor.position(), 9);

        let mut cursor = Cursor::new(&[
            0b0000_0111_u8,
            0x00,
            0x00,
            0x00,
            0x01,
            0x00,
            0x00,
            0x00,
            0x02,
            0x00,
            0x00,
            0x00,
            0x03,
        ]);
        let result = ExtendedTimestamp::try_from_reader(&mut cursor, 13, false).unwrap();
        assert_eq!(result.mod_time(), Some(1 << 24));
        assert_eq!(result.ac_time(), None); // not in central
        assert_eq!(result.cr_time(), None); // not in central
    }

    #[test]
    fn test_constructors() {
        let ts = ExtendedTimestamp::new(Some(12345), Some(67890), None);
        assert_eq!(ts.mod_time(), Some(12345));
        assert_eq!(ts.ac_time(), Some(67890));
        assert_eq!(ts.cr_time(), None);

        let ts_mod = ExtendedTimestamp::from_mod_time(99999);
        assert_eq!(ts_mod.mod_time(), Some(99999));
        assert_eq!(ts_mod.ac_time(), None);
        assert_eq!(ts_mod.cr_time(), None);
    }

    /// A copied entry must be able to serialize the field again, with the same
    /// timestamps and flags that the source advertised.
    #[test]
    fn test_write_local_header() {
        let field = [
            0b0000_0111_u8,
            0x01,
            0xF1,
            0x53,
            0x65,
            0x02,
            0xF1,
            0x53,
            0x65,
            0x03,
            0xF1,
            0x53,
            0x65,
        ];
        let mut cursor = Cursor::new(&field);
        let timestamp = ExtendedTimestamp::try_from_reader(&mut cursor, 13, true).unwrap();
        let mut serialized = Vec::new();
        timestamp.write(&mut serialized, true).unwrap();
        assert_eq!(serialized.len(), 4 + field.len());
        assert_eq!(&serialized[4..], &field[..]);
    }

    /// The central header stores the modification time only and the flags reflects
    /// the local header
    #[test]
    fn test_write_central_header() {
        let field = [
            0b0000_0111_u8,
            0x01,
            0xF1,
            0x53,
            0x65,
            0x02,
            0xF1,
            0x53,
            0x65,
            0x03,
            0xF1,
            0x53,
            0x65,
        ];
        let mut cursor = Cursor::new(&field);
        let timestamp = ExtendedTimestamp::try_from_reader(&mut cursor, 13, true).unwrap();
        let mut serialized = Vec::new();
        timestamp.write(&mut serialized, false).unwrap();
        assert_eq!(serialized.len(), (2 + 2) + (1 + 4)); // magic, length, flag, date
        // central header only keeps the modification
        assert_eq!(&serialized[4..], &[0b0000_0111, 0x01, 0xF1, 0x53, 0x65]);
    }

    #[test]
    fn test_extended_timestamp_system_time_conversions() {
        use super::system_time_to_unix_u32;
        use std::time::{Duration, UNIX_EPOCH};

        let ts = ExtendedTimestamp::new(Some(0), Some(1_715_000_001), Some(u32::MAX));
        assert!(ts.has_local_only_timestamps());
        assert!(!ExtendedTimestamp::from_mod_time(1_715_000_001).has_local_only_timestamps());
        assert!(
            ExtendedTimestamp::new(Some(1_715_000_001), Some(1_715_000_002), None)
                .has_local_only_timestamps()
        );
        assert!(
            ExtendedTimestamp::new(Some(1_715_000_001), None, Some(1_715_000_003))
                .has_local_only_timestamps()
        );
        // Central-directory header with flags = 0b111 preserves local-only indicator even though
        // central payload only carries mod_time.
        let mut central_bytes = Vec::new();
        ts.write(&mut central_bytes, false).unwrap();
        let central_parsed = ExtendedTimestamp::try_from_reader(
            &mut std::io::Cursor::new(&central_bytes[4..]),
            (central_bytes.len() - 4) as u16,
            false,
        )
        .unwrap();
        assert!(central_parsed.has_local_only_timestamps());
        assert_eq!(ts.modified_system_time(), Some(UNIX_EPOCH));
        assert_eq!(
            ts.accessed_system_time(),
            Some(UNIX_EPOCH + Duration::from_secs(1_715_000_001))
        );
        assert_eq!(
            ts.created_system_time(),
            UNIX_EPOCH.checked_add(Duration::from_secs(u64::from(u32::MAX)))
        );

        assert_eq!(system_time_to_unix_u32(UNIX_EPOCH), Some(0));
        assert_eq!(
            system_time_to_unix_u32(UNIX_EPOCH + Duration::new(1_715_000_001, 999_999_999)),
            Some(1_715_000_001)
        );
        assert_eq!(
            system_time_to_unix_u32(UNIX_EPOCH + Duration::from_secs(u64::from(u32::MAX))),
            Some(u32::MAX)
        );
        assert_eq!(
            system_time_to_unix_u32(UNIX_EPOCH + Duration::from_secs(u64::from(u32::MAX) + 1)),
            None
        );
        if let Some(pre_epoch) = UNIX_EPOCH.checked_sub(Duration::from_secs(1)) {
            assert_eq!(system_time_to_unix_u32(pre_epoch), None);
        }
    }
}
