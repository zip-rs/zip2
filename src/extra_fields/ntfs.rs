use core::mem;
use std::io::{Read, Write};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::{
    extra_fields::UsedExtraField,
    result::{ZipError, ZipResult},
    unstable::LittleEndianReadExt,
};

/// Number of 100-nanosecond intervals per second.
const TICKS_PER_SECOND: u64 = 10_000_000;
/// Seconds between Windows FILETIME epoch (`1601-01-01 00:00:00 UTC`) and UNIX epoch (`1970-01-01 00:00:00 UTC`).
const WINDOWS_TO_UNIX_EPOCH_SECS: u64 = 11_644_473_600;
/// Number of 100-nanosecond ticks between `1601-01-01 00:00:00 UTC` and `1970-01-01 00:00:00 UTC`.
const UNIX_EPOCH_IN_FILETIME_TICKS: u64 = WINDOWS_TO_UNIX_EPOCH_SECS * TICKS_PER_SECOND;

/// Converts a raw Windows FILETIME (100-nanosecond intervals since `1601-01-01 00:00:00 UTC`)
/// to a [`SystemTime`].
///
/// A raw value of `0` is treated as unset (`None`) per NTFS/ZIP convention.
pub(crate) fn filetime_to_system_time(ticks: u64) -> Option<SystemTime> {
    if ticks == 0 {
        return None;
    }
    if let Some(delta_ticks) = ticks.checked_sub(UNIX_EPOCH_IN_FILETIME_TICKS) {
        let secs = delta_ticks / TICKS_PER_SECOND;
        let nanos = ((delta_ticks % TICKS_PER_SECOND) * 100) as u32;
        UNIX_EPOCH.checked_add(Duration::new(secs, nanos))
    } else {
        let delta_ticks = UNIX_EPOCH_IN_FILETIME_TICKS - ticks;
        let secs = delta_ticks / TICKS_PER_SECOND;
        let nanos = ((delta_ticks % TICKS_PER_SECOND) * 100) as u32;
        UNIX_EPOCH.checked_sub(Duration::new(secs, nanos))
    }
}

/// Converts a [`SystemTime`] to a non-zero raw Windows FILETIME (100-nanosecond intervals since
/// `1601-01-01 00:00:00 UTC`), returning `None` if it falls outside the representable non-zero
/// `u64` FILETIME range (including `[1601-01-01 00:00:00 UTC, +100ns)`, which would floor to the
/// reserved `0` unset sentinel).
pub(crate) fn system_time_to_filetime(time: SystemTime) -> Option<u64> {
    let ticks = match time.duration_since(UNIX_EPOCH) {
        Ok(dur) => {
            let secs_ticks = dur.as_secs().checked_mul(TICKS_PER_SECOND)?;
            let subsec_ticks = u64::from(dur.subsec_nanos() / 100);
            UNIX_EPOCH_IN_FILETIME_TICKS
                .checked_add(secs_ticks)?
                .checked_add(subsec_ticks)?
        }
        Err(err) => {
            let dur = err.duration();
            let secs_ticks = dur.as_secs().checked_mul(TICKS_PER_SECOND)?;
            // Round up sub-100ns remainder when subtracting from epoch so conversion floors
            // consistently toward earlier 100-nanosecond ticks.
            let subsec_ticks = u64::from(dur.subsec_nanos().div_ceil(100));
            let total_before = secs_ticks.checked_add(subsec_ticks)?;
            UNIX_EPOCH_IN_FILETIME_TICKS.checked_sub(total_before)?
        }
    };
    (ticks != 0).then_some(ticks)
}

/// The NTFS extra field as described in [PKWARE's APPNOTE.TXT v6.3.9].
///
/// This field stores [Windows file times], which are 64-bit unsigned integer
/// values that represents the number of 100-nanosecond intervals that have
/// elapsed since "1601-01-01 00:00:00 UTC".
///
/// [PKWARE's APPNOTE.TXT v6.3.9]: https://pkware.cachefly.net/webdocs/casestudies/APPNOTE.TXT
/// [Windows file times]: https://docs.microsoft.com/en-us/windows/win32/sysinfo/file-times
#[derive(Clone, Debug, PartialEq)]
pub struct Ntfs {
    mtime: u64,
    atime: u64,
    ctime: u64,
}

impl Ntfs {
    /// Creates a NTFS extra field struct by reading the required bytes from the
    /// reader.
    ///
    /// This method assumes that the length has already been read, therefore it
    /// must be passed as an argument.
    ///
    /// # Errors
    ///
    /// Fails if the NTFS extra field doesn't have the correct length or a read fails
    ///
    pub fn try_from_reader<R>(reader: &mut R, len: u16) -> ZipResult<Self>
    where
        R: Read,
    {
        if len != 32 {
            return Err(ZipError::UnsupportedArchive(
                "NTFS extra field has an unsupported length",
            ));
        }

        // Read reserved for future use.
        let _ = reader.read_u32_le()?;

        let tag = reader.read_u16_le()?;
        if tag != 0x0001 {
            return Err(ZipError::UnsupportedArchive(
                "NTFS extra field has an unsupported attribute tag",
            ));
        }
        let size = reader.read_u16_le()?;
        if size != 24 {
            return Err(ZipError::UnsupportedArchive(
                "NTFS extra field has an unsupported attribute size",
            ));
        }

        let mtime = reader.read_u64_le()?;
        let atime = reader.read_u64_le()?;
        let ctime = reader.read_u64_le()?;
        Ok(Self {
            mtime,
            atime,
            ctime,
        })
    }

    /// Returns the file last modification time as a file time.
    #[must_use]
    pub fn mtime(&self) -> u64 {
        self.mtime
    }

    /// Returns the file last modification time as a file time.
    #[cfg(feature = "nt-time")]
    #[must_use]
    pub fn modified_file_time(&self) -> nt_time::FileTime {
        nt_time::FileTime::new(self.mtime)
    }

    /// Returns the file last access time as a file time.
    #[must_use]
    pub fn atime(&self) -> u64 {
        self.atime
    }

    /// Returns the file last access time as a file time.
    #[cfg(feature = "nt-time")]
    #[must_use]
    pub fn accessed_file_time(&self) -> nt_time::FileTime {
        nt_time::FileTime::new(self.atime)
    }

    /// Returns the file creation time as a file time.
    #[must_use]
    pub fn ctime(&self) -> u64 {
        self.ctime
    }

    /// Returns the file creation time as a file time.
    #[cfg(feature = "nt-time")]
    #[must_use]
    pub fn created_file_time(&self) -> nt_time::FileTime {
        nt_time::FileTime::new(self.ctime)
    }

    /// Returns the file last modification time as a [`SystemTime`], or `None` if unset (`0`)
    /// or not representable on the current platform.
    #[must_use]
    pub fn modified_system_time(&self) -> Option<SystemTime> {
        filetime_to_system_time(self.mtime)
    }

    /// Returns the file last access time as a [`SystemTime`], or `None` if unset (`0`)
    /// or not representable on the current platform.
    #[must_use]
    pub fn accessed_system_time(&self) -> Option<SystemTime> {
        filetime_to_system_time(self.atime)
    }

    /// Returns the file creation time as a [`SystemTime`], or `None` if unset (`0`)
    /// or not representable on the current platform.
    #[must_use]
    pub fn created_system_time(&self) -> Option<SystemTime> {
        filetime_to_system_time(self.ctime)
    }

    /// Creates a new `Ntfs` extra field from optional [`SystemTime`] timestamps.
    ///
    /// `None` values are encoded as `0` (unset). Returns `None` if any provided `Some`
    /// timestamp falls outside the representable non-zero 64-bit Windows FILETIME range
    /// (earlier than `1601-01-01 00:00:00.0000001 UTC`, since raw `0` is reserved for unset,
    /// or overflowing `u64` 100-nanosecond ticks).
    #[must_use]
    pub fn from_system_times(
        modified: Option<SystemTime>,
        accessed: Option<SystemTime>,
        created: Option<SystemTime>,
    ) -> Option<Self> {
        let mtime = match modified {
            Some(t) => system_time_to_filetime(t)?,
            None => 0,
        };
        let atime = match accessed {
            Some(t) => system_time_to_filetime(t)?,
            None => 0,
        };
        let ctime = match created {
            Some(t) => system_time_to_filetime(t)?,
            None => 0,
        };
        Some(Self::new(mtime, atime, ctime))
    }

    /// Creates a new `Ntfs` extra field with the given 100-nanosecond Windows file times
    /// (intervals since 1601-01-01 00:00:00 UTC).
    #[must_use]
    pub const fn new(mtime: u64, atime: u64, ctime: u64) -> Self {
        Self {
            mtime,
            atime,
            ctime,
        }
    }

    #[cfg(feature = "nt-time")]
    /// Creates a new `Ntfs` extra field from [`nt_time::FileTime`] timestamps.
    #[must_use]
    pub fn from_file_times(
        mtime: nt_time::FileTime,
        atime: nt_time::FileTime,
        ctime: nt_time::FileTime,
    ) -> Self {
        Self::new(mtime.to_raw(), atime.to_raw(), ctime.to_raw())
    }

    /// Size of the serialized extra field, including its 4-byte extra field
    /// header (tag and data size).
    pub(crate) fn full_size(&self) -> usize {
        mem::size_of::<u16>() * 2 // extra field tag and data size
            + mem::size_of::<u32>() // reserved for future use
            + mem::size_of::<u16>() * 2 // attribute tag and attribute size
            + 3 * mem::size_of::<u64>() // mtime, atime and ctime
    }

    /// Serializes the extra field, including its tag and data size.
    ///
    /// This keeps the file times of a copied entry, which a copy that only
    /// carries the DOS date-time in the local header would round and shift.
    pub(crate) fn write<W: Write>(&self, write: &mut W) -> ZipResult<()> {
        write.write_all(&UsedExtraField::Ntfs.to_le_bytes())?;
        let data_size = (self.full_size() - mem::size_of::<u16>() * 2) as u16;
        write.write_all(&data_size.to_le_bytes())?;
        write.write_all(&0u32.to_le_bytes())?; // reserved for future use
        write.write_all(&0x0001u16.to_le_bytes())?; // attribute tag: file times
        write.write_all(&24u16.to_le_bytes())?; // attribute size
        write.write_all(&self.mtime.to_le_bytes())?;
        write.write_all(&self.atime.to_le_bytes())?;
        write.write_all(&self.ctime.to_le_bytes())?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::Ntfs;
    use std::io::Cursor;

    #[test]
    fn test_ntfs_constructors_and_write() {
        let ntfs = Ntfs::new(100, 200, 300);
        assert_eq!(ntfs.mtime(), 100);
        assert_eq!(ntfs.atime(), 200);
        assert_eq!(ntfs.ctime(), 300);
        assert_eq!(ntfs.full_size(), 36);

        let mut buf = Vec::new();
        ntfs.write(&mut buf).unwrap();
        assert_eq!(buf.len(), 36);

        // Header ID 0x000A, Data Size 32
        assert_eq!(&buf[0..2], &0x000Au16.to_le_bytes());
        assert_eq!(&buf[2..4], &32u16.to_le_bytes());

        // Parse it back
        let mut cursor = Cursor::new(&buf[4..]);
        let parsed = Ntfs::try_from_reader(&mut cursor, 32).unwrap();
        assert_eq!(parsed, ntfs);
    }

    #[test]
    fn test_ntfs_system_time_conversions() {
        use super::{
            UNIX_EPOCH_IN_FILETIME_TICKS, filetime_to_system_time, system_time_to_filetime,
        };
        use std::time::{Duration, UNIX_EPOCH};

        // Zero is treated as unset.
        let zero = Ntfs::new(0, 0, 0);
        assert_eq!(zero.modified_system_time(), None);
        assert_eq!(zero.accessed_system_time(), None);
        assert_eq!(zero.created_system_time(), None);

        // Exact UNIX epoch.
        assert_eq!(
            filetime_to_system_time(UNIX_EPOCH_IN_FILETIME_TICKS),
            Some(UNIX_EPOCH)
        );
        assert_eq!(
            system_time_to_filetime(UNIX_EPOCH),
            Some(UNIX_EPOCH_IN_FILETIME_TICKS)
        );

        // 2025-01-14 11:21:54.4169390 UTC (100-ns precision, from tests/data/ntfs.zip).
        const SAMPLE_TICKS: u64 = 133_813_273_144_169_390;
        let sample_st = filetime_to_system_time(SAMPLE_TICKS).unwrap();
        assert_eq!(system_time_to_filetime(sample_st), Some(SAMPLE_TICKS));
        let expected_dur = Duration::new(1_736_853_714, 416_939_000);
        assert_eq!(sample_st, UNIX_EPOCH + expected_dur);

        // Post-2038 timestamp (2050-01-01 00:00:00.1234567 UTC).
        let post_2038 = UNIX_EPOCH + Duration::new(2_524_608_000, 123_456_700);
        let post_2038_ticks = system_time_to_filetime(post_2038).unwrap();
        assert_eq!(filetime_to_system_time(post_2038_ticks), Some(post_2038));

        // Pre-1970 timestamp (1969-12-31 23:59:59.9999999 UTC = 1 tick before UNIX epoch).
        if let Some(pre_1970) = UNIX_EPOCH.checked_sub(Duration::new(0, 100)) {
            assert_eq!(
                filetime_to_system_time(UNIX_EPOCH_IN_FILETIME_TICKS - 1),
                Some(pre_1970)
            );
            assert_eq!(
                system_time_to_filetime(pre_1970),
                Some(UNIX_EPOCH_IN_FILETIME_TICKS - 1)
            );
        }

        // Pre-1970 timestamp: 1960-01-01 00:00:00 UTC (3653 days before UNIX epoch).
        if let Some(y1960) = UNIX_EPOCH.checked_sub(Duration::from_secs(3653 * 86_400)) {
            let ticks_1960 = system_time_to_filetime(y1960).unwrap();
            assert_eq!(filetime_to_system_time(ticks_1960), Some(y1960));
        }

        // from_system_times constructor with mixed Some/None.
        let ntfs = Ntfs::from_system_times(Some(sample_st), None, Some(post_2038)).unwrap();
        assert_eq!(ntfs.modified_system_time(), Some(sample_st));
        assert_eq!(ntfs.accessed_system_time(), None);
        assert_eq!(ntfs.created_system_time(), Some(post_2038));

        // Raw 0 is reserved for unset, so [1601-01-01T00:00:00Z, +100ns) must return None,
        // while 1601-01-01T00:00:00Z + 100ns encodes as raw 1 and round-trips losslessly.
        if let Some(epoch_1601) =
            UNIX_EPOCH.checked_sub(Duration::from_secs(super::WINDOWS_TO_UNIX_EPOCH_SECS))
        {
            assert_eq!(system_time_to_filetime(epoch_1601), None);
            assert_eq!(Ntfs::from_system_times(Some(epoch_1601), None, None), None);
            if let Some(plus_50ns) = epoch_1601.checked_add(Duration::from_nanos(50)) {
                assert_eq!(system_time_to_filetime(plus_50ns), None);
                assert_eq!(Ntfs::from_system_times(Some(plus_50ns), None, None), None);
            }
            if let Some(plus_99ns) = epoch_1601.checked_add(Duration::from_nanos(99)) {
                assert_eq!(system_time_to_filetime(plus_99ns), None);
                assert_eq!(Ntfs::from_system_times(Some(plus_99ns), None, None), None);
            }
            if let Some(plus_100ns) = epoch_1601.checked_add(Duration::from_nanos(100)) {
                assert_eq!(system_time_to_filetime(plus_100ns), Some(1));
                let ntfs_min = Ntfs::from_system_times(Some(plus_100ns), None, None).unwrap();
                assert_eq!(ntfs_min.mtime(), 1);
                assert_eq!(ntfs_min.modified_system_time(), Some(plus_100ns));
            }
        }
    }

    #[cfg(feature = "nt-time")]
    #[test]
    fn test_ntfs_system_time_matches_nt_time() {
        use std::time::SystemTime;

        const TICKS: u64 = 133_813_273_144_169_390;
        let ntfs = Ntfs::new(TICKS, TICKS + 1, TICKS + 2);
        let expected_m =
            SystemTime::from(time::UtcDateTime::try_from(ntfs.modified_file_time()).unwrap());
        let expected_a =
            SystemTime::from(time::UtcDateTime::try_from(ntfs.accessed_file_time()).unwrap());
        let expected_c =
            SystemTime::from(time::UtcDateTime::try_from(ntfs.created_file_time()).unwrap());
        assert_eq!(ntfs.modified_system_time(), Some(expected_m));
        assert_eq!(ntfs.accessed_system_time(), Some(expected_a));
        assert_eq!(ntfs.created_system_time(), Some(expected_c));
    }
}
