//! Types for extra fields

use core::fmt::Display;

mod aex_encryption;
mod custom_extra_field;
mod data_stream_alignment;
mod extended_timestamp;
mod extra_field;
mod ntfs;
mod zip64_extended_information;
mod zipinfo_utf8;

// re-export extra fields
#[cfg(feature = "aes-crypto")]
pub use aex_encryption::AexEncryption;
pub use custom_extra_field::CustomExtraField;
pub use data_stream_alignment::DataStreamAlignment;
pub use extended_timestamp::ExtendedTimestamp;
pub use extra_field::{ExtraField, ExtraFields};
pub use ntfs::Ntfs;
pub use zip64_extended_information::{Zip64ExtendedInformation, Zip64Sizes};
pub use zipinfo_utf8::UnicodeExtraField;

// re-export
pub use crate::format::extra_fields::EXTRA_FIELD_MAPPING;
pub use crate::format::extra_fields::ExtraFieldId;

pub(crate) use extended_timestamp::system_time_to_unix_u32;
pub(crate) use ntfs::system_time_to_filetime;

/// Resolved entry timestamps (`modified`, `accessed`, `created`) extracted from ZIP metadata.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct EntryTimestamps {
    pub(crate) modified: Option<std::time::SystemTime>,
    pub(crate) accessed: Option<std::time::SystemTime>,
    pub(crate) created: Option<std::time::SystemTime>,
}

impl EntryTimestamps {
    pub(crate) const fn is_empty(&self) -> bool {
        self.modified.is_none() && self.accessed.is_none() && self.created.is_none()
    }

    /// Resolves timestamps from central-directory extra fields, optional local-header extra
    /// fields, and the MS-DOS header timestamp using deterministic precedence:
    ///
    /// 1. NTFS (`0x000A`, 100-ns precision) per field when non-zero.
    /// 2. Extended Timestamp (`0x5455`, 1-second UTC) per field.
    /// 3. MS-DOS `DateTime` (2-second UTC) for `modified`.
    #[cfg(test)]
    pub(crate) fn resolve(
        central_extra_fields: &[ExtraField],
        local_extra_fields: Option<&[ExtraField]>,
        dos_modified: Option<crate::DateTime>,
    ) -> Self {
        let mut acc = TimestampAccumulator::default();
        acc.apply_extra_fields(central_extra_fields);
        if let Some(local) = local_extra_fields {
            acc.apply_extra_fields(local);
        }
        acc.apply_dos(dos_modified);
        acc.resolve()
    }

    /// Converts resolved timestamps into [`std::fs::FileTimes`], returning `None` if no
    /// platform-applicable timestamp is present.
    pub(crate) fn to_file_times(self) -> Option<std::fs::FileTimes> {
        let mut times = std::fs::FileTimes::new();
        let mut any = false;
        if let Some(modified) = self.modified {
            times = times.set_modified(modified);
            any = true;
        }
        if let Some(accessed) = self.accessed {
            times = times.set_accessed(accessed);
            any = true;
        }
        #[cfg(windows)]
        if let Some(created) = self.created {
            use std::os::windows::fs::FileTimesExt;
            times = times.set_created(created);
            any = true;
        }
        any.then_some(times)
    }
}

/// Incrementally collects timestamp candidates from local and central headers while preserving
/// per-field precision precedence (`Ntfs` > `ExtendedTimestamp` > MS-DOS `DateTime`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct TimestampAccumulator {
    ntfs_modified: Option<std::time::SystemTime>,
    ntfs_accessed: Option<std::time::SystemTime>,
    ntfs_created: Option<std::time::SystemTime>,
    ext_modified: Option<std::time::SystemTime>,
    ext_accessed: Option<std::time::SystemTime>,
    ext_created: Option<std::time::SystemTime>,
    dos_modified: Option<std::time::SystemTime>,
}

impl TimestampAccumulator {
    pub(crate) fn apply_ntfs(&mut self, ntfs: &Ntfs) {
        self.apply_ntfs_inner(ntfs, false);
    }

    pub(crate) fn apply_extended_timestamp(&mut self, ts: &ExtendedTimestamp) {
        self.apply_extended_timestamp_inner(ts, false);
    }

    fn apply_ntfs_inner(&mut self, ntfs: &Ntfs, override_existing: bool) {
        if let Some(t) = ntfs.modified_system_time()
            && (override_existing || self.ntfs_modified.is_none())
        {
            self.ntfs_modified = Some(t);
        }
        if let Some(t) = ntfs.accessed_system_time()
            && (override_existing || self.ntfs_accessed.is_none())
        {
            self.ntfs_accessed = Some(t);
        }
        if let Some(t) = ntfs.created_system_time()
            && (override_existing || self.ntfs_created.is_none())
        {
            self.ntfs_created = Some(t);
        }
    }

    fn apply_extended_timestamp_inner(&mut self, ts: &ExtendedTimestamp, override_existing: bool) {
        if let Some(t) = ts.modified_system_time()
            && (override_existing || self.ext_modified.is_none())
        {
            self.ext_modified = Some(t);
        }
        if let Some(t) = ts.accessed_system_time()
            && (override_existing || self.ext_accessed.is_none())
        {
            self.ext_accessed = Some(t);
        }
        if let Some(t) = ts.created_system_time()
            && (override_existing || self.ext_created.is_none())
        {
            self.ext_created = Some(t);
        }
    }

    pub(crate) fn apply_extra_fields(&mut self, extra_fields: &[ExtraField]) {
        self.apply_extra_fields_inner(extra_fields, false);
    }

    /// Applies authoritative central-directory extra fields, overriding any values previously
    /// populated from a local file header while preserving local-only fields that the central
    /// directory omits (such as `ExtendedTimestamp` access/creation times).
    pub(crate) fn apply_central_extra_fields(&mut self, extra_fields: &[ExtraField]) {
        self.apply_extra_fields_inner(extra_fields, true);
    }

    fn apply_extra_fields_inner(&mut self, extra_fields: &[ExtraField], override_existing: bool) {
        for field in extra_fields {
            match field {
                ExtraField::Ntfs(ntfs) => self.apply_ntfs_inner(ntfs, override_existing),
                ExtraField::ExtendedTimestamp(ts) => {
                    self.apply_extended_timestamp_inner(ts, override_existing)
                }
                _ => {}
            }
        }
    }

    pub(crate) fn apply_dos(&mut self, dos_modified: Option<crate::DateTime>) {
        if self.dos_modified.is_none() {
            self.dos_modified = dos_modified.and_then(|dt| dt.to_system_time());
        }
    }

    /// Applies an authoritative central-directory MS-DOS timestamp, overriding any previously
    /// recorded local-header MS-DOS timestamp when valid.
    pub(crate) fn apply_central_dos(&mut self, dos_modified: Option<crate::DateTime>) {
        if let Some(t) = dos_modified.and_then(|dt| dt.to_system_time()) {
            self.dos_modified = Some(t);
        }
    }

    pub(crate) const fn resolve(&self) -> EntryTimestamps {
        EntryTimestamps {
            modified: match self.ntfs_modified {
                Some(t) => Some(t),
                None => match self.ext_modified {
                    Some(t) => Some(t),
                    None => self.dos_modified,
                },
            },
            accessed: match self.ntfs_accessed {
                Some(t) => Some(t),
                None => self.ext_accessed,
            },
            created: match self.ntfs_created {
                Some(t) => Some(t),
                None => self.ext_created,
            },
        }
    }
}

/// Internal extra-field identifiers (`u16` tags) recognized by this crate.
///
/// This enum is crate-private and used for matching/dispatch on raw ZIP extra
/// field IDs. It is distinct from [`ExtraField`], which represents parsed,
/// public extra-field data structures.
#[repr(u16)]
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub(crate) enum UsedExtraField {
    /// ZIP64 extended information extra field
    Zip64ExtendedInfo = ExtraFieldId::Zip64ExtendedInfo.as_u16(),
    /// NTFS
    Ntfs = ExtraFieldId::Ntfs.as_u16(),
    /// extended timestamp
    /// from <https://libzip.org/specifications/extrafld.txt>
    ExtendedTimestamp = ExtraFieldId::ExtendedTimestamp.as_u16(),
    /// Info-ZIP Unicode Comment Extra Field
    UnicodeComment = ExtraFieldId::UnicodeComment.as_u16(),
    /// Info-ZIP Unicode Path Extra Field
    UnicodePath = ExtraFieldId::UnicodePath.as_u16(),
    /// AE-x encryption structure
    AeXEncryption = ExtraFieldId::AeXEncryption.as_u16(),
    /// Data Stream Alignment (Apache Commons-Compress)
    DataStreamAlignment = ExtraFieldId::DataStreamAlignment.as_u16(),
    /// Android ZIP Alignment Extra Field (APK alignment)
    AndroidZipAlignment = ExtraFieldId::AndroidZipAlignment.as_u16(),
}

impl UsedExtraField {
    pub const fn to_le_bytes(self) -> [u8; 2] {
        let field_u16 = self.as_u16();
        field_u16.to_le_bytes()
    }

    pub const fn as_u16(self) -> u16 {
        self as u16
    }
}

impl From<UsedExtraField> for u16 {
    fn from(value: UsedExtraField) -> Self {
        value.as_u16()
    }
}

impl Display for UsedExtraField {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "0x{:04X}", *self as u16)
    }
}

macro_rules! extra_field_match {
    ($x:expr, $( $variant:path ),+ $(,)?) => {
        match $x {
            $(
                v if v == $variant as u16 => Ok($variant),
            )+
            _ => Err(()),
        }
    };
}

impl TryFrom<u16> for UsedExtraField {
    type Error = ();

    fn try_from(value: u16) -> Result<Self, Self::Error> {
        extra_field_match!(
            value,
            UsedExtraField::Zip64ExtendedInfo,
            UsedExtraField::Ntfs,
            UsedExtraField::ExtendedTimestamp,
            UsedExtraField::UnicodeComment,
            UsedExtraField::UnicodePath,
            UsedExtraField::DataStreamAlignment,
            UsedExtraField::AndroidZipAlignment,
            UsedExtraField::AeXEncryption,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::{EntryTimestamps, ExtendedTimestamp, ExtraField, Ntfs};
    use crate::DateTime;
    use std::time::{Duration, UNIX_EPOCH};

    #[test]
    fn entry_timestamps_precedence_and_fallback() {
        let dos_dt = DateTime::from_date_and_time(2020, 1, 2, 3, 4, 6).unwrap();
        let dos_st = dos_dt.to_system_time().unwrap();

        let ext_mod = UNIX_EPOCH + Duration::from_secs(1_700_000_001);
        let ext_acc = UNIX_EPOCH + Duration::from_secs(1_700_000_002);
        let ext_cre = UNIX_EPOCH + Duration::from_secs(1_700_000_003);

        let ntfs_mod = UNIX_EPOCH + Duration::new(1_736_853_714, 416_939_000);
        let ntfs_cre = UNIX_EPOCH + Duration::new(1_736_853_700, 123_456_700);
        // NTFS with mtime + ctime set, atime == 0 (unset).
        let ntfs = Ntfs::from_system_times(Some(ntfs_mod), None, Some(ntfs_cre)).unwrap();

        // Central has NTFS (atime=0) + central ExtendedTimestamp (mod only);
        // local has ExtendedTimestamp (mod + acc + cre).
        let central = [
            ExtraField::Ntfs(ntfs),
            ExtraField::ExtendedTimestamp(ExtendedTimestamp::new(Some(1_700_000_001), None, None)),
        ];
        let local = [ExtraField::ExtendedTimestamp(ExtendedTimestamp::new(
            Some(1_700_000_001),
            Some(1_700_000_002),
            Some(1_700_000_003),
        ))];

        let resolved = EntryTimestamps::resolve(&central, Some(&local), Some(dos_dt));
        assert_eq!(resolved.modified, Some(ntfs_mod));
        assert_eq!(resolved.accessed, Some(ext_acc));
        assert_eq!(resolved.created, Some(ntfs_cre));

        // ExtendedTimestamp only (no NTFS) falls back to local ExtendedTimestamp for acc/cre.
        let resolved_ext = EntryTimestamps::resolve(&central[1..], Some(&local), Some(dos_dt));
        assert_eq!(resolved_ext.modified, Some(ext_mod));
        assert_eq!(resolved_ext.accessed, Some(ext_acc));
        assert_eq!(resolved_ext.created, Some(ext_cre));

        // DOS fallback when no extra fields exist.
        let resolved_dos = EntryTimestamps::resolve(&[], None, Some(dos_dt));
        assert_eq!(resolved_dos.modified, Some(dos_st));
        assert_eq!(resolved_dos.accessed, None);
        assert_eq!(resolved_dos.created, None);
    }
}
