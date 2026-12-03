//! Implementation of the AES decryption for zip files.
//!
//! This was implemented according to the [WinZip specification](https://www.winzip.com/win/en/aes_info.html).
//! Note that using CRC with AES depends on the used encryption specification, AE-1 or AE-2.
//! If the file is marked as encrypted with AE-2 the CRC field is ignored, even if it isn't set to 0.

use crate::aes_ctr::AesCipher;
use crate::format::aes::AesMode;
use crate::result::{ZipResult, invalid};
use crate::{aes_ctr, result::ZipError};
use constant_time_eq::constant_time_eq;
use hmac::{KeyInit, Mac, SimpleHmacReset};
use sha1::Sha1;
use std::io::{self, Error, ErrorKind, Read, Write};
use zeroize::{Zeroize, Zeroizing};

/// The length of the password verification value in bytes
pub const PWD_VERIFY_LENGTH: usize = 2;
/// The length of the authentication code in bytes
const AUTH_CODE_LENGTH: usize = 10;
/// The number of iterations used with PBKDF2
const ITERATION_COUNT: u32 = 1000;

#[derive(Debug)]
enum Cipher {
    Aes128(Box<aes_ctr::AesCtrZipKeyStream<aes_ctr::Aes128>>),
    Aes192(Box<aes_ctr::AesCtrZipKeyStream<aes_ctr::Aes192>>),
    Aes256(Box<aes_ctr::AesCtrZipKeyStream<aes_ctr::Aes256>>),
}

/// Holds the AES information of a file in the zip archive
#[derive(Debug)]
pub struct AesInfo {
    /// The AES encryption mode
    pub aes_mode: AesMode,
    /// The verification key
    pub verification_value: [u8; PWD_VERIFY_LENGTH],
    /// The salt
    pub salt: Vec<u8>,
}

/// A custom salt that can be used instead of a randomly generated one when encrypting files with AES.
/// This is not recommended, but it can be useful for testing or for reproducible encryption results.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AesSalt {
    /// AES 128 salt
    Aes128([u8; AesMode::Aes128.salt_length()]),
    /// AES 192 salt
    Aes192([u8; AesMode::Aes192.salt_length()]),
    /// AES 256 salt
    Aes256([u8; AesMode::Aes256.salt_length()]),
}

impl AesSalt {
    pub(crate) fn mode(&self) -> AesMode {
        match self {
            Self::Aes128(_) => AesMode::Aes128,
            Self::Aes192(_) => AesMode::Aes192,
            Self::Aes256(_) => AesMode::Aes256,
        }
    }

    /// Get the inner salt array and consume it
    pub(crate) fn into_inner(self) -> Vec<u8> {
        match self {
            Self::Aes128(salt) => salt.to_vec(),
            Self::Aes192(salt) => salt.to_vec(),
            Self::Aes256(salt) => salt.to_vec(),
        }
    }

    pub(crate) fn salt_error(mode: AesMode, err: std::array::TryFromSliceError) -> std::io::Error {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!(
                "Salt for {mode} must be {} bytes long: {err}",
                mode.salt_length(),
            ),
        )
    }

    /// Creates a new `AesSalt` with the given `mode` and `salt`.
    /// The length of `salt` must be exactly one-half the key length for the given `mode`, otherwise
    /// an error is returned.
    ///
    /// # Errors
    /// Returns an error if the length of `salt` is too short for the given `mode`.
    pub fn try_new(mode: AesMode, salt: &[u8]) -> Result<Self, std::io::Error> {
        let custom_salt = match mode {
            AesMode::Aes128 => {
                AesSalt::Aes128(salt.try_into().map_err(|e| Self::salt_error(mode, e))?)
            }
            AesMode::Aes192 => {
                AesSalt::Aes192(salt.try_into().map_err(|e| Self::salt_error(mode, e))?)
            }
            AesMode::Aes256 => {
                AesSalt::Aes256(salt.try_into().map_err(|e| Self::salt_error(mode, e))?)
            }
        };
        Ok(custom_salt)
    }
}

impl Cipher {
    /// Create a `Cipher` depending on the used `AesMode` and the given `key`.
    ///
    /// Returns `ZipError::InvalidPassword` if `key` doesn't have the correct size for the chosen
    /// AES mode.
    fn from_mode(aes_mode: AesMode, key: &[u8]) -> ZipResult<Self> {
        Ok(match aes_mode {
            AesMode::Aes128 => Cipher::Aes128(Box::new(aes_ctr::AesCtrZipKeyStream::<
                aes_ctr::Aes128,
            >::new(key)?)),
            AesMode::Aes192 => Cipher::Aes192(Box::new(aes_ctr::AesCtrZipKeyStream::<
                aes_ctr::Aes192,
            >::new(key)?)),
            AesMode::Aes256 => Cipher::Aes256(Box::new(aes_ctr::AesCtrZipKeyStream::<
                aes_ctr::Aes256,
            >::new(key)?)),
        })
    }

    fn crypt_in_place(&mut self, target: &mut [u8]) {
        match self {
            Self::Aes128(cipher) => cipher.crypt_in_place(target),
            Self::Aes192(cipher) => cipher.crypt_in_place(target),
            Self::Aes256(cipher) => cipher.crypt_in_place(target),
        }
    }
}

// An aes encrypted file starts with a salt, whose length depends on the used aes mode
// followed by a 2 byte password verification value
// then the variable length encrypted data
// and lastly a 10 byte authentication code
pub struct AesReader<R> {
    reader: R,
    aes_mode: AesMode,
    data_length: u64,
}

impl<R: Read> AesReader<R> {
    pub fn new(reader: R, aes_mode: AesMode, compressed_size: u64) -> ZipResult<AesReader<R>> {
        let metadata_len = (PWD_VERIFY_LENGTH + AUTH_CODE_LENGTH + aes_mode.salt_length()) as u64;
        // we accept 0 size data
        if compressed_size < metadata_len {
            return Err(invalid!("Compressed size of AES data is invalid"));
        }
        let data_length = compressed_size - metadata_len;
        Ok(Self {
            reader,
            aes_mode,
            data_length,
        })
    }

    /// Read the AES header bytes and validate the password.
    ///
    /// Even if the validation succeeds, there is still a 1 in 65536 chance that an incorrect
    /// password was provided.
    /// It isn't possible to check the authentication code in this step. This will be done after
    /// reading and decrypting the file.
    pub fn validate(mut self, password: &[u8]) -> Result<AesReaderValid<R>, ZipError> {
        let salt_length = self.aes_mode.salt_length();
        let key_length = self.aes_mode.key_length();

        let mut salt = vec![0; salt_length];
        self.reader.read_exact(&mut salt)?;

        // next are 2 bytes used for password verification
        let mut pwd_verification_value = vec![0; PWD_VERIFY_LENGTH];
        self.reader.read_exact(&mut pwd_verification_value)?;

        // derive a key from the password and salt
        // the length depends on the aes key length
        let derived_key_len = 2 * key_length + PWD_VERIFY_LENGTH;
        let mut derived_key: Zeroizing<Vec<u8>> = Zeroizing::new(vec![0; derived_key_len]);

        // use PBKDF2 with HMAC-Sha1 to derive the key
        pbkdf2::pbkdf2::<SimpleHmacReset<Sha1>>(password, &salt, ITERATION_COUNT, &mut derived_key)
            .map_err(|e| Error::new(ErrorKind::InvalidInput, e))?;
        let decrypt_key = &derived_key[0..key_length];
        let hmac_key = &derived_key[key_length..key_length * 2];
        let pwd_verify = &derived_key[derived_key_len - 2..];

        // the last 2 bytes should equal the password verification value (constant-time to mitigate timing attacks)
        if !constant_time_eq(&pwd_verification_value, pwd_verify) {
            // wrong password
            return Err(ZipError::InvalidPassword);
        }

        let cipher = Cipher::from_mode(self.aes_mode, decrypt_key)?;
        let hmac = SimpleHmacReset::<Sha1>::new_from_slice(hmac_key)
            .map_err(|_e| ZipError::Io(std::io::Error::other("Failed to initialize HMAC")))?;

        Ok(AesReaderValid {
            reader: self.reader,
            data_remaining: self.data_length,
            cipher,
            hmac,
            finalized: false,
            authenticated: false,
        })
    }

    /// Read the AES header bytes and returns the verification value and salt.
    ///
    /// # Returns
    ///
    /// the verification value and the salt
    pub fn get_verification_value_and_salt(
        mut self,
    ) -> io::Result<([u8; PWD_VERIFY_LENGTH], Vec<u8>)> {
        let salt_length = self.aes_mode.salt_length();

        let mut salt = vec![0; salt_length];
        self.reader.read_exact(&mut salt)?;

        // next are 2 bytes used for password verification
        let mut pwd_verification_value = [0; PWD_VERIFY_LENGTH];
        self.reader.read_exact(&mut pwd_verification_value)?;
        Ok((pwd_verification_value, salt))
    }
}

/// A reader for aes encrypted files, which has already passed the first password check.
///
/// There is a 1 in 65536 chance that an invalid password passes that check.
/// After the data has been read and decrypted an HMAC will be checked and provide a final means
/// to check if either the password is invalid or if the data has been changed.
#[derive(Debug)]
pub struct AesReaderValid<R: Read> {
    reader: R,
    data_remaining: u64,
    cipher: Cipher,
    hmac: SimpleHmacReset<Sha1>,
    finalized: bool,
    /// Set once the authentication code has been checked and matched.
    authenticated: bool,
}

fn auth_error() -> Error {
    Error::new(
        ErrorKind::InvalidData,
        "Invalid authentication code, this could be due to an invalid password or errors in the data",
    )
}

impl<R: Read> Read for AesReaderValid<R> {
    /// This implementation does not fulfill all requirements set in the trait documentation.
    ///
    /// ```txt
    /// "If an error is returned then it must be guaranteed that no bytes were read."
    /// ```
    ///
    /// Whether this applies to errors that occur while reading the encrypted data depends on the
    /// underlying reader. If the error occurs while verifying the HMAC, the reader might become
    /// practically unusable, since its position after the error is not known.
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.data_remaining == 0 {
            if !self.finalized {
                // handle case where payload is empty
                self.verify_hmac()?;
            } else if !self.authenticated {
                // keep failing after an authentication error instead of reporting a clean EOF
                return Err(auth_error());
            } else {
                return Ok(0);
            }
        }

        // get the number of bytes to read, compare as u64 to make sure we can read more than
        // 2^32 bytes even on 32 bit systems.
        let bytes_to_read = self.data_remaining.min(buf.len() as u64) as usize;
        let read = self.reader.read(&mut buf[0..bytes_to_read])?;
        self.data_remaining -= read as u64;

        // Update the hmac with the encrypted data
        self.hmac.update(&buf[0..read]);

        // decrypt the data
        self.cipher.crypt_in_place(&mut buf[0..read]);

        // if there is no data left to read, check the integrity of the data
        if self.data_remaining == 0 && !self.finalized {
            self.verify_hmac()?;
        } else if read == 0 && self.data_remaining > 0 {
            return Err(Error::new(
                ErrorKind::UnexpectedEof,
                "Read 0 bytes of AES data but still contains remaining data",
            ));
        }

        Ok(read)
    }
}

impl<R: Read> AesReaderValid<R> {
    pub fn inner(&self) -> &R {
        &self.reader
    }
    fn verify_hmac(&mut self) -> io::Result<()> {
        debug_assert!(
            !self.finalized,
            "Tried to use an already finalized HMAC. This is a bug!"
        );
        if self.finalized {
            return Err(Error::new(
                ErrorKind::InvalidData,
                "Tried to use an already finalized HMAC",
            ));
        }
        self.finalized = true;

        // Zip uses HMAC-Sha1-80, which only uses the first half of the hash
        // see https://www.winzip.com/win/en/aes_info.html#auth-faq
        let mut read_auth_code = [0; AUTH_CODE_LENGTH];
        self.reader.read_exact(&mut read_auth_code)?;
        let computed_auth_code = &self.hmac.finalize_reset().into_bytes()[0..AUTH_CODE_LENGTH];

        // use constant time comparison to mitigate timing attacks
        if !constant_time_eq(computed_auth_code, &read_auth_code) {
            return Err(auth_error());
        }
        self.authenticated = true;
        Ok(())
    }

    /// Authenticate the entry once the consumer has reached the end of the
    /// decompressed data.
    ///
    /// A decompressor (e.g. Deflate) can report end-of-stream before it has
    /// pulled all of the ciphertext through this reader, so `data_remaining`
    /// never reaches 0 and the HMAC would never be checked. This reads (and
    /// MACs) whatever ciphertext is left, bounded by the entry's compressed
    /// size, and then verifies the authentication code.
    pub(crate) fn finish(&mut self) -> io::Result<()> {
        // `read` only returns `Ok(0)` once the HMAC has been verified successfully.
        io::copy(self, &mut io::sink())?;
        debug_assert!(self.finalized && self.authenticated);
        Ok(())
    }

    /// Read all remaining authenticated data into `buf`.
    ///
    /// Buffers the ciphertext and verifies HMAC before exposing plaintext to the caller.
    /// If verification fails, `buf` remains unmodified and an authentication error is returned.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn read_to_end_authenticated(
        &mut self,
        buf: &mut Vec<u8>,
        rollback_on_error: bool,
    ) -> io::Result<usize> {
        let initial_len = buf.len();
        let initial_capacity = buf.capacity();
        let needed = usize::try_from(self.data_remaining)
            .map_err(|e| io::Error::new(io::ErrorKind::OutOfMemory, e))?;

        if needed > 0 {
            buf.try_reserve_exact(needed)
                .map_err(|e| io::Error::new(io::ErrorKind::OutOfMemory, e))?;
        }
        let read_result = self.read_to_end(buf);
        match read_result {
            Ok(bytes_read) => {
                if !self.authenticated {
                    if rollback_on_error {
                        buf.truncate(initial_len);
                        buf.shrink_to(initial_capacity);
                    }
                    return Err(auth_error());
                }
                Ok(bytes_read)
            }
            Err(e) => {
                if rollback_on_error {
                    buf.truncate(initial_len);
                    buf.shrink_to(initial_capacity);
                }
                Err(e)
            }
        }
    }

    /// Consumes this decoder, returning the underlying reader.
    pub fn into_inner(self) -> R {
        self.reader
    }
}

fn poisoned_error() -> Error {
    Error::other("AesWriter cannot be used after a previous write error")
}

/// Writer that encrypts a ZIP entry using WinZip AES-CTR and HMAC-SHA1-80.
///
/// Any write error returned while writing the AES header or encrypted payload
/// (including [`ErrorKind::WouldBlock`]) permanently poisons the writer because
/// the cipher keystream, HMAC state, and inner writer position can no longer be
/// reconciled safely; subsequent [`Write::write`], [`Write::flush`], and
/// [`Self::finish`] calls will fail with [`ErrorKind::Other`].
/// [`ErrorKind::Interrupted`] is retried transparently inside `write_all`, and
/// errors from [`Write::flush`] alone do not poison the writer.
pub struct AesWriter<W> {
    writer: W,
    cipher: Cipher,
    hmac: SimpleHmacReset<Sha1>,
    buffer: Zeroizing<Vec<u8>>,
    encrypted_file_header: Option<Vec<u8>>,
    poisoned: bool,
}

impl<W: Write> AesWriter<W> {
    /// Creates a new `AesWriter` with the given options.
    /// Private method to potentially allow more options in the future, for now it is only used to allow passing a custom salt.
    pub(crate) fn new_with_options(
        writer: W,
        aes_mode: AesMode,
        password: &[u8],
        custom_salt: Option<AesSalt>,
    ) -> ZipResult<Self> {
        let salt_length = aes_mode.salt_length();
        let key_length = aes_mode.key_length();

        let mut encrypted_file_header = Vec::with_capacity(salt_length + 2);

        let salt = if let Some(customized_salt) = custom_salt {
            customized_salt.into_inner()
        } else {
            // Generate a random salt
            let mut salt = vec![0; salt_length];
            getrandom::fill(&mut salt).map_err(|e| ZipError::Io(e.into()))?;
            salt
        };
        encrypted_file_header.write_all(&salt)?;

        // Derive a key from the password and salt.  The length depends on the aes key length
        let derived_key_len = 2 * key_length + PWD_VERIFY_LENGTH;
        let mut derived_key: Zeroizing<Vec<u8>> = Zeroizing::new(vec![0; derived_key_len]);

        // Use PBKDF2 with HMAC-Sha1 to derive the key.
        pbkdf2::pbkdf2::<SimpleHmacReset<Sha1>>(password, &salt, ITERATION_COUNT, &mut derived_key)
            .map_err(|e| Error::new(ErrorKind::InvalidInput, e))?;
        let encryption_key = &derived_key[0..key_length];
        let hmac_key = &derived_key[key_length..key_length * 2];

        let pwd_verify = derived_key[derived_key_len - 2..].to_vec();
        encrypted_file_header.write_all(&pwd_verify)?;

        let cipher = Cipher::from_mode(aes_mode, encryption_key)?;
        let hmac = SimpleHmacReset::<Sha1>::new_from_slice(hmac_key)
            .map_err(|_| std::io::Error::other("Failed to initialize HMAC"))?;

        Ok(Self {
            writer,
            cipher,
            hmac,
            buffer: Zeroizing::default(),
            encrypted_file_header: Some(encrypted_file_header),
            poisoned: false,
        })
    }

    /// Gets a reference to the underlying writer.
    pub fn get_ref(&self) -> &W {
        &self.writer
    }

    /// Gets a mutable reference to the underlying writer.
    ///
    /// # Safety
    ///
    /// The caller must not corrupt the archive, and must leave it in the same
    /// cursor position as it was when obtained.
    pub unsafe fn get_mut(&mut self) -> &mut W {
        &mut self.writer
    }

    pub fn finish(mut self) -> io::Result<W> {
        if self.poisoned {
            return Err(poisoned_error());
        }
        self.write_encrypted_file_header()?;

        // Zip uses HMAC-Sha1-80, which only uses the first half of the hash
        // see https://www.winzip.com/win/en/aes_info.html#auth-faq
        let computed_auth_code = &self.hmac.finalize_reset().into_bytes()[0..AUTH_CODE_LENGTH];
        self.writer.write_all(computed_auth_code)?;

        Ok(self.writer)
    }

    /// The AES encryption specification requires some metadata being written at the start of the
    /// file data section, but this can only be done once the extra data writing has been finished
    /// so we can't do it when the writer is constructed.
    fn write_encrypted_file_header(&mut self) -> io::Result<()> {
        if self.poisoned {
            return Err(poisoned_error());
        }
        if self.encrypted_file_header.is_some() {
            self.poisoned = true;
            if let Some(header) = self.encrypted_file_header.take() {
                self.writer.write_all(&header)?;
            }
            self.poisoned = false;
        }

        Ok(())
    }
}

impl<W: Write> Write for AesWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.poisoned {
            return Err(poisoned_error());
        }

        self.write_encrypted_file_header()?;

        if buf.is_empty() {
            return Ok(0);
        }

        // Fill the internal buffer and encrypt it in-place.
        self.buffer.clear();
        self.buffer.extend_from_slice(buf);
        self.cipher.crypt_in_place(&mut self.buffer[..]);

        // Update the hmac with the encrypted data.
        self.hmac.update(&self.buffer[..]);

        // Write the encrypted buffer to the inner writer.  We need to use `write_all` here as if
        // we only write parts of the data we can't easily reverse the keystream in the cipher
        // implementation.
        self.poisoned = true;
        let write_result = self.writer.write_all(&self.buffer[..]);

        // Zeroize and clear the buffer unconditionally so ciphertext is not retained in memory
        // or re-processed on subsequent calls after an I/O error.
        self.buffer.zeroize();
        self.buffer.clear();

        write_result?;
        self.poisoned = false;

        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        if self.poisoned {
            return Err(poisoned_error());
        }

        self.writer.flush()
    }
}

#[cfg(all(test, feature = "aes-crypto"))]
mod tests {
    use std::io::{self, Read, Write};

    use crate::{
        aes::{AesReader, AesWriter},
        format::aes::AesMode,
        result::ZipError,
    };

    /// Checks whether `AesReader` can successfully decrypt what `AesWriter` produces.
    fn roundtrip(aes_mode: AesMode, password: &[u8], plaintext: &[u8]) -> Result<bool, ZipError> {
        let mut buf = io::Cursor::new(vec![]);
        let mut read_buffer = vec![];

        {
            let mut writer = AesWriter::new_with_options(&mut buf, aes_mode, password, None)?;
            writer.write_all(plaintext)?;
            writer.finish()?;
        }

        // Reset cursor position to the beginning.
        buf.set_position(0);

        {
            let compressed_length = buf.get_ref().len() as u64;
            let mut reader =
                AesReader::new(&mut buf, aes_mode, compressed_length)?.validate(password)?;
            reader.read_to_end(&mut read_buffer)?;
        }

        Ok(plaintext == read_buffer)
    }

    #[test]
    fn crypt_aes_256_0_byte() {
        let plaintext = &[];
        let password = b"some super secret password";
        assert!(
            roundtrip(AesMode::Aes256, password, plaintext).expect("could encrypt and decrypt")
        );
    }

    #[test]
    fn crypt_aes_128_5_byte() {
        let plaintext = b"asdf\n";
        let password = b"some super secret password";

        assert!(
            roundtrip(AesMode::Aes128, password, plaintext).expect("could encrypt and decrypt")
        );
    }

    #[test]
    fn crypt_aes_192_5_byte() {
        let plaintext = b"asdf\n";
        let password = b"some super secret password";

        assert!(
            roundtrip(AesMode::Aes192, password, plaintext).expect("could encrypt and decrypt")
        );
    }

    #[test]
    fn crypt_aes_256_5_byte() {
        let plaintext = b"asdf\n";
        let password = b"some super secret password";

        assert!(
            roundtrip(AesMode::Aes256, password, plaintext).expect("could encrypt and decrypt")
        );
    }

    #[test]
    fn crypt_aes_128_40_byte() {
        let plaintext = b"Lorem ipsum dolor sit amet, consectetur\n";
        let password = b"some super secret password";

        assert!(
            roundtrip(AesMode::Aes128, password, plaintext).expect("could encrypt and decrypt")
        );
    }

    #[test]
    fn crypt_aes_192_40_byte() {
        let plaintext = b"Lorem ipsum dolor sit amet, consectetur\n";
        let password = b"some super secret password";

        assert!(
            roundtrip(AesMode::Aes192, password, plaintext).expect("could encrypt and decrypt")
        );
    }

    #[test]
    fn crypt_aes_256_40_byte() {
        let plaintext = b"Lorem ipsum dolor sit amet, consectetur\n";
        let password = b"some super secret password";

        assert!(
            roundtrip(AesMode::Aes256, password, plaintext).expect("could encrypt and decrypt")
        );
    }

    #[test]
    fn test_aes_password_verification_constant_time() {
        let plaintext = b"constant-time verification test payload";
        let correct_password = b"correct_master_key_123!";
        let wrong_password_diff_byte0 = b"xorrect_master_key_123!";
        let wrong_password_diff_byte1 = b"corvect_master_key_123!";

        let mut buf = io::Cursor::new(vec![]);
        {
            let mut writer =
                AesWriter::new_with_options(&mut buf, AesMode::Aes256, correct_password, None)
                    .unwrap();
            writer.write_all(plaintext).unwrap();
            writer.finish().unwrap();
        }

        let compressed_length = buf.get_ref().len() as u64;

        // Byte 0 mismatch must be rejected cleanly
        buf.set_position(0);
        let reader1 = AesReader::new(&mut buf, AesMode::Aes256, compressed_length).unwrap();
        assert!(matches!(
            reader1.validate(wrong_password_diff_byte0),
            Err(ZipError::InvalidPassword)
        ));

        // Byte 1 mismatch must be rejected cleanly
        buf.set_position(0);
        let reader2 = AesReader::new(&mut buf, AesMode::Aes256, compressed_length).unwrap();
        assert!(matches!(
            reader2.validate(wrong_password_diff_byte1),
            Err(ZipError::InvalidPassword)
        ));

        // Correct password succeeds
        buf.set_position(0);
        let mut reader3 = AesReader::new(&mut buf, AesMode::Aes256, compressed_length)
            .unwrap()
            .validate(correct_password)
            .unwrap();
        let mut decrypted = Vec::new();
        reader3.read_to_end(&mut decrypted).unwrap();
        assert_eq!(decrypted, plaintext);
    }

    #[test]
    fn test_read_to_end_authenticated_success_and_tampered_rollback() {
        let plaintext = vec![0x42u8; 128 * 1024]; // 128 KiB to test multi-chunk reads
        let password = b"authenticated_password_999";

        let mut buf = io::Cursor::new(vec![]);
        {
            let mut writer =
                AesWriter::new_with_options(&mut buf, AesMode::Aes256, password, None).unwrap();
            writer.write_all(&plaintext).unwrap();
            writer.finish().unwrap();
        }

        let encrypted_bytes = buf.into_inner();
        let compressed_length = encrypted_bytes.len() as u64;

        // 1. Success case
        let mut cur = io::Cursor::new(encrypted_bytes.clone());
        let mut reader = AesReader::new(&mut cur, AesMode::Aes256, compressed_length)
            .unwrap()
            .validate(password)
            .unwrap();
        let mut out = Vec::new();
        let bytes_read = reader.read_to_end_authenticated(&mut out, true).unwrap();
        assert_eq!(bytes_read, plaintext.len());
        assert_eq!(out, plaintext);

        // 2. Tampered ciphertext with rollback_on_error = true
        let mut tampered_bytes = encrypted_bytes.clone();
        // Tamper a byte at the end of the ciphertext payload
        let payload_last_byte = tampered_bytes.len() - super::AUTH_CODE_LENGTH - 1;
        tampered_bytes[payload_last_byte] ^= 0xFF;
        let mut cur_tampered = io::Cursor::new(tampered_bytes.clone());
        let mut reader_tampered =
            AesReader::new(&mut cur_tampered, AesMode::Aes256, compressed_length)
                .unwrap()
                .validate(password)
                .unwrap();
        let mut out_rolled_back = b"initial_prefix_".to_vec();
        let initial_len = out_rolled_back.len();
        let err = reader_tampered
            .read_to_end_authenticated(&mut out_rolled_back, true)
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert_eq!(out_rolled_back.len(), initial_len);
        assert_eq!(out_rolled_back, b"initial_prefix_");

        // 3. Tampered ciphertext with rollback_on_error = false
        let mut cur_tampered2 = io::Cursor::new(tampered_bytes);
        let mut reader_tampered2 =
            AesReader::new(&mut cur_tampered2, AesMode::Aes256, compressed_length)
                .unwrap()
                .validate(password)
                .unwrap();
        let mut out_retained = b"initial_prefix_".to_vec();
        let err2 = reader_tampered2
            .read_to_end_authenticated(&mut out_retained, false)
            .unwrap_err();
        assert_eq!(err2.kind(), io::ErrorKind::InvalidData);
        assert!(out_retained.len() > initial_len);
    }

    fn random_test_password() -> Vec<u8> {
        let mut bytes = Vec::with_capacity(16);
        bytes.extend_from_slice(&getrandom::u64().unwrap().to_le_bytes());
        bytes.extend_from_slice(&getrandom::u64().unwrap().to_le_bytes());
        bytes
    }

    fn random_test_password_str() -> String {
        format!("{:016x}", getrandom::u64().unwrap())
    }

    #[derive(Debug)]
    struct FaultyWriter {
        inner: io::Cursor<Vec<u8>>,
        fail_at_byte: std::rc::Rc<std::cell::Cell<Option<usize>>>,
        written_len: std::rc::Rc<std::cell::Cell<usize>>,
        fail_kind: io::ErrorKind,
        fail_once: bool,
        failed: bool,
        fail_flush_once: bool,
        return_zero_at_limit: bool,
    }

    impl FaultyWriter {
        fn fail_after(bytes: usize, kind: io::ErrorKind) -> Self {
            Self {
                inner: io::Cursor::new(Vec::new()),
                fail_at_byte: std::rc::Rc::new(std::cell::Cell::new(Some(bytes))),
                written_len: std::rc::Rc::new(std::cell::Cell::new(0)),
                fail_kind: kind,
                fail_once: true,
                failed: false,
                fail_flush_once: false,
                return_zero_at_limit: false,
            }
        }

        fn deferred_fail(
            kind: io::ErrorKind,
        ) -> (
            Self,
            std::rc::Rc<std::cell::Cell<Option<usize>>>,
            std::rc::Rc<std::cell::Cell<usize>>,
        ) {
            let fail_at_byte = std::rc::Rc::new(std::cell::Cell::new(None));
            let written_len = std::rc::Rc::new(std::cell::Cell::new(0));
            (
                Self {
                    inner: io::Cursor::new(Vec::new()),
                    fail_at_byte: std::rc::Rc::clone(&fail_at_byte),
                    written_len: std::rc::Rc::clone(&written_len),
                    fail_kind: kind,
                    fail_once: true,
                    failed: false,
                    fail_flush_once: false,
                    return_zero_at_limit: false,
                },
                fail_at_byte,
                written_len,
            )
        }

        fn write_zero_after(bytes: usize) -> Self {
            Self {
                inner: io::Cursor::new(Vec::new()),
                fail_at_byte: std::rc::Rc::new(std::cell::Cell::new(Some(bytes))),
                written_len: std::rc::Rc::new(std::cell::Cell::new(0)),
                fail_kind: io::ErrorKind::WriteZero,
                fail_once: true,
                failed: false,
                fail_flush_once: false,
                return_zero_at_limit: true,
            }
        }

        fn fail_flush_once(kind: io::ErrorKind) -> Self {
            Self {
                inner: io::Cursor::new(Vec::new()),
                fail_at_byte: std::rc::Rc::new(std::cell::Cell::new(None)),
                written_len: std::rc::Rc::new(std::cell::Cell::new(0)),
                fail_kind: kind,
                fail_once: false,
                failed: false,
                fail_flush_once: true,
                return_zero_at_limit: false,
            }
        }

        fn written(&self) -> &[u8] {
            self.inner.get_ref()
        }
    }

    impl Write for FaultyWriter {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            if let Some(limit) = self.fail_at_byte.get()
                && (!self.fail_once || !self.failed)
            {
                let pos = self.inner.position() as usize;
                if pos >= limit {
                    self.failed = true;
                    if self.return_zero_at_limit {
                        return Ok(0);
                    }
                    return Err(io::Error::new(self.fail_kind, "injected write error"));
                }
                let allowed = (limit - pos).min(buf.len());
                let n = self.inner.write(&buf[..allowed])?;
                self.written_len.set(self.inner.get_ref().len());
                return Ok(n);
            }
            let n = self.inner.write(buf)?;
            self.written_len.set(self.inner.get_ref().len());
            Ok(n)
        }

        fn flush(&mut self) -> io::Result<()> {
            if self.fail_flush_once {
                self.fail_flush_once = false;
                return Err(io::Error::new(self.fail_kind, "injected flush error"));
            }
            self.inner.flush()
        }
    }

    impl io::Seek for FaultyWriter {
        fn seek(&mut self, pos: io::SeekFrom) -> io::Result<u64> {
            self.inner.seek(pos)
        }
    }

    #[test]
    fn test_aes_writer_poisons_and_clears_buffer_on_write_error() {
        let password = random_test_password();
        // AES-256 header is 16-byte salt + 2-byte password verification = 18 bytes.
        // Allow header + 7 bytes of ciphertext, then fail with WouldBlock once.
        let mut sink = FaultyWriter::fail_after(18 + 7, io::ErrorKind::WouldBlock);
        let mut writer =
            AesWriter::new_with_options(&mut sink, AesMode::Aes256, &password, None).unwrap();

        let err = writer
            .write(b"aes-writer-partial-write-payload")
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::WouldBlock);
        assert!(
            writer.buffer.is_empty(),
            "internal buffer must be zeroized and cleared on write error"
        );
        let written_after_err = writer.get_ref().written().len();
        assert_eq!(written_after_err, 18 + 7);

        // Retrying write (non-empty or empty), flush, or finish must all fail cleanly
        // without emitting additional ciphertext or an authentication tag.
        let retry_err = writer.write(b"retry payload").unwrap_err();
        assert_eq!(retry_err.kind(), io::ErrorKind::Other);
        assert!(writer.buffer.is_empty());

        let empty_err = writer.write(&[]).unwrap_err();
        assert_eq!(empty_err.kind(), io::ErrorKind::Other);

        let flush_err = writer.flush().unwrap_err();
        assert_eq!(flush_err.kind(), io::ErrorKind::Other);

        let finish_err = writer.finish().unwrap_err();
        assert_eq!(finish_err.kind(), io::ErrorKind::Other);

        assert_eq!(sink.written().len(), written_after_err);
    }

    #[test]
    fn test_aes_writer_poisons_on_write_zero() {
        let password = random_test_password();
        let mut sink = FaultyWriter::write_zero_after(18 + 5);
        let mut writer =
            AesWriter::new_with_options(&mut sink, AesMode::Aes256, &password, None).unwrap();

        let err = writer.write(b"write-zero payload").unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::WriteZero);
        assert!(writer.buffer.is_empty());

        let retry_err = writer.write(b"retry").unwrap_err();
        assert_eq!(retry_err.kind(), io::ErrorKind::Other);

        let finish_err = writer.finish().unwrap_err();
        assert_eq!(finish_err.kind(), io::ErrorKind::Other);
        assert_eq!(sink.written().len(), 18 + 5);
    }

    #[test]
    fn test_aes_writer_poisons_on_header_write_error() {
        let password = random_test_password();
        for fail_at in [0usize, 4usize] {
            let mut sink = FaultyWriter::fail_after(fail_at, io::ErrorKind::WouldBlock);
            let mut writer =
                AesWriter::new_with_options(&mut sink, AesMode::Aes256, &password, None).unwrap();

            let err = writer.write(b"payload").unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::WouldBlock);
            assert!(writer.buffer.is_empty());
            assert_eq!(writer.get_ref().written().len(), fail_at);

            // Subsequent write and finish must stay poisoned instead of silently omitting
            // the remaining header bytes.
            let retry_err = writer.write(b"payload").unwrap_err();
            assert_eq!(retry_err.kind(), io::ErrorKind::Other);

            let finish_err = writer.finish().unwrap_err();
            assert_eq!(finish_err.kind(), io::ErrorKind::Other);

            assert_eq!(sink.written().len(), fail_at);
        }
    }

    #[test]
    fn test_aes_writer_empty_write_before_header() {
        let password = random_test_password();
        // Failing during header emission on an empty write must poison the writer.
        let mut fail_sink = FaultyWriter::fail_after(4, io::ErrorKind::WouldBlock);
        let mut failing_writer =
            AesWriter::new_with_options(&mut fail_sink, AesMode::Aes256, &password, None).unwrap();
        let err = failing_writer.write(&[]).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::WouldBlock);
        assert_eq!(
            failing_writer.write(b"data").unwrap_err().kind(),
            io::ErrorKind::Other
        );
        assert_eq!(
            failing_writer.finish().unwrap_err().kind(),
            io::ErrorKind::Other
        );
        assert_eq!(fail_sink.written().len(), 4);

        // Succeeding on an empty write emits the header once and roundtrips cleanly.
        let mut buf = io::Cursor::new(Vec::new());
        {
            let mut writer =
                AesWriter::new_with_options(&mut buf, AesMode::Aes256, &password, None).unwrap();
            assert_eq!(writer.write(&[]).unwrap(), 0);
            writer.write_all(b"after empty").unwrap();
            writer.finish().unwrap();
        }
        buf.set_position(0);
        let len = buf.get_ref().len() as u64;
        let mut reader = AesReader::new(&mut buf, AesMode::Aes256, len)
            .unwrap()
            .validate(&password)
            .unwrap();
        let mut decrypted = Vec::new();
        reader.read_to_end(&mut decrypted).unwrap();
        assert_eq!(decrypted, b"after empty");
    }

    #[test]
    fn test_aes_writer_finish_propagates_header_write_error() {
        let password = random_test_password();
        let mut sink = FaultyWriter::fail_after(4, io::ErrorKind::BrokenPipe);
        let writer =
            AesWriter::new_with_options(&mut sink, AesMode::Aes256, &password, None).unwrap();

        let err = writer.finish().unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
        assert_eq!(sink.written().len(), 4);
    }

    #[test]
    fn test_aes_writer_retries_interrupted_without_poisoning() {
        let password = random_test_password();
        let plaintext = b"interrupted writes should be retried transparently by write_all";

        for fail_at in [4usize, 18 + 9, 18 + plaintext.len() + 5] {
            let mut sink = FaultyWriter::fail_after(fail_at, io::ErrorKind::Interrupted);
            {
                let mut writer =
                    AesWriter::new_with_options(&mut sink, AesMode::Aes256, &password, None)
                        .unwrap();
                writer.write_all(plaintext).unwrap();
                writer.finish().unwrap();
            }

            let encrypted = sink.written().to_vec();
            let mut cur = io::Cursor::new(encrypted.as_slice());
            let mut reader = AesReader::new(&mut cur, AesMode::Aes256, encrypted.len() as u64)
                .unwrap()
                .validate(&password)
                .unwrap();
            let mut decrypted = Vec::new();
            reader.read_to_end(&mut decrypted).unwrap();
            assert_eq!(decrypted, plaintext);
        }
    }

    #[test]
    fn test_aes_writer_flush_error_does_not_poison() {
        let password = random_test_password();
        let mut sink = FaultyWriter::fail_flush_once(io::ErrorKind::WouldBlock);
        {
            let mut writer =
                AesWriter::new_with_options(&mut sink, AesMode::Aes256, &password, None).unwrap();
            writer.write_all(b"first part ").unwrap();
            let err = writer.flush().unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::WouldBlock);
            writer.flush().unwrap();
            writer.write_all(b"second part").unwrap();
            writer.finish().unwrap();
        }

        let encrypted = sink.written().to_vec();
        let mut cur = io::Cursor::new(encrypted.as_slice());
        let mut reader = AesReader::new(&mut cur, AesMode::Aes256, encrypted.len() as u64)
            .unwrap()
            .validate(&password)
            .unwrap();
        let mut decrypted = Vec::new();
        reader.read_to_end(&mut decrypted).unwrap();
        assert_eq!(decrypted, b"first part second part");
    }

    #[test]
    fn test_zip_writer_aes_write_error_poisons_entry() {
        use crate::{CompressionMethod, ZipWriter, write::SimpleFileOptions};

        let password = random_test_password_str();
        let (mut sink, fail_at, written_len) =
            FaultyWriter::deferred_fail(io::ErrorKind::WouldBlock);
        let cutoff;
        {
            let mut zip = ZipWriter::new(&mut sink);
            let options = SimpleFileOptions::default()
                .compression_method(CompressionMethod::Stored)
                .with_aes_encryption(AesMode::Aes256, &password);
            zip.start_file("entry.bin", options).unwrap();

            // Arm the failure 64 bytes into the AES ciphertext payload (past the local
            // file header and the 18-byte AES-256 header).
            cutoff = written_len.get() + 18 + 64;
            fail_at.set(Some(cutoff));

            let payload = vec![0x5Au8; 256];
            let err = zip.write(&payload).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::WouldBlock);

            // Retrying write and finishing the archive must fail rather than producing
            // a silently corrupted entry or appending trailer metadata.
            let retry_err = zip.write(&payload).unwrap_err();
            assert_eq!(retry_err.kind(), io::ErrorKind::Other);
            assert!(zip.finish().is_err());
        }
        assert_eq!(sink.written().len(), cutoff);
    }

    #[test]
    fn test_zip_writer_aes_write_error_drop_does_not_emit_trailer() {
        use crate::{CompressionMethod, ZipWriter, write::SimpleFileOptions};

        let password = random_test_password_str();
        let (mut sink, fail_at, written_len) =
            FaultyWriter::deferred_fail(io::ErrorKind::WouldBlock);
        let cutoff;
        {
            let mut zip = ZipWriter::new(&mut sink);
            let options = SimpleFileOptions::default()
                .compression_method(CompressionMethod::Stored)
                .with_aes_encryption(AesMode::Aes256, &password);
            zip.start_file("entry.bin", options).unwrap();

            cutoff = written_len.get() + 18 + 64;
            fail_at.set(Some(cutoff));

            let payload = vec![0x5Au8; 256];
            let err = zip.write(&payload).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::WouldBlock);
            // Dropping ZipWriter directly must not panic or write a central directory/EOCD.
        }
        assert_eq!(sink.written().len(), cutoff);
    }
}
