// The following is a hexdump of a zip file containing the following
// ZipCrypto encrypted file:
// test.txt: 35 bytes, contents: `abcdefghijklmnopqrstuvwxyz123456789`, password: `test`
//
// 00000000  50 4b 03 04 14 00 01 00  00 00 54 bd b5 50 2f 20  |PK........T..P/ |
// 00000010  79 55 2f 00 00 00 23 00  00 00 08 00 00 00 74 65  |yU/...#.......te|
// 00000020  73 74 2e 74 78 74 ca 2d  1d 27 19 19 63 43 77 9a  |st.txt.-.'..cCw.|
// 00000030  71 76 c9 ec d1 6f d9 f5  22 67 b3 8f 52 b5 41 bc  |qv...o.."g..R.A.|
// 00000040  5c 36 f2 1d 84 c3 c0 28  3b fd e1 70 c2 cc 0c 11  |\6.....(;..p....|
// 00000050  0c c5 95 2f a4 50 4b 01  02 3f 00 14 00 01 00 00  |.../.PK..?......|
// 00000060  00 54 bd b5 50 2f 20 79  55 2f 00 00 00 23 00 00  |.T..P/ yU/...#..|
// 00000070  00 08 00 24 00 00 00 00  00 00 00 20 00 00 00 00  |...$....... ....|
// 00000080  00 00 00 74 65 73 74 2e  74 78 74 0a 00 20 00 00  |...test.txt.. ..|
// 00000090  00 00 00 01 00 18 00 31  b2 3b bf b8 2f d6 01 31  |.......1.;../..1|
// 000000a0  b2 3b bf b8 2f d6 01 a8  c4 45 bd b8 2f d6 01 50  |.;../....E../..P|
// 000000b0  4b 05 06 00 00 00 00 01  00 01 00 5a 00 00 00 55  |K..........Z...U|
// 000000c0  00 00 00 00 00                                    |.....|
// 000000c5
const ZIP_CRYPTO_FILE: &[u8] = &[
    0x50, 0x4b, 0x03, 0x04, 0x14, 0x00, 0x01, 0x00, 0x00, 0x00, 0x54, 0xbd, 0xb5, 0x50, 0x2f, 0x20,
    0x79, 0x55, 0x2f, 0x00, 0x00, 0x00, 0x23, 0x00, 0x00, 0x00, 0x08, 0x00, 0x00, 0x00, 0x74, 0x65,
    0x73, 0x74, 0x2e, 0x74, 0x78, 0x74, 0xca, 0x2d, 0x1d, 0x27, 0x19, 0x19, 0x63, 0x43, 0x77, 0x9a,
    0x71, 0x76, 0xc9, 0xec, 0xd1, 0x6f, 0xd9, 0xf5, 0x22, 0x67, 0xb3, 0x8f, 0x52, 0xb5, 0x41, 0xbc,
    0x5c, 0x36, 0xf2, 0x1d, 0x84, 0xc3, 0xc0, 0x28, 0x3b, 0xfd, 0xe1, 0x70, 0xc2, 0xcc, 0x0c, 0x11,
    0x0c, 0xc5, 0x95, 0x2f, 0xa4, 0x50, 0x4b, 0x01, 0x02, 0x3f, 0x00, 0x14, 0x00, 0x01, 0x00, 0x00,
    0x00, 0x54, 0xbd, 0xb5, 0x50, 0x2f, 0x20, 0x79, 0x55, 0x2f, 0x00, 0x00, 0x00, 0x23, 0x00, 0x00,
    0x00, 0x08, 0x00, 0x24, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x74, 0x65, 0x73, 0x74, 0x2e, 0x74, 0x78, 0x74, 0x0a, 0x00, 0x20, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x01, 0x00, 0x18, 0x00, 0x31, 0xb2, 0x3b, 0xbf, 0xb8, 0x2f, 0xd6, 0x01, 0x31,
    0xb2, 0x3b, 0xbf, 0xb8, 0x2f, 0xd6, 0x01, 0xa8, 0xc4, 0x45, 0xbd, 0xb8, 0x2f, 0xd6, 0x01, 0x50,
    0x4b, 0x05, 0x06, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x5a, 0x00, 0x00, 0x00, 0x55,
    0x00, 0x00, 0x00, 0x00, 0x00,
];

use std::io::Cursor;
use zip::result::ZipError;

#[test]
#[cfg(any(feature = "deflate-flate2", not(feature = "_deflate-any")))]
fn test_encrypt_and_decrypt_file() -> zip::result::ZipResult<()> {
    use std::io::{Read, Write};
    use zip::unstable::write::FileOptionsExt;

    // Buffer size chosen to be comfortably larger than the small test archive; exact value is not
    // significant as long as it can hold the generated ZIP data.
    const ARCHIVE_BUFFER_SIZE: usize = 2048;

    let mut buffer = vec![0; ARCHIVE_BUFFER_SIZE];
    let mut archive = zip::write::ZipWriter::new_stream(Cursor::new(&mut buffer));
    archive.start_file(
        "name",
        zip::write::SimpleFileOptions::default().with_deprecated_encryption(b"password")?,
    )?;
    archive.write_all(b"test")?;
    archive.finish()?;
    let mut archive = zip::ZipArchive::new(Cursor::new(&mut buffer))?;
    let mut file = archive.by_index_decrypt(0, b"password").unwrap();
    let mut decrypted_file = Vec::new();
    file.read_to_end(&mut decrypted_file)?;
    assert_eq!(decrypted_file, b"test");
    Ok(())
}

#[test]
fn test_encrypt_and_decrypt_file_without_unix_mode() -> zip::result::ZipResult<()> {
    use std::io::{Read, Write};
    use zip::unstable::write::FileOptionsExt;

    // The fixed default time makes the password check byte differ from the one the CRC-32 gives.
    let options = zip::write::SimpleFileOptions::DEFAULT
        .compression_method(zip::CompressionMethod::Stored)
        .external_attributes(0)
        .with_deprecated_encryption(b"password")?;
    let mut writer = zip::ZipWriter::new(Cursor::new(Vec::new()));
    writer.start_file("name", options)?;
    writer.write_all(b"test")?;
    let mut archive = zip::ZipArchive::new(writer.finish()?)?;
    let mut decrypted_file = Vec::new();
    archive
        .by_index_decrypt(0, b"password")?
        .read_to_end(&mut decrypted_file)?;
    assert_eq!(decrypted_file, b"test");
    Ok(())
}

#[test]
fn test_encrypted_file_operations() {
    use std::io::Read;

    let zip_file_bytes = &mut Cursor::new(ZIP_CRYPTO_FILE);
    let mut archive = zip::ZipArchive::new(zip_file_bytes).unwrap();

    assert_eq!(archive.len(), 1); // Only one file inside archive: `test.txt`

    {
        // No password
        let file = archive.by_index(0);
        match file {
            Err(zip::result::ZipError::UnsupportedArchive(msg)) => {
                assert_eq!(msg, zip::result::ZipError::PASSWORD_REQUIRED);
            }
            Err(_) => panic!(
                "Expected PasswordRequired error when opening encrypted file without password"
            ),
            Ok(_) => panic!("Error: Successfully opened encrypted file without password?!"),
        }
    }

    {
        // Wrong password
        let file = archive.by_index_decrypt(0, b"wrong password");
        match file {
            Err(ZipError::InvalidPassword) => (),
            Err(_) => panic!(
                "Expected InvalidPassword error when opening encrypted file with wrong password"
            ),
            Ok(_) => panic!("Error: Successfully opened encrypted file with wrong password?!"),
        }
    }

    {
        // Correct password, read contents
        let mut file = archive.by_index_decrypt(0, b"test").unwrap();
        let file_name = file.enclosed_name().unwrap();
        assert_eq!(file_name, std::path::PathBuf::from("test.txt"));

        let mut decrypted_file = Vec::new();
        file.read_to_end(&mut decrypted_file).unwrap();
        assert_eq!(
            decrypted_file,
            "abcdefghijklmnopqrstuvwxyz123456789".as_bytes()
        );
    }

    // Again, but with the options API.
    {
        use zip::read::ZipReadOptions;

        // Correct password, read contents
        let mut file = archive
            .by_index_with_options(0, ZipReadOptions::new().password(Some("test".as_bytes())))
            .unwrap();
        let file_name = file.enclosed_name().unwrap();
        assert_eq!(file_name, std::path::PathBuf::from("test.txt"));

        let mut decrypted_file = Vec::new();
        file.read_to_end(&mut decrypted_file).unwrap();
        assert_eq!(
            decrypted_file,
            "abcdefghijklmnopqrstuvwxyz123456789".as_bytes()
        );
    }
}

#[test]
fn test_partial_buffer_read_crypto() {
    use std::io::{BufReader, Read};
    // Choose a buffer capacity such that when `ZipCryptoReaderValid` performs a read, it does
    // not consume the entire buffer.
    // For this specific test file, the capacity must be between 13 and 46 bytes (but not exactly
    // 44 bytes) to exercise the intended code path.
    // We use the minimum valid value (13 bytes) so that the smallest capacity still triggers the
    // intended partial-buffer read behavior for this ZIP fixture; smaller values would not hit
    // that path, and larger values might allow the entire block to be read at once.
    const PARTIAL_READ_TRIGGER_BUFFER_SIZE: usize = 13;

    let zip_file_bytes = &mut Cursor::new(ZIP_CRYPTO_FILE);
    let buffered = BufReader::with_capacity(PARTIAL_READ_TRIGGER_BUFFER_SIZE, zip_file_bytes);
    let mut archive = zip::ZipArchive::new(buffered).unwrap();

    let mut file = archive.by_index_decrypt(0, b"test").unwrap();

    // should not panic with `Custom { kind: Other, error: "Invalid checksum" }`
    // or `Custom { kind: InvalidInput, error: "corrupt deflate stream" }`
    let mut data = Vec::new();
    file.read_to_end(&mut data).unwrap();
}

#[test]
#[cfg(any(feature = "deflate-flate2", not(feature = "_deflate-any")))]
fn test_zip_crypto_header_randomness() -> zip::result::ZipResult<()> {
    use std::io::{Cursor, Read, Write};
    use zip::DateTime;
    use zip::unstable::write::FileOptionsExt;
    use zip::write::{SimpleFileOptions, ZipWriter};

    let create_archive = || -> zip::result::ZipResult<Vec<u8>> {
        let mut buffer = Vec::new();
        let mut archive = ZipWriter::new(Cursor::new(&mut buffer));
        let options = SimpleFileOptions::default()
            .with_deprecated_encryption(b"test_password")?
            .last_modified_time(DateTime::from_date_and_time(2025, 1, 1, 0, 0, 0).unwrap());
        archive.start_file("test.txt", options)?;
        archive.write_all(b"deterministic content for randomness test")?;
        archive.finish()?;
        Ok(buffer)
    };

    let archive1 = create_archive()?;
    let archive2 = create_archive()?;

    // Both archives must decrypt successfully with the correct password
    for archive_bytes in [&archive1, &archive2] {
        let mut archive = zip::ZipArchive::new(Cursor::new(archive_bytes))?;
        let mut file = archive.by_index_decrypt(0, b"test_password").unwrap();
        let mut decrypted = Vec::new();
        file.read_to_end(&mut decrypted)?;
        assert_eq!(decrypted, b"deterministic content for randomness test");
    }

    // Verify that the archives differ due to randomized 10-byte ZipCrypto header prefix
    assert_ne!(archive1, archive2);

    // Specifically inspect the 10-byte random header prefix in the local file entry:
    // Local header offset: 30 + filename_len + extra_len
    let filename_len = u16::from_le_bytes([archive1[26], archive1[27]]) as usize;
    let extra_len = u16::from_le_bytes([archive1[28], archive1[29]]) as usize;
    let header_offset = 30 + filename_len + extra_len;
    let prefix1 = &archive1[header_offset..header_offset + 10];
    let prefix2 = &archive2[header_offset..header_offset + 10];
    assert_ne!(prefix1, prefix2);

    Ok(())
}
