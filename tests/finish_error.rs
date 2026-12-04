use std::io::{self, Cursor, Read, Seek, SeekFrom, Write};

use zip::result::{ZipError, ZipResult};
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

#[derive(Default)]
struct FailOnOverwrite {
    cursor: Cursor<Vec<u8>>,
    failed: bool,
}

impl Write for FailOnOverwrite {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        assert!(!self.failed, "write after finalization failed");
        if self.cursor.position() < self.cursor.get_ref().len() as u64 {
            self.failed = true;
            return Err(io::Error::other("header write failed"));
        }
        self.cursor.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        assert!(!self.failed, "flush after finalization failed");
        self.cursor.flush()
    }
}

impl Seek for FailOnOverwrite {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        assert!(!self.failed, "seek after finalization failed");
        self.cursor.seek(pos)
    }
}

impl Read for FailOnOverwrite {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        assert!(!self.failed, "read after finalization failed");
        self.cursor.read(buf)
    }
}

fn check_finish_error(finish: impl FnOnce(ZipWriter<FailOnOverwrite>) -> ZipResult<()>) {
    let mut writer = ZipWriter::new(FailOnOverwrite::default());
    let options = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
    writer.start_file("file", options).unwrap();
    writer.write_all(b"data").unwrap();

    let ZipError::Io(error) = finish(writer).unwrap_err() else {
        panic!("expected header write error");
    };
    assert_eq!(error.to_string(), "header write failed");
}

#[test]
fn finish_returns_header_write_error() {
    check_finish_error(|writer| writer.finish().map(drop));
}

#[test]
fn finish_into_readable_returns_header_write_error() {
    check_finish_error(|writer| writer.finish_into_readable().map(drop));
}

#[test]
fn start_file_header_write_error_does_not_retry_on_drop() {
    check_finish_error(|mut writer| {
        let result = writer.start_file("second", SimpleFileOptions::default());
        drop(writer);
        result
    });
}

#[test]
fn finish_footer_write_error_does_not_retry_on_drop() {
    // With no entries, the footer is the first write to the existing bytes.
    let writer = ZipWriter::new(FailOnOverwrite {
        cursor: Cursor::new(vec![0]),
        ..Default::default()
    });
    assert!(
        matches!(writer.finish(), Err(ZipError::Io(e)) if e.to_string() == "header write failed")
    );
}
