// Test/example setup uses std::fs::create_dir_all directly.
#![allow(clippy::disallowed_methods)]
use core::error::Error;
use std::hint::black_box;
use std::io::{copy, Read, Seek, Sink, Write};
use zip::ZipArchive;

struct CountingReader<R> {
    inner: R,
    bytes_read: u64,
    read_calls: u64,
    seek_calls: u64,
}

impl <R> CountingReader<R> {
    fn new(inner: R) -> Self {
        Self {
            inner,
            bytes_read: 0,
            read_calls: 0,
            seek_calls: 0,
        }
    }
}

impl <R: Read> Read for CountingReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, std::io::Error> {
        let result = self.inner.read(buf)?;
        self.bytes_read += result as u64;
        self.read_calls += 1;
        Ok(result)
    }
}

impl <R: Seek> Seek for CountingReader<R> {
    fn seek(&mut self, pos: std::io::SeekFrom) -> Result<u64, std::io::Error> {
        let result = self.inner.seek(pos)?;
        self.seek_calls += 1;
        Ok(result)
    }
}

    struct DecompressionSink(Sink);
    impl Write for DecompressionSink {
        #[inline(always)]
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            // Enforce that the decompressed buffer contents are "used"
            let opaque_buf = black_box(buf);
            self.0.write(opaque_buf)
        }

        #[inline(always)]
        fn flush(&mut self) -> std::io::Result<()> {
            self.0.flush()
        }
    }

fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<_> = std::env::args().collect();
    if args.len() < 2 {
        eprintln!("Usage: {:?} <filename>", args[0]);
        return Err("Wrong usage".into());
    }

    let file_arg = &args[1];
    let mut sink = DecompressionSink(std::io::sink());
    let reader = CountingReader::new(std::fs::File::open(file_arg)?);
    let mut archive = ZipArchive::new(reader)?;
    let file_count = archive.len();
    println!("Archive contains {} entries.", file_count);
    for file_index in 0..file_count {
        copy(&mut archive.by_index(file_index)?, &mut sink)?;
        if file_index % 100 == 0 {
            println!("Extracted {} files ({:.2}%)", file_index, file_index as f64 * 100.0 / file_count as f64);
        }
    }
    let reader = archive.into_inner();
    println!("Read {} bytes from {} files in {} calls to read() and {} calls to seek().", reader.bytes_read, file_count, reader.read_calls, reader.seek_calls);
    Ok(())
}
