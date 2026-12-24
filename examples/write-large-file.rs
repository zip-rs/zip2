//! Write a huge file with lots of zeros, that should compress perfectly.

fn main() -> Result<(), Box<dyn core::error::Error>> {
    if !cfg!(feature = "_deflate-any") {
        return Err("Please enable one of the deflate features".into());
    }
    let args: Vec<_> = std::env::args().collect();
    if args.len() < 2 {
        return Err(format!("Usage: {:?} <filename>", args[0]).into());
    }

    #[cfg(feature = "_deflate-any")]
    {
        let filename = &*args[1];
        // Ensure that the filename is non-empty and has no path separators or parent directory references.
        // WARNING: This check is not sufficient to prevent TOCTOU (Time-of-check to time-of-use)
        // race conditions. An attacker could create a symbolic link with a "safe" name that
        // points to a sensitive file. When `File::create` is called, it will follow the
        // symlink and may overwrite the target file. This is example code and is not
        // intended for use in production.
        let trimmed_filename = filename.trim();
        if trimmed_filename.is_empty()
            || trimmed_filename.contains("..")
            || trimmed_filename.contains('/')
            || trimmed_filename.contains('\\')
        {
            return Err("Invalid filename: must be a non-empty simple file name without path separators or '..'".into());
        }
        use std::io::Write;

        use zip::write::SimpleFileOptions;

        let file = std::fs::File::create(trimmed_filename)?;
        let mut zip = zip::ZipWriter::new(std::io::BufWriter::new(file));

        let options = SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated)
            // files over u32::MAX require this flag set.
            .large_file(true)
            .unix_permissions(0o755);
        zip.start_file("huge-file-of-zeroes", options)?;
        let content: Vec<_> = std::iter::repeat_n(0_u8, 65 * 1024).collect();
        let mut bytes_written = 0_u64;
        while bytes_written < u32::MAX as u64 {
            zip.write_all(&content)?;
            bytes_written += content.len() as u64;
        }
        zip.finish()?.flush()?;
    }
    Ok(())
}
