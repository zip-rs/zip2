//! Benchmarks for listing ZIP entries and looking up names.
//!
//! Usage:
//!
//! ```sh
//! cargo bench --bench zip_file_list
//! ```

#[cfg(not(any(miri, target_arch = "wasm32")))]
mod benches {
    use criterion::{BenchmarkId, Criterion, criterion_group};
    use std::hint::black_box;
    use std::io::{Cursor, Write};
    use zip::CompressionMethod;
    use zip::ZipArchive;
    use zip::ZipWriter;
    use zip::read::Config;
    use zip::unstable::read::ZipIterable;
    use zip::write::SimpleFileOptions;

    const ENTRY_COUNT: usize = 5_000;
    const ENTRY_SIZE: usize = 64;
    const LOOKUP_ENTRY_COUNTS: [usize; 6] = [1, 10, 100, 1_000, 5_000, 50_000];

    fn build_archive() -> Vec<u8> {
        let mut writer = ZipWriter::new(Cursor::new(Vec::new()));
        let options = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
        for index in 0..ENTRY_COUNT {
            writer
                .start_file(format!("dir/entry-{index:05}.txt"), options)
                .unwrap();
            writer.write_all(&[b'x'; ENTRY_SIZE]).unwrap();
        }
        writer.finish().unwrap().into_inner()
    }

    fn list_zip_archive(c: &mut Criterion) {
        let bytes = build_archive();
        c.bench_function("list_zip_archive", |b| {
            b.iter(|| {
                let mut archive = ZipArchive::new(Cursor::new(black_box(&bytes))).unwrap();
                let mut count = 0usize;
                for index in 0..archive.len() {
                    let entry = archive.by_index_raw(index).unwrap();
                    black_box(entry.name().unwrap());
                    count += 1;
                }
                black_box(count);
            });
        });
    }

    fn list_zip_iterable(c: &mut Criterion) {
        let bytes = build_archive();
        c.bench_function("list_zip_iterable", |b| {
            b.iter(|| {
                let mut archive =
                    ZipIterable::try_new(Cursor::new(black_box(&bytes)), Config::default())
                        .unwrap();
                let mut count = 0usize;
                for entry in archive.files().unwrap() {
                    let entry = entry.unwrap();
                    black_box(entry.name().unwrap());
                    count += 1;
                }
                black_box(count);
            });
        });
    }

    fn lookup_name(c: &mut Criterion) {
        let options = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
        let archive = |prefix: &[u8], count: usize| {
            let mut writer = ZipWriter::new(Cursor::new(Vec::new()));
            for index in 0..count {
                let name = [prefix, format!("{index:05}.txt").as_bytes()].concat();
                writer.start_file_with_options(options.name(&name)).unwrap();
            }
            ZipArchive::new(writer.finish().unwrap()).unwrap()
        };
        let mut group = c.benchmark_group("lookup_name");
        for count in LOOKUP_ENTRY_COUNTS {
            let cp437 = archive(b"caf\x82-", count);
            let last = format!("café-{:05}.txt", count - 1);
            group.bench_function(BenchmarkId::new("cp437_last", count), |b| {
                b.iter(|| cp437.index_for_name(black_box(&last)));
            });
            group.bench_function(BenchmarkId::new("cp437_missing", count), |b| {
                b.iter(|| cp437.index_for_name(black_box("café-99999.txt")));
            });
            let ascii = archive(b"dir/entry-", count);
            group.bench_function(BenchmarkId::new("ascii_missing", count), |b| {
                b.iter(|| ascii.index_for_name(black_box("dir/entry-99999.txt")));
            });
            // As many characters as each ASCII name has bytes, so no name is skipped by length.
            group.bench_function(BenchmarkId::new("ascii_missing_non_ascii", count), |b| {
                b.iter(|| ascii.index_for_name(black_box("dir/éntry-99999.txt")));
            });
        }
        group.finish();
    }

    criterion_group!(benches, list_zip_archive, list_zip_iterable, lookup_name);
}

#[cfg(not(any(miri, target_arch = "wasm32")))]
use benches::benches;

#[cfg(not(any(miri, target_arch = "wasm32")))]
criterion::criterion_main!(benches);

#[cfg(any(miri, target_arch = "wasm32"))]
fn main() {
    eprintln!("zip_file_list cannot run on miri or wasm32 targets; skipping it");
}
