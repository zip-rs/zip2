#!/usr/bin/env bash
cargo build --release --examples --manifest-path Cargo.toml
strace -P submissions.zip -e trace=/read -o /tmp/rd.log ./target/release/examples/extract submissions.zip
