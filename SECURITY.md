# Security Policy

This project is maintained by volunteers. Security reports are taken seriously, but there is no guaranteed response or remediation SLA, no commercial support, and no bug bounty or financial reward program.

## Supported versions

Only the latest stable release published on crates.io is supported (along with a newer prerelease, when one exists, on a limited basis). Backports of security fixes or compatibility shims to older major or minor versions are not guaranteed and are strictly best-effort. Users should upgrade to the latest release promptly.

## Security boundary and intentional 9.x design choices

Handling untrusted archives is a shared responsibility between `zip` and the calling application (appropriate API options, isolation, and OS/container resource limits). The following design choices, compatibility defaults, and boundaries apply in 9.x:

* **Header consistency defaults (9.x):** In 9.x, header consistency validation is disabled by default on `ZipReadOptions` (`header_consistency_mode` defaults to `None`), `zip::read::ExtractOptions` (`enforce_header_consistency` defaults to `false`), `zip::unstable::stream::ZipStreamReader`, and `zip::unstable::read::ZipIterable`. This preserves backwards compatibility with 9.0.0 because local file header (LFH) and central directory file header (CDFH) discrepancies also serve legitimate purposes—such as renaming or suppressing entries with append-only access or reusing payload bytes via `ZipWriter::shallow_copy_file`. Strict validation is planned to become the default in 10.0.0 as a breaking major-version change.
* **Output size and ZIP bombs:** `zip::read::ExtractOptions::with_size_limit` sets no default ceiling, because legitimately large archives and high compression ratios have valid uses and applications relying on OS or container disk quotas expect larger extractions to succeed when those quotas are raised. When configured, `with_size_limit` checks `ZipArchive::decompressed_size()` before extraction (the sum of declared uncompressed sizes; entries using data descriptors return `ZipError::DecompressedSizeUnknown`), and during reading each entry is bounded to its declared uncompressed size by the reader so actual output cannot exceed it. It does **not** bound decoder working memory (RAM), CPU time, or entry counts. Callers remain responsible for OS/container limits on disk, RAM, CPU, and timeouts for legitimately large inputs. By contrast, disproportionate memory allocation (OOM), algorithmic-complexity/CPU DoS, or unexpected panics in release builds triggered by small crafted inputs are in scope.
* **Two-parser / parser-differential pipelines:** Discrepancies between this crate and another ZIP reader are evaluated when they violate a documented or intended strict validation guarantee of this crate. Quirks specific to non-standard third-party ZIP parsers are out of scope.
* **Legacy formats and cryptography:** `ZipCrypto` and legacy compression codecs exist only for format compatibility. `ZipCrypto` is cryptographically weak and provides no authentication. Per the crate's API documentation on `ZipArchive::by_index_decrypt` and `ZipArchive::by_name_decrypt`, the cryptographic implementation has not undergone an independent correctness review and should not be assumed to resist dedicated attacks.
* **Unstable APIs and non-default features:** APIs under `zip::unstable` (including `ZipStreamReader` and `ZipIterable`) and Cargo features disabled by default are in scope, but they carry lower triage priority and are scored with their extra opt-in preconditions in mind.
* **Extraction atomicity and destination directory:** Per `ZipArchive::extract`, filesystem extraction (including applying permissions) is not atomic and does not protect against another process concurrently modifying the destination directory during extraction. Callers should extract into a private directory not concurrently writable by untrusted actors.

## Out of scope

The following are generally handled as normal public issues or closed without a security advisory or CVE:

* The intentional 9.x defaults and security boundaries described above (`enforce_header_consistency` disabled by default; unbounded extraction output when `with_size_limit` is unset, or streaming entries directly without caller-imposed limits such as `Read::take`; concurrent modification of the destination directory during extraction; non-standard third-party parser quirks) and known weaknesses of `ZipCrypto`.
* Vulnerabilities in actively maintained upstream dependencies, which should be reported to the dependency's maintainers. Issues in unmaintained dependencies may still be reported here.
* Speculative or theoretical reports lacking a minimal reproducible PoC, affected version, and concrete impact, as well as raw or unverified automated/AI scanner outputs. Reporters must personally compile and run their PoC against the affected version before submitting.
* Non-security style, ergonomics, documentation mismatches, or general performance improvements.
* Issues that affect only `master` or prerelease versions (once confirmed not to affect any published stable release, maintainers handle them as public issues or PRs).

## Reporting and triage

* **All suspected security vulnerabilities:** Submit a private report at https://github.com/zip-rs/zip2/security/advisories/new. Please do **not** open a public issue for a suspected security bug unless you have confirmed it does not affect any published stable release on crates.io.
* **Bugs confirmed to affect only `master` or a prerelease:** If we (or you) verify that no published stable release is affected, the issue is handled publicly at https://github.com/zip-rs/zip2/issues without a security advisory or CVE, since prerelease and tip-of-master builds are not expected to be hardened and public collaboration speeds up fixes.

To help triage move quickly, please include:

* The affected release version (or commit hash) and required Cargo feature flags.
* A minimal, self-contained, harmless PoC (ideally a single Rust unit or integration test) that you have compiled and run against the affected version.
* A concise summary of the impact and realistic preconditions.

There is no fixed 7-day or 30-day response or fix timeline. Reports are prioritized based on real-world risk, report quality, and maintainer availability.

## Maintainer discretion

Maintainers make the final determination on:

* Whether a report is tracked as a private security advisory or as a regular public bug.
* Severity and CVSS vector/score. Reporter-suggested scores are treated as non-binding input and adjusted to reflect the realistic threat model and preconditions.
* Whether a CVE is requested. Not every accepted draft advisory warrants a CVE.
* Remediation approach and release timing.

## Duplicates, overlap, and credits

* Each advisory tracks a single root cause.
* Normally, the first valid report for a root cause becomes the primary advisory. If a different report's fix is merged or published first for operational reasons, the earlier verifiable reporter is credited (for example, as a co-reporter) on the published primary advisory.
* Reports that combine distinct findings are split where they overlap so each unique root cause is tracked separately.
* Credit roles (`reporter`, `remediation_developer`, `remediation_reviewer`) reflect actual contributions.

## Disclosure and coordination

* We aim to keep verified vulnerabilities affecting a published stable release private (unless already publicly known) until a fixed non-prerelease version is published on crates.io. We ask reporters to withhold public disclosure and exploit details until then.
* Because fixes land in a public git repository and on crates.io, there is no fixed post-release embargo period. Advisories are typically published alongside or shortly after the fixed release.
* If a downstream user facing concrete risk requests short-term coordination before full details are published, maintainers will accommodate it on a best-effort basis where practical.

## Safe usage summary

When processing untrusted archives in 9.x:

* Enable strict header consistency via `ZipReadOptions::enforce_header_consistency(true)` (or `ZipReadOptions::header_consistency_mode(Some(HeaderConsistencyMode::Full))`), `zip::read::ExtractOptions::enforce_header_consistency(true)`, or `ZipArchive::validate_header_consistency()`.
* When using `zip::unstable::stream::ZipStreamReader` or `zip::unstable::read::ZipIterable`, enable `enforce_header_consistency(true)` and note that `ZipStreamReader::visit` yields entries before the central directory at the end of the stream can be checked.
* Configure `zip::read::ExtractOptions::with_size_limit(...)` to bound total extraction output, and apply OS or container limits for memory, CPU, disk usage, and timeouts.
* When archive-level encryption is required, prefer AES-256 over `ZipCrypto`. Note that ZIP AES leaves filenames and entry metadata unencrypted, verifies HMAC authentication only at EOF, and this crate's cryptography has not been independently audited. For high confidentiality requirements, encrypt the archive externally (for example, with `age` or GPG).
* When reading AES-encrypted entries into memory, prefer `ZipFile::read_to_end_authenticated` (with `rollback_on_error = true`) so authentication failures roll back the output buffer; note that it reserves the entry's declared uncompressed size up front, so validate or cap `ZipFile::size()` first on untrusted inputs.

## No yanked versions

Previous versions of this policy called for yanking affected versions from crates.io. However, this proved to be too disruptive in the case of [GHSA-vv5m-jxxh-4627](https://github.com/zip-rs/zip2/security/advisories/GHSA-vv5m-jxxh-4627) and [GHSA-4v9h-p7m9-rh26](https://github.com/zip-rs/zip2/security/advisories/GHSA-4v9h-p7m9-rh26) because those vulnerabilities affected a wide range of versions, and is not recommended by the [Cargo yank documentation](https://doc.rust-lang.org/cargo/commands/cargo-yank.html). Thus, versions will no longer be yanked based on security vulnerabilities.

## Disclaimer

As stated in the project license, this software is provided "as is", without warranty of any kind, express or implied.
