# Aegis Shield

**A cross-platform defensive security suite for Windows and Linux.**

Aegis Shield is an independently developed security-engineering project. Its goal is to grow into a modular endpoint-protection platform with file scanning, threat intelligence, quarantine, system monitoring, and operator tooling.

> **Development status:** early development. The current scanner provides SHA-256 exact-match detection against a user-supplied local signature database. It is not a complete antivirus product and must not be relied upon as the sole protection for a device.

## Implemented

- Cross-platform CMake build for Windows and Linux.
- Platform and host-environment identification.
- Bounded file reads with explicit error reporting.
- Basic file-format identification (PE, ELF, ZIP, PNG, JPEG, PDF).
- SHA-256 hashing with known-answer test vectors.
- In-memory SHA-256 signature database.
- Strict, atomic loading of tab-separated signature files.
- File scanning with explicit `UNKNOWN`, `CLEAN`, `THREAT`, and `ERROR` outcomes.
- Command-line scanner with human-readable and JSON output.
- Bounds-checked PE and ELF static analysis: architecture, bitness, entry point, PE sections, ELF load segments, and structural warning flags.
- Structural PE and ELF anomalies produce a `SUSPICIOUS` result even when no signature database is loaded.
- Linux and Windows CI builds with automated tests.

A `CLEAN` result currently means only that the file's exact SHA-256 digest did not match an entry in the loaded database and no supported structural warning was raised. It is not a claim that the file is benign. With no signatures loaded, scans remain `UNKNOWN` unless the PE structural checks raise a `SUSPICIOUS` result.

## Planned

- Signed and versioned signature-database updates.
- Expanded static analysis for additional executable formats and ELF edge cases.
- More research-backed, explainable heuristics with calibrated severity (the current PE score is a structural-warning count, not a probability).
- Quarantine with integrity checks, access controls, and safe restore.
- Recursive directory scanning and exclusion policies.
- Real-time filesystem monitoring.
- Desktop interface and operational telemetry.
- Fuzzing, sanitizer builds, performance benchmarks, and expanded platform tests.

## Project layout

| Directory | Purpose |
|---|---|
| `core/` | Core lifecycle and public status API |
| `platform/` | Windows/Linux platform abstraction |
| `scanner/` | File reading, format identification, hashing, signatures, scan results |
| `cli/` | Command-line scanner |
| `tests/` | Automated regression and API tests |
| `.github/workflows/` | Continuous integration |

## Build

Requirements: CMake 3.20+ and a C++20 compiler.

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Debug
cmake --build build --parallel
ctest --test-dir build --output-on-failure
```

On multi-configuration generators (such as Visual Studio), build and test with the Debug configuration:

```sh
cmake --build build --config Debug --parallel
ctest --test-dir build -C Debug --output-on-failure
```

## Command-line scanning

```sh
aegis scan --database signatures.txt suspicious-file.bin
aegis scan --database signatures.txt --json suspicious-file.bin
aegis scan --database signatures.txt --max-size 10485760 suspicious-file.bin
```

Exit codes: `0` = no exact signature match in a non-empty database, `1` = threat/suspicious result, `2` = invocation or scan error, and `3` = unknown result (for example, an empty database).

## Signature database

The current format is UTF-8 text with one entry per line:

```text
# SHA-256 digest<TAB>threat name
<64 hexadecimal characters><TAB><printable threat name>
```

Blank lines and lines beginning with `#` are ignored. Duplicate hashes, malformed entries, invalid names, and oversized lines reject the entire load. A failed load leaves the previously loaded database unchanged.

See [the signature database format](docs/signature-database.md) for details.

## Security and trust model

- Signature databases are local inputs and must come from a trusted source.
- The current format does not authenticate publishers or provide update freshness.
- Exact-hash matching detects only byte-for-byte known samples.
- No file is executed during scanning.
- Unknown, unsupported, oversized, or unreadable files must not be reported as clean.
- Quarantine, real-time protection, and automatic remediation are not implemented yet.

## License

See [LICENSE](LICENSE).
