# SHA-256 signature database format

Aegis Shield currently supports a small, local text format for exact-file hash matching.

## Encoding and records

The file is UTF-8 text. Each non-comment record contains exactly two fields separated by one horizontal tab:

```text
<sha256-hex><TAB><threat-name>
```

- `sha256-hex` is exactly 64 hexadecimal characters.
- Uppercase and lowercase hexadecimal are accepted; values are normalized internally.
- `threat-name` is 1–128 printable ASCII characters.
- Blank lines and lines whose first character is `#` are ignored.
- Lines longer than 512 bytes are rejected.
- The current implementation accepts at most 100,000 records.
- Duplicate digests are rejected.

The file loader is atomic: it parses into a temporary database and replaces the active contents only after the complete file has been read and validated. An invalid file does not partially replace the active database.

## Detection semantics

Aegis computes SHA-256 over the exact bytes read from a file and looks up the resulting digest.

- A match produces `AEGIS_SCAN_THREAT` and returns the associated threat name.
- A non-match in a non-empty database produces `AEGIS_SCAN_CLEAN`, meaning only that no exact digest in that database matched.
- A missing or empty database produces `AEGIS_SCAN_UNKNOWN`.
- File access, size-limit, hashing, or lookup failures produce `AEGIS_SCAN_ERROR`.

A hash database cannot detect modified variants, previously unseen threats, or malicious behavior. It is one detection layer, not a complete antivirus engine. A future release should add authenticated database distribution, versioning, rollback protection, and independently reviewed signature provenance.
