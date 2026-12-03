# Aegis Shield

**A cross-platform defensive security suite for Windows and Linux.**

Aegis Shield is an open-source security project designed to provide malware detection, filesystem protection, network monitoring, and browser security through a modular architecture.

## Features

- File and directory scanning
- Signature-based threat detection
- Heuristic analysis
- Real-time filesystem monitoring
- File quarantine management
- Network protection
- Firefox and Chrome browser extensions
- Cross-platform desktop interface
- Command-line interface

## Supported Platforms

- Windows
- Linux

## Technologies

- C
- C++
- Assembly
- C--(written by el GPT)
- CMake
- Qt 6
- SQLite

## Project Structure

| Directory | Description |
|---|---|
| `core/` | Main engine |
| `scanner/` | File scanning |
| `detection/` | Threat detection |
| `protection/` | Security monitoring |
| `quarantine/` | Isolated file storage |
| `network/` | Network protection |
| `browser/` | Browser extensions |
| `platform/` | OS-specific implementations |
| `gui/` | Desktop interface |
| `cli/` | Command-line interface |
| `database/` | Local databases |
| `languages/` | Language-specific components |
| `tests/` | Automated tests |

## Building

Aegis Shield uses CMake.

```bash
cmake -S . -B build
cmake --build build --parallel
```

Run tests:

```bash
ctest --test-dir build --output-on-failure
```

## Development Status

**Version:** 0.1.0

**Status:** Early development

## License

See `LICENSE` for licensing information.

## Disclaimer

Aegis Shield is an independently developed defensive security project. It is currently experimental and should not be relied upon as the sole protection for any system.