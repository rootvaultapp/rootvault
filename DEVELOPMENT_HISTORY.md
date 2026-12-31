# Development history

Rootvault was developed in a private repository from 7 November to 24 December 2026. The public repository starts with a snapshot of that work in a single commit. This page describes what came before it.

> [!WARNING]
> **No human has reviewed the code.** AI agents wrote it, and other AI agents did the reviews described below. We strongly advise against using Rootvault as your password manager at this stage.

## Why there is only one commit

The private history has 258 commits. It mixes the code with details of the maintainer's own servers and test accounts, and with working notes that agents left for each other. Publishing it would have exposed those details. Rewriting 258 commits to remove them would have produced a history that never happened. The original is kept privately and can be shown to a security reviewer on request.

Development continues in this repository. Build numbers continue from the private history, so existing test installations keep receiving updates (`tools/release/build-number.sh`).

## Who wrote it

The maintainer set the goals, made product decisions and tested builds with made-up data. AI agents wrote the code, the tests and nearly all of the documentation. Most commits before 25 December name Claude Opus 5.5 as co-author, later ones Claude Opus 5.6. Codex and Gemini agents also contributed, mainly to reviews, fixes and documentation.

## Timeline

| Date (2026) | Milestone |
| --- | --- |
| 7–9 November | Design decisions, format specification, Rust core, command line and terminal UI, TPM binding |
| 10–12 November | First desktop app (GTK) and a test rig that drives it with real input |
| 14–15 November | WebDAV, S3 and SFTP stores, garbage collection, Travel Mode, import and export, Watchtower, secret injection |
| 15–17 November | Security audit of the core by AI agents, and fixes |
| 17–25 November | Android app: biometric unlock, autofill, QR pairing, folders on the phone |
| 4–10 December | Browser extension and native messaging host |
| 6–13 December | Desktop app split into a GNOME and a KDE version |
| 7 December | Functional review of all clients by AI agents, and fixes |
| 13–19 December | Item history with restore, feature parity on Android, Wi-Fi networks, item type switches |
| 20–24 December | Warnings, contributor documentation, preparation of this repository |
| 25 December | Wi-Fi networks for the Android system, Wi-Fi QR codes and paper backups in all apps |
| 24–31 December | Command line, terminal UI and browser extension on Windows, and a native Windows app with installer and signed updates |

## Decisions that shaped the design

[docs/design.md](docs/design.md) has the decisions with their reasons and dates. These had the widest effect:

- **Hybrid cryptography.** Key encapsulation and signatures each combine a classical and a post-quantum algorithm, so an attacker has to break both (§3).
- **Independent sub-vaults for Travel Mode.** The first draft had hidden tiers inside one vault. They were dropped in favor of removing the main vault from the device (§6).
- **Immutable, content-addressed storage.** It lets any plain file store work, and turns rollbacks and forks into visible alerts (§4).
- **Two native desktop apps.** One toolkit did not fit both GNOME and KDE, so they share a crate and have separate interfaces (§9).

## Checks so far

All of these were run by AI agents.

- **Audit of `rootvault-core`, 15–17 November.** `cargo audit`, `cargo deny`, mutation testing (1081 mutants, of which 267 were not caught by the tests at that time), fuzzing of the parsers for untrusted input, and a review by several Gemini agents. Findings had to come with a failing test. Confirmed problems included withheld or deleted chain blocks that raised no alert, fork resolution that looked only at the first block of a branch, and deleted items that could return from a device that had been offline for a long time. The regression tests are in `crates/rootvault-core/tests/audit_*.rs`, the fuzz targets in `crates/rootvault-core/fuzz/`.
- **Functional review of all clients, 7 December.** It covered autofill and saving in the browser and on Android, locking and clipboard handling, device enrolment, import and export, and packaging. At the end `cargo test --workspace` reported 353 passed, 0 failed and 8 ignored tests.
- **Two-device sync tests** against SFTP, Backblaze B2, Koofr and Nextcloud (`tools/store-e2e/`).

## What has not been done

- No human has reviewed the design, the cryptography or the implementation.
- No independent security audit has taken place. Agents of the same kind that wrote the code also checked it, so they may share its blind spots.
- Dependencies were checked against advisory databases. Their source code was not reviewed.
- The Android app was tested automatically only on an emulator. Hardware-backed SSH keys, physical power loss and long-term use on many devices were not tested systematically.
- There is no continuous integration yet.

Before anyone recommends Rootvault for everyday use, people with the right expertise need to review the design and the code, including recovery and release tooling, and their findings need to be fixed and verified.
