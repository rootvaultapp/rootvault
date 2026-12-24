# Contributing to Rootvault

Rootvault is experimental. No human has reviewed the code. We strongly advise against using it as your password manager. Start with a [disposable local vault](docs/testing.md).

## Report a problem

For possible security issues, follow the [private reporting instructions](SECURITY.md). For an ordinary bug, include the commit or build, client, OS version, steps with fake data, expected result and actual result. For sync bugs, include the backend type and the sequence of edits on each device. Replace hostnames and account names with examples.

Reproduce the problem with invented data before taking screenshots. Leave out vault files, exports, QR codes, pairing files, clipboard contents, tokens, private URLs and raw logs. Review terminal prompts and window titles for usernames and paths.

## Make a change

Read the [design decisions](docs/design.md) before changing cryptography, storage or sync. Check the [format specification](docs/format.md) for compatibility. Describe any effect on older clients and existing vaults. Add a regression test for a bug fix.

Run the checks relevant to the change from the repository root. The full workspace requires both desktop toolchains described in the [README](README.md#desktop-apps-linux).

```sh
git diff --check
cargo test --locked -p rootvault-core
cargo test --locked --workspace
```

| Area | Additional instructions |
| --- | --- |
| Desktop interaction | [GUI test rig](tools/gui-test/README.md) |
| Android and autofill | [Android build and emulator tests](android/README.md) |
| Windows app (in development) | [Windows build and tests](windows/README.md) |
| Browser extension | [Build, unit tests and end-to-end tests](browser/README.md) |
| Cloud sync | [Two-device tests](docs/test-stores.md) on dedicated infrastructure |

In the pull request, explain the user-visible change, list checks you ran and identify gaps such as untested platforms. Use dummy data in fixtures. Review the staged diff and commit identity before pushing. Publishing signed builds is a separate maintainer operation.
