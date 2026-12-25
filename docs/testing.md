# Try Rootvault with a disposable vault

> [!WARNING]
> No human has reviewed the code. We strongly advise against using Rootvault as your password manager. Use made-up data even for a short test.

## A local round trip on Linux

Use a disposable OS account or virtual machine. From the repository root, build the terminal UI with Rust and Cargo. The default build needs TPM 2.0 development libraries. For a test without TPM support, append `--no-default-features` to the build command.

```sh
cargo build --locked --release -p rootvault-tui
```

Run the following in a fresh Bash shell. Keep it open for the entire test.

```bash
umask 077
trial=$(mktemp -d) || exit 1
export ROOTVAULT_HOME="$trial/device"
mkdir "$trial/store"
printf 'Choose this local vault folder: %s\n' "$trial/store"
./target/release/rootvault-tui
```

1. Create a vault in the printed folder. Choose a unique throwaway master password. Decline optional integrations.
2. Press `n` and create a Login named **Demo** with URL `https://example.org` and username `alice`. Invent a password and save.
3. Search for `Demo` with `/`. Press `e`, change the username to `bob` and save. Use `?` for keyboard help.
4. Quit and run `./target/release/rootvault-tui` again in the same shell. Unlock and check that **Demo** shows `bob`. If setup starts again, check the shell and `ROOTVAULT_HOME` before creating another vault.

The device directory holds local state. The store holds the vault files that devices can share. Copying the store alone does not reproduce an enrolled device. This walkthrough checks local persistence only.

## Where data can leave the test

| Action | What to watch for |
| --- | --- |
| Copy a field | Clipboard managers and other apps may retain a copy after Rootvault clears it. |
| Export | JSON and CSV contain plaintext. An encrypted `.rootvault` export also needs protection. Keep all exports in the disposable environment. |
| Enable Wi-Fi integration | Desktop clients can read saved networks or change network settings. Leave both directions off. The Android app suggests the networks of a vault to Android by default (vault menu, Wi-Fi networks). Invent the names and passwords. |
| Enable autofill | Use a separate browser profile or Android emulator. Keep real sites, sessions and logins out of the test. |
| Run `rootvault audit --breaches` | This contacts Have I Been Pwned with password hash prefixes. Skip it for local testing. |
| Connect a remote store | The provider can observe access times and file sizes. Use the [remote test guide](test-stores.md) with a dedicated account. |

## Finish

Quit Rootvault. Check the path with `printf '%s\n' "$trial"` and remove only that temporary directory after the test. Close the shell to discard its settings. Destroy the disposable environment if you enabled integrations. Setting `ROOTVAULT_HOME` alone does not isolate your clipboard, network, browser or desktop services.

If you accidentally used a real secret, replace it at the issuing service and revoke any exposed sessions or keys. Deleting a test item cannot remove copies from exports, history or other devices.
