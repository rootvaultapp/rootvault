# Testing sync with remote stores

> [!WARNING]
> No human has reviewed the code. We strongly advise against using Rootvault as your password manager. Use invented vault data and disposable test infrastructure.

Start with the [local walkthrough](testing.md). Remote tests make actual network requests and leave files on the server. Only use storage you control and have set aside for testing. Never use your personal cloud account or an existing vault.

## Configure one backend

The [runner](../tools/store-e2e/run.sh) accepts the following names. Replace the example hosts and paths with your own. Keep credentials out of URLs.

| Argument | Locator variable and example | Other variables |
| --- | --- | --- |
| `sftp` | `SFTP_LOCATOR=sftp://test-host/~/vault-tests` | An SSH alias with a verified host key and noninteractive key authentication |
| `b2` | `B2_LOCATOR='s3://test-bucket/vault-tests?endpoint=https://s3.example.org&region=test-region'` | `B2_KEY_ID`, `B2_APP_KEY` |
| `koofr` | `KOOFR_LOCATOR=https://app.koofr.net/dav/Koofr/vault-tests` | `KOOFR_USER`, `KOOFR_APP_PASSWORD` |
| `nextcloud` | `NEXTCLOUD_LOCATOR=https://cloud.example.org/remote.php/dav/files/test-user/vault-tests` | `NEXTCLOUD_USER`, `NEXTCLOUD_APP_PASSWORD` |

Set the variables in a private shell file outside the checkout with mode `0600`. Set `ROOTVAULT_TEST_STORES` to its absolute path. The default is `~/.local/share/rootvault-test/credentials.env`. The runner **executes** this file as shell code. Use only a file you wrote and trust.

Use a bucket-scoped key or a revocable app password. Keep two-factor authentication enabled. The runner passes credentials as process arguments to its helper. Run it on an isolated test machine where other users cannot inspect those arguments. Avoid shell tracing and shared CI logs.

## Run and interpret the test

From the repository root, select the configured backend explicitly. Omitting the argument starts all four in parallel.

```sh
tools/store-e2e/run.sh nextcloud
```

The runner builds the debug CLI and sets up two temporary device directories with test-only unlock settings. Device A creates a vault and approves B. Each device adds an item, then both edit different items before syncing. The [test script](../tools/store-e2e/e2e.sh) checks that the edits propagate, runs `status` and finishes with `gc --dry-run`. Look for a final `PASS` and check for alerts even on success. This does not test concurrent edits to the same field or recovery from a lost device.

## Additional manual checks

- With a fresh test vault, disconnect one device, edit on both, reconnect and inspect the resulting item history on both devices.
- Revoke a disposable app password. Check that the client reports failed uploads and preserves local changes. Stop retries before testing with a replacement credential.
- Test Nextcloud browser authorization separately with a dedicated account. The automated test uses WebDAV with an app password.
- Record transient failures separately from persistent ones. Past tests observed empty reads during Koofr uploads and temporary HTTP 423 responses on Nextcloud. If an integrity alert persists, stop and preserve the test setup for investigation.

## Clean up

The script leaves local device directories and a remote `e2e-<timestamp>` folder. Match the paths to the run before removing them. Check the provider's trash and retained object versions too. Revoke test credentials and browser grants when finished. Share only redacted results as described in [CONTRIBUTING.md](../CONTRIBUTING.md).
