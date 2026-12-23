# Security policy

**No human has reviewed the Rootvault code. We strongly advise against using it as your password manager at this stage.** This applies to every client, including signed test builds. Automated checks and the reviews by AI agents described in the [development history](DEVELOPMENT_HISTORY.md) do not establish that Rootvault is safe.

## Testing

Use a disposable environment, a new local vault and invented credentials. Keep your existing password manager. Avoid real passwords, recovery codes, private keys, vault exports and cloud credentials. Use a separate browser profile for extension tests and an emulator for Android tests.

The [local walkthrough](docs/testing.md) explains how to keep device state and vault files separate, what integrations can expose and how to finish a test.

## If you shared real data by accident

Stop sharing the affected file or link. Revoke exposed tokens and sessions and replace any affected passwords or keys at their source. If a vault or export was shared, consider the secrets inside it potentially exposed. Removing an attachment or making a repository private cannot recall copies others already obtained.

When notifying maintainers, identify the affected location and time privately. Do not send the secret itself. For signing material, contact the maintainers before changing distribution keys so they can plan how existing installations will receive updates.

## Reporting a vulnerability

If GitHub offers **Report a vulnerability** on the [Security tab](https://github.com/rootvaultapp/rootvault/security), use it to contact the maintainers privately. Include the affected commit or build, platform, expected behavior and steps to reproduce with synthetic data.

If private reporting is unavailable, open an issue asking for a private contact channel. Keep the issue free of vulnerability details. Never attach real vaults, credentials or unredacted logs, even in a private report.
