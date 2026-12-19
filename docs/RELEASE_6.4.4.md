# RadiusStack 6.4.4

Compared with 6.4.3:

- Backup & Restore validates first and enters in-place maintenance automatically after explicit confirmation. It checks the first-party RadiusStack services and their mounts, not unrelated containers. The portal uses shorter confirmation feedback and compact help for backup and restore options.
- If a passphrase-protected PKI archive is valid but the original EAP-TLS wrapping or RadSec encryption key is unavailable, an explicitly confirmed recoverable-data restore can omit the affected PKI. It does not decrypt that PKI or recover those keys. Ordinary eligible data and eligible SAML material can still be restored; reprovision affected certificates and credentials before using those listeners. Cleartext private sections still require matching original keys. Bad passphrases, invalid archives and unrelated safety checks still fail closed.
- phpMyAdmin is off by default. Explicit opt-in uses its built-in MariaDB login, not a preconfigured account. The two managed Compose fragments are installed by the updater. Site-only Compose overrides stay outside the release.
- The updater verifies that MariaDB kept the same container, image, start time and mounts; Docker returning those mounts in a different order no longer aborts an upgrade.
- The setup sample omits the legacy SAML bootstrap block; configure SAML in the portal. The generated Documentation page describes these changes.

This release introduces no database migration. Preserve `.env`, private overlays, wrapping keys, and pinned database settings. See [upgrade instructions](UPGRADE.md) for the checksum-verified local-archive path. Use the separately extracted 6.4.4 updater, not an older installed updater. Do not use GitHub-download mode until the exact tag, asset and trusted digest are published and verified.
