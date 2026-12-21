# RadiusStack 6.4.6

Source release for fresh installations and upgrades from 6.4.5. No new database migrations.

- JSON restore preserves EAP-TLS credential assignments when the backed-up user identity matches. Users created after the backup and absent from it are removed with their credential assignments; a conflicting reassignment is refused rather than silently relinking credentials.
- Certificate-inclusive JSON restore accepts archives from servers with different listener names or IP addresses, whether the target is fresh or already in use. Restore still checks certificate/key integrity. It does not change target listener settings or reissue certificates: verify that your clients trust the restored certificate and use an identity it covers.
- An explicitly approved single-file read-only mount lets a local Global super-admin with Settings write access include the full encrypted deployment `.env` in a one-off manual JSON download. A backup passphrase (minimum 4 characters) is required and also protects the certificate section if selected. It is disabled by default; schedules and ordinary downloads are unchanged, and application restore ignores the reference. Use the packaged offline extractor to recover it to a new owner-only file.
- The in-app documentation covers these changes. The standard Compose setup still leaves phpMyAdmin off unless explicitly enabled.

See [the upgrade guide](UPGRADE.md), [the portable backup guide](PORTAL_PKI_JSON.md), and [the deployment reference guide](LOCAL_JSON_BACKUPS.md). Do not use GitHub-download mode until the exact 6.4.6 tag, release asset and trusted digest have been published and independently verified.
