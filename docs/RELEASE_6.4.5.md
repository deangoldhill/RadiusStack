# RadiusStack 6.4.5

Source release for fresh installations and upgrades from 6.4.4. No new database migrations.

- Certificate-inclusive manual and scheduled JSON exports now support recovery on a replacement host without its predecessor’s `.env`, HA token, JWT secret, or certificate-wrapping keys. The restore validates eligible certificate material and protects it with the target’s configured keys. This is not a full-server, physical database, or client-held private-key backup.
- Protect the private section with a passphrase. An unprotected private section requires explicit consent; existing unencrypted certificate-inclusive schedules must be reconfirmed before writing the new format.
- Existing protected legacy backups retain selective recovery. For old unencrypted backups without the required original inputs, the separate explicit recoverable-data mode preserves eligible ordinary data and SAML while disabling both EAP-TLS and RadSec. Configuration-only imports that would enable RadSec without a compatible tenant CA are refused before changes.
- The bootstrap-capable updater compares the installed/running copy, upstream `main`, and the checksum-verified target release. The target archive owns the upgrade; upstream `main` is never executed as the downloaded updater. Older installed copies require the one-time launcher or a separately extracted target updater.
- Upgrades wait for the target FreeRADIUS image’s actual listener readiness check, not just a live startup shell. If the listener cannot become ready, the updater stops writers and restores the previous source. SQL is not rolled back.
- The setup wizard, opt-in phpMyAdmin (off by default), and the existing site configuration and Compose override order are retained.

Read [the upgrade guide](UPGRADE.md), [the updater bootstrap note](UPGRADE_BOOTSTRAP.md), and [the portable backup guide](PORTAL_PKI_JSON.md). Do not use GitHub-download mode until the exact 6.4.5 tag, release asset and trusted digest have been published and independently verified.
