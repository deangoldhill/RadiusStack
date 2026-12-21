# RadiusStack 6.4.7

Source release for fresh installations and upgrades from 6.4.6. No new database migrations.

- Optional encrypted deployment `.env` reference: use one manual backup passphrase (minimum four characters; prefer a long, unique one) for the reference and any included certificates. No proxy or source-IP configuration is needed. The reference still requires an explicit, single-file read-only Compose mount and a local Global super-admin with Settings write access. Ordinary and scheduled exports are unchanged. Restore ignores the reference; the packaged offline extractor preserves exact bytes and accepts the original passphrase for older archives.
- Certificate-inclusive JSON restore automatically selects fresh recovery or in-place maintenance for both uploads and stored backups. The ordinary destructive confirmation, HA and role checks, recovery safeguards, and existing in-place consent and restart controls remain. No replacement phrase is needed.
- EAP-TLS enrolment can issue and redeem same-origin links on a direct HTTP IP. Prefer HTTPS; use HTTP only on a trusted, isolated management network. CA setup gives actionable diagnostics without changing key formats, trust, or authorizations.
- The revisioned launcher checks canonical GitHub `main` on each online invocation, hands off to a newer verified launcher, and never installs an older archive's bundled updater. Legacy installations need the new launcher once. Explicit `--archive` skips GitHub entirely; Docker may still need network access. Online upgrades are unavailable until compatible `main` and the exact target release asset and digest are published.

See [the upgrade guide](UPGRADE.md), [backup and restore](PORTAL_PKI_JSON.md), [deployment reference](LOCAL_JSON_BACKUPS.md), and [EAP-TLS](EAP_TLS.md).
