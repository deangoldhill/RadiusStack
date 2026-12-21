# RadiusStack 6.4.8

Source release for fresh installations and upgrades from 6.4.7. No new database migrations or Compose settings.

- In Settings, a local Global super-admin with Settings write access on the primary can optionally include an encrypted snapshot of selected environment values already passed to the API. No host `.env` mount, enable flag, or proxy is required. Direct HTTP works, but use HTTPS on untrusted networks.
- The manual checkbox is unchecked by default. Use the same passphrase as for included certificate material (at least four characters; use a strong, unique passphrase). Ordinary and scheduled backups do not include the snapshot. The new attachment preserves exact values, including empty strings, and omits unset and non-allowlisted variables. It is not a copy of the host `.env`.
- Restore never applies the attachment. The offline extractor writes the current format as JSON and preserves the original file bytes for legacy attachments. The old opt-in Compose include is retained as a no-op for compatibility.

See [the upgrade guide](UPGRADE.md) and [local JSON backup documentation](LOCAL_JSON_BACKUPS.md).
