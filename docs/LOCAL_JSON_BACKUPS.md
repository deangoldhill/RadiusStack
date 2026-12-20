# Automated local JSON backups

The **Platform Settings → Database Backup & Restore** section supports multiple local backup jobs in addition to its existing manual JSON export and import. These are the application's normal JSON backups: configuration, accounts, RADIUS objects, and optionally accounting/authentication/audit logs. They are **not** a MariaDB dump, a code archive, or the upgrade script's pre-upgrade snapshot.

Each job has a name, a schedule, a backup type (`full` or `partial`), an enabled state, and a count of successful backups to retain. A full JSON backup includes accounting, authentication, and audit logs. A partial JSON backup uses separate switches for those log categories. The page shows jobs, their status and next/last run times, and stored backups. A global super-admin with settings write permission can run a job manually, download a stored JSON file, or select one for restore. Restoring can overwrite existing application records and requires explicit confirmation. The existing manual upload/download controls remain available.

## Storage and scope

- Backups are local to the node's dedicated persistent backup volume. They are **not synchronized to the HA peer**. Copy the downloaded JSON to another protected location if host loss is in scope; retention alone is not disaster recovery.
- Only the primary runs jobs and permits job edits/restores. After promotion, review the node-local backup inventory before relying on its history.
- The files contain sensitive material, potentially including administrator credentials/API keys, RADIUS/NAS secrets, and log data. Restrict host and volume access and handle downloaded files as secrets.
- Retention is per job and counts successful saved backups; lowering a job's retention takes effect after its next successful backup. A failed backup must not cause older backups to be deleted. Deleting a job preserves existing files as unassigned backups, which can still be downloaded/restored.
- Scheduled exports read configuration and bounded pages of accounting/authentication/audit logs from one consistent MariaDB snapshot. Files are written and checksummed incrementally, with the same **700 MB (700,000,000 byte)** ceiling as uploaded restores. Oversized or failed jobs remove their temporary file and leave previous backups intact. Stored downloads and restores verify the checksum and stream the file rather than buffering it in memory. Existing JSON restore semantics still apply. These files do not replace the upgrade script's database-and-code safety backup or a tested off-host recovery plan.

## Optional one-off deployment `.env` reference

Current portable application backups and backup jobs do not require a copy of the old `.env`. Restore uses the target deployment's configuration and keys; older nonportable certificate archives have separate recovery requirements. The optional reference is for offline disaster-recovery review only: restore never opens it, requests its passphrase, writes `.env`, applies settings, or returns its contents. Scheduled and saved server-side backups do not support this option.

The checkbox **Include encrypted .env reference** starts unchecked for each manual download. It includes the **exact bytes of the single file** approved by the deployment administrator (1 byte to 256 KiB). It does not collect shell/process environment variables, Compose overlays or override values, private portal key files, other external secrets or the rest of the server. Preserve those separately. Use a unique, randomly generated passphrase (at least 16 characters, at most 1024 UTF-8 bytes), stored separately from the archive. The reference is always encrypted: the version-1 section uses salted scrypt and AES-256-GCM, separately from any certificate section. No other part of the archive is encrypted by the reference passphrase. Archive size is limited to 700,000,000 bytes; an oversized streaming download fails, so use a partial backup without large logs if needed.

### Enable only on an approved private management deployment

The default Compose configuration does not mount any `.env` inside the API. Enabling the checkbox in the browser does not enable server-side access. Separately approve the file and ingress at deployment time. Keep the option disabled if the API cannot distinguish a dedicated private HTTPS management ingress from a public/shared portal proxy. In particular, do not allowlist a shared `web_ui` upstream if it also forwards requests from public ingress. Do not allow direct public access to the API container/port. The API checks the **actual immediate TCP peer IPv4 address**, not `X-Forwarded-For`, and still requires a local Global super-admin with Settings write access on the configured/current primary. Only the existing authenticated manual backup POST supports inclusion; certificate-only backups and other routes keep their existing access controls.

If these conditions are met, retain your existing site Compose files and explicitly add `-f docs/deployment-env-reference.compose.yml` to the primary's Compose file list. Provide `RADIUSSTACK_BACKUP_ENV_SOURCE` as the absolute host path of the single approved regular file, and `RADIUSSTACK_BACKUP_ENV_MANAGEMENT_PEER` as the fixed IPv4 address of the dedicated private management proxy as seen by the API. The override binds only that file, read-only, to `/run/radiusstack-backup.env`; it does not read the repository, a secret directory or the Docker socket. Use owner-only permissions such as `0600`, or `0640` with a deliberately scoped group if required by the API UID/GID. Do not loosen deployment permissions to make it readable. Do not log, record, cache or mirror backup request bodies or responses at a proxy. If the host file is atomically replaced during rotation, recreate the opted-in API with the new bind so it does not keep capturing the previous inode. Remove the override and recreate the API to disable access.

Before approving real use, test with a synthetic file over the dedicated ingress. Verify the authorized download succeeds and the same request through every public/alternative ingress is denied, including with forwarded-IP headers. Confirm the API has no direct public route and intermediaries do not buffer/cache or record bodies. Do not mount a real secret file until those checks pass; if they cannot pass, keep the deployment `.env` in separate offline secret storage instead.

### Recover a copy offline

On a trusted offline Linux machine with Node.js 24 and the RadiusStack API dependencies (`npm ci --prefix api` during preparation), choose a new output filename in a private directory. Run as an unprivileged local user in an interactive terminal:

```sh
node api/extract-env-reference.js /path/to/backup.json /private/recovery/review.env
```

Enter the reference passphrase at the hidden prompt; do not pass it as an argument or store it with the archive. Extraction verifies the authentication tag before writing any plaintext, publishes a new `0600` file atomically without overwriting anything, and never prints its contents. Do not run this from within an automated restore or use the recovered file as live configuration without reviewing it. The reference is not a signature over the application backup and does not establish deployment provenance.

## Operational validation before deployment

Check fresh-install and existing-install schema migrations; verify the API backup volume survives an image rebuild/recreate; create multiple jobs and check independent retention; simulate a failed export and confirm the previous backups remain; download and parse a saved file; restore a selected disposable snapshot and compare with the ordinary JSON import result; confirm a secondary neither runs jobs nor accepts writes; and test authorized/unauthorized requests to all new routes. Do not test restores against production data without a separate recovery plan.
