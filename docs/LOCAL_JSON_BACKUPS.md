# Automated local JSON backups

The **Platform Settings → Database Backup & Restore** section supports multiple local backup jobs in addition to its existing manual JSON export and import. These are the application's normal JSON backups: configuration, accounts, RADIUS objects, and optionally accounting/authentication/audit logs. They are **not** a MariaDB dump, a code archive, or the upgrade script's pre-upgrade snapshot.

Each job has a name, a schedule, a backup type (`full` or `partial`), an enabled state, and a count of successful backups to retain. A full JSON backup includes accounting, authentication, and audit logs. A partial JSON backup uses separate switches for those log categories. The page shows jobs, their status and next/last run times, and stored backups. A global super-admin with settings write permission can run a job manually, download a stored JSON file, or select one for restore. Restoring can overwrite existing application records and requires explicit confirmation. The existing manual upload/download controls remain available.

## Storage and scope

- Backups are local to the node's dedicated persistent backup volume. They are **not synchronized to the HA peer**. Copy the downloaded JSON to another protected location if host loss is in scope; retention alone is not disaster recovery.
- Only the primary runs jobs and permits job edits/restores. After promotion, review the node-local backup inventory before relying on its history.
- The files contain sensitive material, potentially including administrator credentials/API keys, RADIUS/NAS secrets, and log data. Restrict host and volume access and handle downloaded files as secrets.
- Retention is per job and counts successful saved backups; lowering a job's retention takes effect after its next successful backup. A failed backup must not cause older backups to be deleted. Deleting a job preserves existing files as unassigned backups, which can still be downloaded/restored.
- Scheduled exports read configuration and bounded pages of accounting/authentication/audit logs from one consistent MariaDB snapshot. Files are written and checksummed incrementally, with the same **700 MB (700,000,000 byte)** ceiling as uploaded restores. Oversized or failed jobs remove their temporary file and leave previous backups intact. Stored downloads and restores verify the checksum and stream the file rather than buffering it in memory. Existing JSON restore semantics still apply. These files do not replace the upgrade script's database-and-code safety backup or a tested off-host recovery plan.

## NAS records in a configuration-only restore

An ordinary JSON restore (without the private certificate section) adds new NAS records and updates supplied fields on records whose **ID, tenant and NAS address** match. It does not delete NAS records absent from the archive. If a NAS is linked to a RadSec client certificate, credential set, saved passphrase or proxy enrollment, the import keeps that NAS's existing RADIUS shared secret and RadSec enablement flag and applies its other archived NAS fields. It does not replace those RadSec records or certificate files. The restore result reports how many imported NAS records were protected.

An ID that now belongs to a different tenant or address, or an address already used by another NAS in the same tenant, stops the configuration import without committing changes. Reconcile the NAS identities before retrying; use a certificate-inclusive backup for deliberate PKI replacement. If the archive replaces downstream destinations, prior NAS-to-destination links are cleared before any archived NAS links are installed, including on the HA peer.

If the archive enables RadSec for a tenant whose destination CA is missing or invalid, the restore continues and saves that tenant's `radsec_enabled` as `false`. The success warning lists the affected tenant IDs. Tenants with a usable destination CA keep their archived enablement, and no CA or RadSec credential is created, repaired, or replaced by this check. To resume RadSec for an affected tenant, verify or recover its CA before re-enabling it. Existing RadSec clients are not switched to UDP.

On HA, keep the standby out of client service until replay and configuration are verified. An import does not reconcile conflicting NAS identities on the standby or replace its private material. Follow the [HA import workflow](PORTAL_PKI_IN_PLACE.md#ha-import-workflow) for activation.

## Pushbullet application settings

**Every manual and scheduled JSON backup includes readable Pushbullet settings and saved API tokens** for Global and each tenant, even if notifications are disabled. This applies to Full and Partial backups, with or without certificates. The backup passphrase does not encrypt those tokens. Use HTTPS when possible, keep the JSON in access-restricted encrypted storage, and never share it unredacted.

Restore applies the included preferences and encrypts imported tokens using the destination’s `RADSEC_PASSPHRASE_ENCRYPTION_KEY`. It keeps a destination token when the archive omits that scope’s token and keeps all destination Pushbullet settings when an older archive lacks the Pushbullet section. Previously protected private sections remain readable through their existing passphrase-based restore path. See the [deployment migration guide](DEPLOYMENT_ENV_MIGRATION.md) if existing database rows use a separate key.

## Optional one-off encrypted deployment environment variables

Only a **local Global super-admin with Settings write permission** on the configured and current primary can include this attachment. In **Platform Settings → Database Backup & Restore**, select **Include encrypted deployment environment variables** (unchecked by default) for a one-off manual download. No file mount, deployment opt-in, proxy, or other setup is required. Scheduled and saved server-side backups do not support this option.

Enter a backup passphrase of at least 4 characters (maximum 1024 UTF-8 bytes). Use a long, unique passphrase and store it separately from the archive. If certificates are also selected, the same passphrase protects both sections with independent salts and nonces. The environment section is always encrypted using scrypt and AES-256-GCM; certificate-only private sections still permit a blank passphrase with explicit confirmation. The rest of the JSON is not encrypted. Use HTTPS when possible: over HTTP, credentials, the submitted passphrase, and the download travel without transport encryption. Direct HTTP remains supported. The environment attachment has a 256 KiB plaintext limit; the entire backup has a 700,000,000-byte limit.

### Exactly what is captured

The attachment is a JSON object of selected environment variables **as received by the API process**, including effective Compose defaults and overrides. Every value is a string, including explicitly passed empty strings; unset keys are omitted. Names and strings are preserved without trimming, interpolation, or conversion. It is not an original `.env` file and cannot tell how a value was supplied or whether a Compose default was used.

| Scope | API variable names |
| --- | --- |
| Application database and sessions | `DB_HOST`, `DB_USER`, `DB_PASS`, `DB_NAME`, `JWT_SECRET` |
| Server identity, RADIUS and wrapping keys | `SERVER_NAME`, `RADSEC_SERVER_IP`, `RADSEC_SERVER_DNS`, `RADSEC_PASSPHRASE_ENCRYPTION_KEY`, `EAP_TLS_LOCAL_KEY`, `BACKUP_PASSPHRASE_ENCRYPTION_KEY` |
| HA and local defaults | `HA_ENABLED`, `HA_ROLE`, `HA_PEER_IP`, `HA_API_TOKEN`, `TOTP_ISSUER`, `TZ`, `TRUSTED_LOGIN_PROXY_IPS` |
| Administrator SAML configuration | Not included in the environment attachment; configured in the portal and stored in the database. See the private certificate-backup guide for SAML data recovery. |
| Supported setting included only if already passed to the API by an existing override | `API_PORT` (API HA peer port override) |

Standard Compose maps `DB_PASSWORD` to `DB_PASS` and `TIMEZONE` to `TZ`; the JSON uses the **API names only**. Standard `DB_HOST` and `DB_NAME` are literal API service settings. Standard Compose uses the host's `API_PORT` for port publishing, **not** API injection; absent an existing injection, it is not captured. For encrypted scheduled backup passphrases, `BACKUP_PASSPHRASE_ENCRYPTION_KEY` is captured only if it reaches the API through the [site API `env_file` sidecar](PORTAL_PKI_JSON.md#scheduled-backup-passphrase-key) or another existing site injection. Standard Compose does not inject it from `.env`. Historical encrypted attachments extract their original bytes, including any retired keys that were present; the extractor never activates them.

The attachment does **not** include `.env` comments, ordering, duplicate assignments, arbitrary environment variables, the DB root password, published web/database/RADIUS/RadSec ports, DB replication offsets, phpMyAdmin settings, RADIUS-only TOTP settings, external secret files, or other host/container settings. Preserve those separately. Portable restores use the **target** deployment's configuration and keys; older nonportable certificate archives can require the original keys. Ordinary restore never decrypts, asks for a passphrase for, applies, or returns either attachment version.

### Transition from the former file mount

New downloads no longer read `/run/radiusstack-backup.env` or check `RADIUSSTACK_ENABLE_ENV_REFERENCE_BACKUP`. The shipped `docs/deployment-env-reference.compose.yml` is an inert compatibility shim so an existing Compose file list still works. Drop it from the file list when convenient. If you copied those settings to a site override, remove the obsolete mount and flag from your copy and recreate the API through your normal rollout to remove its unnecessary file access. `RADIUSSTACK_BACKUP_ENV_SOURCE` is no longer needed for this feature.

### Recover a copy offline

On a trusted offline Linux machine with Node.js 24 and the RadiusStack API dependencies (`npm ci --prefix api` during preparation), choose a new output filename in a private directory and run as an unprivileged user in an interactive terminal:

```sh
node api/extract-env-reference.js /path/to/backup.json /private/recovery/effective-api-env.json
```

The extractor labels new version 2 attachments as **effective API environment JSON** (not usable as a `.env` file). For a version 1 legacy file attachment, choose an output such as `legacy.env`; the same extractor recovers the original bytes exactly. Enter the shared backup passphrase at the hidden prompt, or the original reference passphrase if the legacy backup used a separate one. Do not pass it on the command line or store it with the archive. Extraction authenticates before publishing a new `0600` file without overwriting anything; it never prints or applies recovered values. Review settings and map them to the target deployment manually. The attachment does not sign the application backup or establish deployment provenance.

## Operational validation before deployment

Check fresh-install and existing-install schema migrations; verify the API backup volume survives an image rebuild/recreate; create multiple jobs and check independent retention; simulate a failed export and confirm the previous backups remain; download and parse a saved file; restore a selected disposable snapshot and compare with the ordinary JSON import result; confirm a secondary neither runs jobs nor accepts writes; and test authorized/unauthorized requests to all new routes. Do not test restores against production data without a separate recovery plan.
