# Updater bootstrap for existing installations

For upgrades that retire legacy deployment settings, follow the [deployment environment migration guide](DEPLOYMENT_ENV_MIGRATION.md) before using the release updater.

Existing installations with an unchanged older `upgrade.sh` (including 6.4.6) need the reviewed launcher once. See [Bootstrap the self-refreshing RadiusStack updater](UPGRADE_BOOTSTRAP.md) for the one-time installation, release compatibility, and the maintainer revision contract. A change on GitHub alone cannot retrofit an unchanged launcher.

From the existing installation directory, run `bash ./upgrade.sh --to X.Y.Z` with the exact official release version (no `v` prefix). To run a reviewed standalone without first replacing the installed file:

```bash
bash /absolute/staging/upgrade.sh --to X.Y.Z </dev/null
```

Online rollout requires both a compatible revisioned launcher on canonical GitHub `main` and publication of the exact target asset and trusted digest. An unchanged older launcher requires a one-time bootstrap; the separately extracted launcher in the current upgrade example installs itself on success. Until publication, use only the explicit local archive command.

Each online invocation verifies the canonical `deangoldhill/RadiusStack` `main` snapshot at its resolved commit and automatically restarts with a newer `upgrade.sh`, preserving the working directory and arguments. The running updater still validates the exact tag and its archive digest, version, and contents. It never falls back to the bundled updater; an older release cannot overwrite the new launcher. If main's revision or origin cannot be verified, no upgrade starts. Nothing runs in the background between operator invocations.

For an explicit offline package, invoke the reviewed launcher with `--to X.Y.Z --archive /absolute/release/radiusstack-source.tar.gz` and provide the trusted adjacent `SHA256SUMS`. This skips GitHub entirely; Docker may still need its usual build and registry access. The steps for older releases below document those versions' original procedures. If the new launcher is available, use it rather than an extracted legacy updater for supported targets.

---

# RadiusStack 6.4.20

Compared with 6.4.19:

- EAP-TLS device authentication now works through an authenticated IPv4 RadSec NAS on TCP 2083 as well as direct UDP RADIUS. Assign the AP or controller credential explicitly to its actual source NAS. Device identity is still evaluated against the selected tenant, user, and device certificate; revoked devices and devices belonging to another tenant are rejected. No credential reissue or new database migration is required.
- RadSec client credential downloads distinguish public certificates from private exports and passphrase reveal. The release includes the reviewed permission, revocation/purge, backup/restore, HA exclusion and portal fixes; private exports remain local to their issuing node and are not included in ordinary backups or HA sync.
- The in-app guide explains transport requirements, credential downloads and the exact-archive upgrade procedure.

For fresh installations, verify and extract the archive and run `./setup_env.sh` followed by `docker compose config -q` and `docker compose up -d --build`. No `.env` is shipped.

For existing 6.4.19 installations, back up the database, configuration and certificate material. Preserve the private `.env`, the ordered site Compose overrides and all persistent volumes. From the existing installation directory, use the updater from a separately extracted, checksum-verified copy of this exact release:

```bash
bash /absolute/staging/radiusstack-6.4.20/upgrade.sh --to 6.4.20 --archive /absolute/release/radiusstack-source.tar.gz </dev/null
```

Verify the migration ledger, listener readiness, and representative traffic after upgrading. On HA deployments, follow the documented standby-first procedure and verify each listener independently.

---

# RadiusStack 6.4.19

Compared with 6.4.18:

- Tenant RadSec Downloads are repeatable and node-local; existing certificates and assignments are preserved without reissuance. The additive `20270101_radsec_client_exports` migration matches fresh-init SQL. Verify the original ledger plus the one new applied entry and check listener readiness, authentication and accounting.
- Both certificate-inclusive backup modes preserve stored exports and passphrases; a passphrase protects the private section, while confirmed blank-passphrase backups leave it readable. A destination restore uses its own wrapping key. Private downloads are not synced to a standby. See in-app Documentation for access, legacy and recovery limits.

For a fresh install, verify the archive, extract it, and run `./setup_env.sh`, `docker compose config -q`, then `docker compose up -d --build`. The archive contains no `.env`.

For an upgrade, back up the database, private configuration, and certificates. Preserve `.env`, the ordered Compose overrides and private sidecars, named volumes, and the running MariaDB image pin. Verify the trusted adjacent `SHA256SUMS` and extract a separate copy outside the existing installation. With the **existing installation as the working directory** and the existing ordered Compose inputs:

```bash
bash /absolute/staging/radiusstack-6.4.19/upgrade.sh --to 6.4.19 --archive /absolute/release/radiusstack-source.tar.gz </dev/null
```

Use this offline command, not the old installed updater. Do not use GitHub download mode until the exact tag, asset and digest are published and independently verified. For a pair, drain delivery, pause HA, upgrade standby before primary, and verify both peers before using new behavior. If an upgrade fails, leave writers stopped pending recovery review; source rollback does not undo committed SQL.

---

# RadiusStack 6.4.18

Compared with 6.4.17:

- RadSec client credentials are managed in Tenant Settings and can be assigned to multiple actual TCP sources in the same tenant. Keep existing listener identities, CA/client material, RADIUS transport secrets, explicit links and revocations. The data-only `20261231_radsec_credential_ownership` migration repairs legacy unlinked metadata without reissuing certificates or clearing configuration. Do not reset RadSec as part of the upgrade. The old `radius/radsec-verify-client.sh` is replaced by an inert overlay marker; the native FreeRADIUS module enforces client assignments on the verified TLS connection.
- Upgrade both HA peers before using shared credentials. After controlled resumption, verify dedicated RadSec synchronization, peer-specific server identities, and actual authentication and accounting on each listener. A partitioned standby may not enforce a new revocation until it receives it. Generic Config Sync does not copy RadSec credentials or assignments.
- `rsview` reports the observed maintenance worker limits and cooldown for current and legacy worker layouts. An unknown worker layout suppresses forecasts; an actual HA pause is still reported as blocked. No retention policy is changed.

For a fresh install, verify the archive, extract it, and run `./setup_env.sh`, `docker compose config -q`, then `docker compose up -d --build`. The archive contains no `.env`.

For an upgrade, back up the database, private configuration, and certificates. Preserve `.env`, the ordered Compose overrides and private sidecars, named volumes, and the running MariaDB image pin. Verify the trusted adjacent `SHA256SUMS` and extract a separate copy outside the existing installation. With the **existing installation as the working directory** and the existing ordered Compose inputs:

```bash
bash /absolute/staging/radiusstack-6.4.18/upgrade.sh --to 6.4.18 --archive /absolute/release/radiusstack-source.tar.gz </dev/null
```

Use this offline command, not the old installed updater. Do not use GitHub download mode until the exact tag, asset and digest are published and independently verified. For a pair, drain delivery, pause HA, upgrade standby before primary, and verify both peers before using new behavior. If an upgrade fails, leave writers stopped pending recovery review; source rollback does not undo committed SQL.

---

# RadiusStack 6.4.17

Compared with 6.4.16:

- Upgrade both HA members before using **Sync Configuration** or relying on new retention limits. On the primary use **Global → Settings → High Availability Status → Sync Configuration** as a super administrator with Settings read-write access. Resume HA first, wait for standby confirmation, and check conflicts and standby-only configuration separately. The action is not a clone, log reconciliation, listener restart or certificate transfer.
- Scheduled maintenance remains opt-in. New intervals must be at least 10 minutes; legacy values are not rewritten (shorter ones are clamped at runtime) and longer values are preserved. The interval runs from completion. Maximum per-run scan/coordination counts (standalone / HA): Accounting 10,000 / 5,000, Auth Log 20,000 / 10,000, Audit Log 10,000 / 5,000. These are not promised deletions. With tied timestamps an old standby can supply a lexically sorted page; the new primary rejects it before writing intent or deleting.
- The additive migration creates two local Configuration Sync progress/receipt tables; after that migration is committed, a source rollback leaves the SQL footprint in place.

For a fresh install, verify the archive, extract it, and run `./setup_env.sh`, `docker compose config -q`, then `docker compose up -d --build`. The archive contains no `.env`.

For an upgrade, back up the database, private configuration, and certificates. Preserve `.env`, the ordered Compose overrides and private sidecars, named volumes, and the running MariaDB image pin. Verify the trusted adjacent `SHA256SUMS` and extract a separate copy outside the existing installation. With the **existing installation as the working directory** and the existing ordered Compose inputs:

```bash
bash /absolute/staging/radiusstack-6.4.17/upgrade.sh --to 6.4.17 --archive /absolute/release/radiusstack-source.tar.gz </dev/null
```

Use this offline command, not the old installed updater. Do not use GitHub download mode until the exact tag, asset and digest are published and independently verified. For a pair, drain delivery, pause HA, upgrade standby before primary, and verify both peers before using new behavior. If an upgrade fails, leave writers stopped pending recovery review; source rollback does not undo committed SQL.

---

# RadiusStack 6.4.16

For a fresh install, verify the archive, extract it, and run `./setup_env.sh`, `docker compose config -q`, then `docker compose up -d --build`. The archive contains no `.env`.

For an upgrade from 6.4.15, back up the database, private configuration and certificates. Preserve `.env`, the ordered Compose overrides and sidecar, named volumes, and the running MariaDB image pin. Verify the trusted adjacent `SHA256SUMS` and extract the archive outside the existing installation. With the **existing installation as the working directory**, run:

```bash
bash /absolute/staging/radiusstack-6.4.16/upgrade.sh --to 6.4.16 --archive /absolute/release/radiusstack-source.tar.gz </dev/null
```

For HA, upgrade standby before primary. Verify listener readiness and keep writers stopped after a failed upgrade until recovery is reviewed. Source rollback does not undo committed SQL.

---

# RadiusStack 6.4.15

For a fresh install, verify the archive, extract it, and run `./setup_env.sh`, `docker compose config -q`, then `docker compose up -d --build`. The archive contains no `.env`.

For a 6.4.14 upgrade, back up the database, deployment configuration and certificates. Keep `.env`, Compose overrides, named volumes and the existing MariaDB image pin. Verify the trusted adjacent `SHA256SUMS` and extract the archive outside the existing installation. With the **existing installation as the working directory**, run:

```bash
bash /absolute/staging/radiusstack-6.4.15/upgrade.sh --to 6.4.15 --archive /absolute/release/radiusstack-source.tar.gz </dev/null
```

For HA, upgrade standby before primary and upgrade both before using the revised restore and Log Reconcile workflow. The migration permanently removes previously superseded, non-replayable HA queue rows; ordinary pending rows are not affected. A code rollback does not restore the deleted rows. Full Sync is unchanged.

---

# RadiusStack 6.4.14

Fresh installs use the verified archive, `./setup_env.sh`, `docker compose config -q`, then `docker compose up -d --build`. The archive contains no `.env`.

For an existing 6.4.13 installation, follow the [deployment settings migration guide](DEPLOYMENT_ENV_MIGRATION.md) first and keep the running old containers available for capture. Verify the trusted checksum, extract the new archive in a separate staging directory, then run the updater from your existing installation directory:

```bash
bash /absolute/staging/radiusstack-6.4.14/upgrade.sh --to 6.4.14 --archive /absolute/release/radiusstack-source.tar.gz </dev/null
```

Do not run the installed 6.4.13 updater against this archive: it cannot perform the legacy deployment conversion or install the recovery helper. Preserve the private `.env`, ordered site Compose overlays, runtime volumes and MariaDB image pin. The `20261228_deployment_env_state` schema change is additive; after a failed startup, the code rollback leaves both SQL and any committed credential conversion in place. Do not restart old writers without restoring and verifying compatible pre-upgrade database and key state. A retry with the same verified new updater can reuse its owner-only legacy snapshot as described in the migration guide.

---

# RadiusStack 6.4.11

Start here for a fresh install or an upgrade from 6.4.10. See the [6.4.11 release notes](RELEASE_6.4.11.md). The additive migration `20261225_ha_log_retention` creates `ha_log_retention_tombstones`; the fresh-init SQL creates the same table. A source rollback does not revert SQL.

- **Fresh installation:** Obtain the trusted 6.4.11 archive and its adjacent `SHA256SUMS`, verify the digest, and extract the archive. Run `./setup_env.sh`, `docker compose config -q`, and `docker compose up -d --build` in the extracted directory. The archive does not include an `.env`; preserve the one created by the wizard separately.
- **Upgrade:** Take independent source, database, certificate and configuration backups. From the existing installation, preserve its `.env`, local overlays and env files, database image pin, and named volumes (including `database_health`). Do not rerun the wizard. With the existing installation as the working directory, run the verified updater from a separately extracted archive:

  ```bash
  bash /absolute/staging/radiusstack-6.4.11/upgrade.sh --to 6.4.11 --archive /absolute/release/radiusstack-source.tar.gz </dev/null
  ```

- **Read back:** Verify the installed version, existing ledger rows and their checksums, the one new applied migration, the existing database identity and volumes, Documentation, authentication, and accounting. If the updater stops after replacing source, review the evidence and compatibility before restarting writers. For optional phpMyAdmin and site overlays see the 6.4.10 procedure below.
- **HA:** Upgrade both nodes and apply migrations before enabling either scheduled auth/audit policy on the primary. Do not discard either node’s retention markers. See this release’s in-app guide for peer, replay, and rollback limits. Existing auth cleanup settings do not activate the new schedules.

---

# RadiusStack 6.4.10

Start here for a fresh install or an upgrade from 6.4.9. See the [6.4.10 release notes](RELEASE_6.4.10.md). No new schema migrations are shipped. Existing migrations are still validated.

## Fresh installation

Obtain `radiusstack-source.tar.gz` and its adjacent trusted `SHA256SUMS`. Run `sha256sum -c SHA256SUMS`, extract the verified archive, and enter `radiusstack-6.4.10`. There is no `.env` in the package.

```bash
./setup_env.sh
docker compose config -q
docker compose up -d --build
```

Use your own server DNS name and restrict access before opening the portal. Protect the wizard's generated `.env` and retain the original deployment keys independently of the server. Bootstrap any portal admin password using the built-in initial-change flow before exposing the installation. Older databases need the updater, not just this fresh-install sequence.

### Optional phpMyAdmin

Use Docker Compose v2.26 or later. phpMyAdmin is off by default; press Enter or choose No at the wizard prompt to leave it off. In an existing installation, keep your `.env` and add `ENABLE_PHPMYADMIN=true` only if you want to enable it. Use literal `true` or `false`; unset or empty defaults to `false`. A shell-exported value takes precedence over `.env`. The setting does not change `COMPOSE_FILE` or `COMPOSE_PROFILES`.

`docker compose up -d --build` on a fresh installation starts phpMyAdmin only when enabled. For a running stack, use `docker compose up -d --no-deps phpmyadmin` with the same project and site overlays after opting in. Open `http://<host>:8080` (or `PHPMYADMIN_PORT`) and sign in with a MariaDB account, not a RadiusStack portal account. phpMyAdmin does not get a preconfigured user or password. It publishes plain HTTP on all host interfaces (IPv4 and IPv6); do not submit database credentials across an untrusted network.

To disable an already running instance, use the same Compose project and overlays and run `docker compose stop phpmyadmin` and `docker compose rm -f phpmyadmin` **before** setting `ENABLE_PHPMYADMIN=false`. Editing `.env` alone does not stop a running container. If it is already absent from the Compose configuration, verify the old container belongs to this installation and stop and remove that container only. Do not use `--remove-orphans` or bring the stack down for this change. Avoid new site overrides that define their own `phpmyadmin` service.

## Upgrade from 6.4.9

1. Preserve the existing `.env`, local Compose files, database, protected keys and named volumes. Use the exact current project and site overlays. If MariaDB uses a local `sha256:` image pin, retain it and confirm that it matches the existing database container. If an external API `env_file` supplies the scheduled backup passphrase key, retain that file and make sure the site override still references it after the canonical Compose file is overlaid. Do not copy the file into the archive or display its contents.
2. Verify the archive with the adjacent trusted `SHA256SUMS` and extract it into a **separate private staging directory**; do not extract over the installed tree. From the **existing installation directory**, invoke the updater from the separately extracted archive with stdin closed:

   ```bash
   bash /absolute/staging/radiusstack-6.4.10/upgrade.sh --to 6.4.10 --archive /absolute/release/radiusstack-source.tar.gz </dev/null
   ```

3. Verify the installed version, the unchanged existing migration ledger rows and checksums, the retained database identity/volume, site settings, Documentation, the Settings database statistics, NAS paging, authentication and accounting. Preserve the named `database_health` volume on each node; it stores node-local history, not schema data. Source rollback does not roll back SQL; on a post-overlay failure keep writers stopped until compatibility and backup recovery have been reviewed.
4. Where HA is configured, upgrade both nodes before relying on mixed-version changes. Follow the [six-step HA restore workflow](PORTAL_PKI_IN_PLACE.md). Follow [the EAP-TLS guide](EAP_TLS.md) for mixed versions, key preservation and independent standby authentication verification.

The updater from the new archive stops and removes the old phpMyAdmin container for this Compose project, even if no longer present in the current configuration. It starts the cookie-login replacement only after a successful migration and explicit opt-in. Older updaters may restart the legacy service; use the new updater, or stop and remove only the legacy container before applying a source-only update. Do not roll back to the automatic-login service.

**Online rollout requires both a compatible revisioned launcher on canonical GitHub `main` and publication of the exact 6.4.10 asset and trusted digest. An unchanged older launcher requires a one-time bootstrap; the separately extracted launcher in step 2 installs itself on success. Until publication, use only the explicit local archive command.** Consult the adjacent `BUILD_INFO.txt` for the checks actually performed on the package.

---

# Historical upgrade guidance

# RadiusStack 6.4.9

Start here for a fresh install or an upgrade from 6.4.8. See the [6.4.9 release notes](RELEASE_6.4.9.md). Adds the `20261221_ha_queue_restore_superseded` migration. Upgrade and migrate both peers before attempting the new HA import workflow.

## Fresh installation

Obtain `radiusstack-source.tar.gz` and its adjacent trusted `SHA256SUMS`. Run `sha256sum -c SHA256SUMS`, extract the verified archive, and enter `radiusstack-6.4.9`. There is no `.env` in the package.

```bash
./setup_env.sh
docker compose config -q
docker compose up -d --build
```

Use your own server DNS name and restrict access before opening the portal. Protect the wizard's generated `.env` and retain the original deployment keys independently of the server. Bootstrap any portal admin password using the built-in initial-change flow before exposing the installation. Older databases need the updater, not just this fresh-install sequence.

### Optional phpMyAdmin

Use Docker Compose v2.26 or later. phpMyAdmin is off by default; press Enter or choose No at the wizard prompt to leave it off. In an existing installation, keep your `.env` and add `ENABLE_PHPMYADMIN=true` only if you want to enable it. Use literal `true` or `false`; unset or empty defaults to `false`. A shell-exported value takes precedence over `.env`. The setting does not change `COMPOSE_FILE` or `COMPOSE_PROFILES`.

`docker compose up -d --build` on a fresh installation starts phpMyAdmin only when enabled. For a running stack, use `docker compose up -d --no-deps phpmyadmin` with the same project and site overlays after opting in. Open `http://<host>:8080` (or `PHPMYADMIN_PORT`) and sign in with a MariaDB account, not a RadiusStack portal account. phpMyAdmin does not get a preconfigured user or password. It publishes plain HTTP on all host interfaces (IPv4 and IPv6); do not submit database credentials across an untrusted network.

To disable an already running instance, use the same Compose project and overlays and run `docker compose stop phpmyadmin` and `docker compose rm -f phpmyadmin` **before** setting `ENABLE_PHPMYADMIN=false`. Editing `.env` alone does not stop a running container. If it is already absent from the Compose configuration, verify the old container belongs to this installation and stop and remove that container only. Do not use `--remove-orphans` or bring the stack down for this change. Avoid new site overrides that define their own `phpmyadmin` service.

## Upgrade from 6.4.8

1. Preserve the existing `.env`, local Compose files, database, protected keys and named volumes. Use the exact current project and site overlays. If MariaDB uses a local `sha256:` image pin, retain it and confirm that it matches the existing database container. If an external API `env_file` supplies the scheduled backup passphrase key, retain that file and make sure the site override still references it after the canonical Compose file is overlaid. Do not copy the file into the archive or display its contents.
2. Verify the archive with the adjacent trusted `SHA256SUMS` and extract it into a **separate private staging directory**; do not extract over the installed tree. From the **existing installation directory**, invoke the updater from the separately extracted archive with stdin closed:

   ```bash
   bash /absolute/staging/radiusstack-6.4.9/upgrade.sh --to 6.4.9 --archive /absolute/release/radiusstack-source.tar.gz </dev/null
   ```

3. Verify the installed version, the unchanged existing migration ledger rows and checksums and the single new applied HA queue migration, the retained database identity/volume, site settings, documentation, authentication and accounting. Source rollback does not roll back SQL; on a post-overlay failure keep writers stopped until compatibility and backup recovery have been reviewed.
4. Upgrade and migrate both HA nodes before configuration import or Full Sync. Follow the [six-step HA restore workflow](PORTAL_PKI_IN_PLACE.md). Follow [the EAP-TLS guide](EAP_TLS.md) for mixed versions, key preservation and independent standby authentication verification.

The updater from the new archive stops and removes the old phpMyAdmin container for this Compose project, even if no longer present in the current configuration. It starts the cookie-login replacement only after a successful migration and explicit opt-in. Older updaters may restart the legacy service; use the new updater, or stop and remove only the legacy container before applying a source-only update. Do not roll back to the automatic-login service.

**Online rollout requires both a compatible revisioned launcher on canonical GitHub `main` and publication of the exact 6.4.9 asset and trusted digest. An unchanged older launcher requires a one-time bootstrap; the separately extracted launcher in step 2 installs itself on success. Until publication, use only the explicit local archive command.** Consult the adjacent `BUILD_INFO.txt` for the checks actually performed on the package.

---

# RadiusStack 6.4.8

Start here for a fresh install or an upgrade from 6.4.7. See the [6.4.8 release notes](RELEASE_6.4.8.md). No new migrations are shipped.

## Fresh installation

Obtain `radiusstack-source.tar.gz` and its adjacent trusted `SHA256SUMS`. Run `sha256sum -c SHA256SUMS`, extract the verified archive, and enter `radiusstack-6.4.8`. There is no `.env` in the package.

```bash
./setup_env.sh
docker compose config -q
docker compose up -d --build
```

Use your own server DNS name and restrict access before opening the portal. Protect the wizard's generated `.env` and retain the original deployment keys independently of the server. Bootstrap any portal admin password using the built-in initial-change flow before exposing the installation. Older databases need the updater, not just this fresh-install sequence.

### Optional phpMyAdmin

Use Docker Compose v2.26 or later. phpMyAdmin is off by default; press Enter or choose No at the wizard prompt to leave it off. In an existing installation, keep your `.env` and add `ENABLE_PHPMYADMIN=true` only if you want to enable it. Use literal `true` or `false`; unset or empty defaults to `false`. A shell-exported value takes precedence over `.env`. The setting does not change `COMPOSE_FILE` or `COMPOSE_PROFILES`.

`docker compose up -d --build` on a fresh installation starts phpMyAdmin only when enabled. For a running stack, use `docker compose up -d --no-deps phpmyadmin` with the same project and site overlays after opting in. Open `http://<host>:8080` (or `PHPMYADMIN_PORT`) and sign in with a MariaDB account, not a RadiusStack portal account. phpMyAdmin does not get a preconfigured user or password. It publishes plain HTTP on all host interfaces (IPv4 and IPv6); do not submit database credentials across an untrusted network.

To disable an already running instance, use the same Compose project and overlays and run `docker compose stop phpmyadmin` and `docker compose rm -f phpmyadmin` **before** setting `ENABLE_PHPMYADMIN=false`. Editing `.env` alone does not stop a running container. If it is already absent from the Compose configuration, verify the old container belongs to this installation and stop and remove that container only. Do not use `--remove-orphans` or bring the stack down for this change. Avoid new site overrides that define their own `phpmyadmin` service.

## Upgrade from 6.4.7

1. Preserve the existing `.env`, local Compose files, database, protected keys and named volumes. Use the exact current project and site overlays. If MariaDB uses a local `sha256:` image pin, retain it and confirm that it matches the existing database container. If an external API `env_file` supplies the scheduled backup passphrase key, retain that file and make sure the site override still references it after the canonical Compose file is overlaid. Do not copy the file into the archive or display its contents.
2. Verify the archive with the adjacent trusted `SHA256SUMS` and extract it into a **separate private staging directory**; do not extract over the installed tree. From the **existing installation directory**, invoke the updater from the separately extracted archive with stdin closed:

   ```bash
   bash /absolute/staging/radiusstack-6.4.8/upgrade.sh --to 6.4.8 --archive /absolute/release/radiusstack-source.tar.gz </dev/null
   ```

3. Verify the installed version, the unchanged migration ledger and checksums, the retained database identity/volume, site settings, documentation, authentication and accounting. Source rollback does not roll back SQL; on a post-overlay failure keep writers stopped until compatibility and backup recovery have been reviewed.
4. Upgrade and migrate both HA nodes before enabling accounting retention, running Full Sync, or relying on new Auth Logs metadata across both peers. Follow [the EAP-TLS guide](EAP_TLS.md) for mixed versions, key preservation and independent standby authentication verification.

The updater from the new archive stops and removes the old phpMyAdmin container for this Compose project, even if no longer present in the current configuration. It starts the cookie-login replacement only after a successful migration and explicit opt-in. Older updaters may restart the legacy service; use the new updater, or stop and remove only the legacy container before applying a source-only update. Do not roll back to the automatic-login service.

**Online rollout requires both a compatible revisioned launcher on canonical GitHub `main` and publication of the exact 6.4.8 asset and trusted digest. An unchanged older launcher requires a one-time bootstrap; the separately extracted launcher in step 2 installs itself on success. Until publication, use only the explicit local archive command.** Consult the adjacent `BUILD_INFO.txt` for the checks actually performed on the package.

---

# RadiusStack 6.4.7

Start here for a fresh install or an upgrade from 6.4.6. See the [6.4.7 release notes](RELEASE_6.4.7.md). No new migrations are shipped.

## Fresh installation

Obtain `radiusstack-source.tar.gz` and its adjacent trusted `SHA256SUMS`. Run `sha256sum -c SHA256SUMS`, extract the verified archive, and enter `radiusstack-6.4.7`. There is no `.env` in the package.

```bash
./setup_env.sh
docker compose config -q
docker compose up -d --build
```

Use your own server DNS name and restrict access before opening the portal. Protect the wizard's generated `.env` and retain the original deployment keys independently of the server. Bootstrap any portal admin password using the built-in initial-change flow before exposing the installation. Older databases need the updater, not just this fresh-install sequence.

### Optional phpMyAdmin

Use Docker Compose v2.26 or later. phpMyAdmin is off by default; press Enter or choose No at the wizard prompt to leave it off. In an existing installation, keep your `.env` and add `ENABLE_PHPMYADMIN=true` only if you want to enable it. Use literal `true` or `false`; unset or empty defaults to `false`. A shell-exported value takes precedence over `.env`. The setting does not change `COMPOSE_FILE` or `COMPOSE_PROFILES`.

`docker compose up -d --build` on a fresh installation starts phpMyAdmin only when enabled. For a running stack, use `docker compose up -d --no-deps phpmyadmin` with the same project and site overlays after opting in. Open `http://<host>:8080` (or `PHPMYADMIN_PORT`) and sign in with a MariaDB account, not a RadiusStack portal account. phpMyAdmin does not get a preconfigured user or password. It publishes plain HTTP on all host interfaces (IPv4 and IPv6); do not submit database credentials across an untrusted network.

To disable an already running instance, use the same Compose project and overlays and run `docker compose stop phpmyadmin` and `docker compose rm -f phpmyadmin` **before** setting `ENABLE_PHPMYADMIN=false`. Editing `.env` alone does not stop a running container. If it is already absent from the Compose configuration, verify the old container belongs to this installation and stop and remove that container only. Do not use `--remove-orphans` or bring the stack down for this change. Avoid new site overrides that define their own `phpmyadmin` service.

## Upgrade from 6.4.6

1. Preserve the existing `.env`, local Compose files, database, protected keys and named volumes. Use the exact current project and site overlays. If MariaDB uses a local `sha256:` image pin, retain it and confirm that it matches the existing database container. If an external API `env_file` supplies the scheduled backup passphrase key, retain that file and make sure the site override still references it after the canonical Compose file is overlaid. Do not copy the file into the archive or display its contents.
2. Verify the archive with the adjacent trusted `SHA256SUMS` and extract it into a **separate private staging directory**; do not extract over the installed tree. From the **existing installation directory**, invoke the updater from the separately extracted archive with stdin closed:

   ```bash
   bash /absolute/staging/radiusstack-6.4.7/upgrade.sh --to 6.4.7 --archive /absolute/release/radiusstack-source.tar.gz </dev/null
   ```

3. Verify the installed version, the unchanged migration ledger and checksums, the retained database identity/volume, site settings, documentation, authentication and accounting. Source rollback does not roll back SQL; on a post-overlay failure keep writers stopped until compatibility and backup recovery have been reviewed.
4. Upgrade and migrate both HA nodes before enabling accounting retention, running Full Sync, or relying on new Auth Logs metadata across both peers. Follow [the EAP-TLS guide](EAP_TLS.md) for mixed versions, key preservation and independent standby authentication verification.

The updater from the new archive stops and removes the old phpMyAdmin container for this Compose project, even if no longer present in the current configuration. It starts the cookie-login replacement only after a successful migration and explicit opt-in. Older updaters may restart the legacy service; use the new updater, or stop and remove only the legacy container before applying a source-only update. Do not roll back to the automatic-login service.

**Online rollout requires both a compatible revisioned launcher on canonical GitHub `main` and publication of the exact 6.4.7 asset and trusted digest. An unchanged older launcher requires a one-time bootstrap; the separately extracted launcher used below installs itself on success. Until publication, use only the explicit local archive command.** Consult the adjacent `BUILD_INFO.txt` for the checks actually performed on the package.

---


# RadiusStack 6.4.6

Start here for a fresh install or an upgrade from 6.4.5. See the [6.4.6 release notes](RELEASE_6.4.6.md). No new migrations are shipped.

## Fresh installation

Obtain `radiusstack-source.tar.gz` and its adjacent trusted `SHA256SUMS`. Run `sha256sum -c SHA256SUMS`, extract the verified archive, and enter `radiusstack-6.4.6`. There is no `.env` in the package.

```bash
./setup_env.sh
docker compose config -q
docker compose up -d --build
```

Use your own server DNS name and restrict access before opening the portal. Protect the wizard's generated `.env` and retain the original deployment keys independently of the server. Bootstrap any portal admin password using the built-in initial-change flow before exposing the installation. Older databases need the updater, not just this fresh-install sequence.

### Optional phpMyAdmin

Use Docker Compose v2.26 or later. phpMyAdmin is off by default; press Enter or choose No at the wizard prompt to leave it off. In an existing installation, keep your `.env` and add `ENABLE_PHPMYADMIN=true` only if you want to enable it. Use literal `true` or `false`; unset or empty defaults to `false`. A shell-exported value takes precedence over `.env`. The setting does not change `COMPOSE_FILE` or `COMPOSE_PROFILES`.

`docker compose up -d --build` on a fresh installation starts phpMyAdmin only when enabled. For a running stack, use `docker compose up -d --no-deps phpmyadmin` with the same project and site overlays after opting in. Open `http://<host>:8080` (or `PHPMYADMIN_PORT`) and sign in with a MariaDB account, not a RadiusStack portal account. phpMyAdmin does not get a preconfigured user or password. It publishes plain HTTP on all host interfaces (IPv4 and IPv6); do not submit database credentials across an untrusted network.

To disable an already running instance, use the same Compose project and overlays and run `docker compose stop phpmyadmin` and `docker compose rm -f phpmyadmin` **before** setting `ENABLE_PHPMYADMIN=false`. Editing `.env` alone does not stop a running container. If it is already absent from the Compose configuration, verify the old container belongs to this installation and stop and remove that container only. Do not use `--remove-orphans` or bring the stack down for this change. Avoid new site overrides that define their own `phpmyadmin` service.

## Upgrade from 6.4.5

1. Preserve the existing `.env`, local Compose files, database, protected keys and named volumes. Use the exact current project and site overlays. If MariaDB uses a local `sha256:` image pin, retain it and confirm that it matches the existing database container. If an external API `env_file` supplies the scheduled backup passphrase key, retain that file and make sure the site override still references it after the canonical Compose file is overlaid. Do not copy the file into the archive or display its contents.
2. Verify the archive with the adjacent trusted `SHA256SUMS` and extract it into a **separate private staging directory**; do not extract over the installed tree. From the **existing installation directory**, invoke the updater from the separately extracted archive with stdin closed:

   ```bash
   bash /absolute/staging/radiusstack-6.4.6/upgrade.sh --to 6.4.6 --archive /absolute/release/radiusstack-source.tar.gz </dev/null
   ```

3. Verify the installed version, the unchanged migration ledger and checksums, the retained database identity/volume, site settings, documentation, authentication and accounting. Source rollback does not roll back SQL; on a post-overlay failure keep writers stopped until compatibility and backup recovery have been reviewed.
4. Upgrade and migrate both HA nodes before enabling accounting retention, running Full Sync, or relying on new Auth Logs metadata across both peers. Follow [the EAP-TLS guide](EAP_TLS.md) for mixed versions, key preservation and independent standby authentication verification.

The updater from the new archive stops and removes the old phpMyAdmin container for this Compose project, even if no longer present in the current configuration. It starts the cookie-login replacement only after a successful migration and explicit opt-in. Older updaters may restart the legacy service; use the new updater, or stop and remove only the legacy container before applying a source-only update. Do not roll back to the automatic-login service.

**Do not use GitHub-download mode until the exact 6.4.6 tag, release asset and trusted digest have been published and independently verified.** Consult the adjacent `BUILD_INFO.txt` for the checks actually performed on the package.

---


# RadiusStack 6.4.5

Start here for a fresh install or an upgrade from 6.4.4. See the [6.4.5 release notes](RELEASE_6.4.5.md). No new migrations are shipped.

## Fresh installation

Obtain `radiusstack-source.tar.gz` and its adjacent trusted `SHA256SUMS`. Run `sha256sum -c SHA256SUMS`, extract the verified archive, and enter `radiusstack-6.4.5`. There is no `.env` in the package.

```bash
./setup_env.sh
docker compose config -q
docker compose up -d --build
```

Use your own server DNS name and restrict access before opening the portal. Protect the wizard's generated `.env` and retain the original deployment keys independently of the server. Bootstrap any portal admin password using the built-in initial-change flow before exposing the installation. Older databases need the updater, not just this fresh-install sequence.

### Optional phpMyAdmin

Use Docker Compose v2.26 or later. phpMyAdmin is off by default; press Enter or choose No at the wizard prompt to leave it off. In an existing installation, keep your `.env` and add `ENABLE_PHPMYADMIN=true` only if you want to enable it. Use literal `true` or `false`; unset or empty defaults to `false`. A shell-exported value takes precedence over `.env`. The setting does not change `COMPOSE_FILE` or `COMPOSE_PROFILES`.

`docker compose up -d --build` on a fresh installation starts phpMyAdmin only when enabled. For a running stack, use `docker compose up -d --no-deps phpmyadmin` with the same project and site overlays after opting in. Open `http://<host>:8080` (or `PHPMYADMIN_PORT`) and sign in with a MariaDB account, not a RadiusStack portal account. phpMyAdmin does not get a preconfigured user or password. It publishes plain HTTP on all host interfaces (IPv4 and IPv6); do not submit database credentials across an untrusted network.

To disable an already running instance, use the same Compose project and overlays and run `docker compose stop phpmyadmin` and `docker compose rm -f phpmyadmin` **before** setting `ENABLE_PHPMYADMIN=false`. Editing `.env` alone does not stop a running container. If it is already absent from the Compose configuration, verify the old container belongs to this installation and stop and remove that container only. Do not use `--remove-orphans` or bring the stack down for this change. Avoid new site overrides that define their own `phpmyadmin` service.

## Upgrade from 6.4.4

1. Preserve the existing `.env`, local Compose files, database, protected keys and named volumes. Use the exact current project and site overlays. If MariaDB uses a local `sha256:` image pin, retain it and confirm that it matches the existing database container. If an external API `env_file` supplies the scheduled backup passphrase key, retain that file and make sure the site override still references it after the canonical Compose file is overlaid. Do not copy the file into the archive or display its contents.
2. Verify the archive with the adjacent trusted `SHA256SUMS` and extract it into a **separate private staging directory**; do not extract over the installed tree. From the **existing installation directory**, invoke the updater from the separately extracted archive with stdin closed:

   ```bash
   bash /absolute/staging/radiusstack-6.4.5/upgrade.sh --to 6.4.5 --archive /absolute/release/radiusstack-source.tar.gz </dev/null
   ```

3. Verify the installed version, the exact migration additions and existing migration checksums, the retained database identity/volume, site settings, documentation, authentication and accounting. Source rollback does not roll back SQL; on a post-overlay failure keep writers stopped until compatibility and backup recovery have been reviewed.
4. Upgrade and migrate both HA nodes before enabling accounting retention, running Full Sync, or relying on new Auth Logs metadata across both peers. Follow [the EAP-TLS guide](EAP_TLS.md) for mixed versions, key preservation and independent standby authentication verification.

The updater from the new archive stops and removes the old phpMyAdmin container for this Compose project, even if no longer present in the current configuration. It starts the cookie-login replacement only after a successful migration and explicit opt-in. Older updaters may restart the legacy service; use the new updater, or stop and remove only the legacy container before applying a source-only update. Do not roll back to the automatic-login service.

**Do not use GitHub-download mode until the exact 6.4.5 tag, release asset and trusted digest have been published and independently verified.** Consult the adjacent `BUILD_INFO.txt` for the checks actually performed on the package.

---


# RadiusStack 6.4.4

Start here for a fresh install or an upgrade from 6.4.3. See the [6.4.4 release notes](RELEASE_6.4.4.md).

## Fresh installation

Obtain `radiusstack-source.tar.gz` and its adjacent trusted `SHA256SUMS`. Run `sha256sum -c SHA256SUMS`, extract the verified archive, and enter `radiusstack-6.4.4`. There is no `.env` in the package.

```bash
./setup_env.sh
docker compose config -q
docker compose up -d --build
```

Use your own server DNS name and restrict access before opening the portal. Protect the wizard's generated `.env` and retain the original deployment keys independently of the server. Bootstrap any portal admin password using the built-in initial-change flow before exposing the installation. Older databases need the updater, not just this fresh-install sequence.

### Optional phpMyAdmin

Use Docker Compose v2.26 or later. phpMyAdmin is off by default; press Enter or choose No at the wizard prompt to leave it off. In an existing installation, keep your `.env` and add `ENABLE_PHPMYADMIN=true` only if you want to enable it. Use literal `true` or `false`; unset or empty defaults to `false`. A shell-exported value takes precedence over `.env`. The setting does not change `COMPOSE_FILE` or `COMPOSE_PROFILES`.

`docker compose up -d --build` on a fresh installation starts phpMyAdmin only when enabled. For a running stack, use `docker compose up -d --no-deps phpmyadmin` with the same project and site overlays after opting in. Open `http://<host>:8080` (or `PHPMYADMIN_PORT`) and sign in with a MariaDB account, not a RadiusStack portal account. phpMyAdmin does not get a preconfigured user or password. It publishes plain HTTP on all host interfaces (IPv4 and IPv6); do not submit database credentials across an untrusted network.

To disable an already running instance, use the same Compose project and overlays and run `docker compose stop phpmyadmin` and `docker compose rm -f phpmyadmin` **before** setting `ENABLE_PHPMYADMIN=false`. Editing `.env` alone does not stop a running container. If it is already absent from the Compose configuration, verify the old container belongs to this installation and stop and remove that container only. Do not use `--remove-orphans` or bring the stack down for this change. Avoid new site overrides that define their own `phpmyadmin` service.

## Upgrade from 6.4.3

1. Preserve the existing `.env`, local Compose files, database, protected keys and named volumes. Use the exact current project and site overlays. If MariaDB uses a local `sha256:` image pin, retain it and confirm that it matches the existing database container. If an external API `env_file` supplies the scheduled backup passphrase key, retain that file and make sure the site override still references it after the canonical Compose file is overlaid. Do not copy the file into the archive or display its contents.
2. Verify the archive with the adjacent trusted `SHA256SUMS` and extract it into a **separate private staging directory**; do not extract over the installed tree. From the **existing installation directory**, invoke the updater from the separately extracted archive with stdin closed:

   ```bash
   bash /absolute/staging/radiusstack-6.4.4/upgrade.sh --to 6.4.4 --archive /absolute/release/radiusstack-source.tar.gz </dev/null
   ```

3. Verify the installed version, the exact migration additions and existing migration checksums, the retained database identity/volume, site settings, documentation, authentication and accounting. Source rollback does not roll back SQL; on a post-overlay failure keep writers stopped until compatibility and backup recovery have been reviewed.
4. Upgrade and migrate both HA nodes before enabling accounting retention, running Full Sync, or relying on new Auth Logs metadata across both peers. Follow [the EAP-TLS guide](EAP_TLS.md) for mixed versions, key preservation and independent standby authentication verification.

The updater from the new archive stops and removes the old phpMyAdmin container for this Compose project, even if no longer present in the current configuration. It starts the cookie-login replacement only after a successful migration and explicit opt-in. Older updaters may restart the legacy service; use the new updater, or stop and remove only the legacy container before applying a source-only update. Do not roll back to the automatic-login service.

**Do not use GitHub-download mode until the exact 6.4.4 tag, release asset and trusted digest have been published and independently verified.** Consult the adjacent `BUILD_INFO.txt` for the checks actually performed on the package.

---


# RadiusStack 6.4.3

Start here for a fresh install or an upgrade from 6.4.2. See the [6.4.3 release notes](RELEASE_6.4.3.md).

## Fresh installation

Obtain `radiusstack-source.tar.gz` and its adjacent trusted `SHA256SUMS`. Run `sha256sum -c SHA256SUMS`, extract the verified archive, and enter `radiusstack-6.4.3`. There is no `.env` in the package.

```bash
./setup_env.sh
docker compose config -q
docker compose up -d --build
```

Use your own server DNS name and restrict access before opening the portal. Protect the wizard's generated `.env` and retain the original deployment keys independently of the server. Bootstrap any portal admin password using the built-in initial-change flow before exposing the installation. Older databases need the updater, not just this fresh-install sequence.

### Optional phpMyAdmin

Use Docker Compose v2.26 or later. phpMyAdmin is off by default; press Enter or choose No at the wizard prompt to leave it off. In an existing installation, keep your `.env` and add `ENABLE_PHPMYADMIN=true` only if you want to enable it. Use literal `true` or `false`; unset or empty defaults to `false`. A shell-exported value takes precedence over `.env`. The setting does not change `COMPOSE_FILE` or `COMPOSE_PROFILES`.

`docker compose up -d --build` on a fresh installation starts phpMyAdmin only when enabled. For a running stack, use `docker compose up -d --no-deps phpmyadmin` with the same project and site overlays after opting in. Open `http://<host>:8080` (or `PHPMYADMIN_PORT`) and sign in with a MariaDB account, not a RadiusStack portal account. phpMyAdmin does not get a preconfigured user or password. It publishes plain HTTP on all host interfaces (IPv4 and IPv6); do not submit database credentials across an untrusted network.

To disable an already running instance, use the same Compose project and overlays and run `docker compose stop phpmyadmin` and `docker compose rm -f phpmyadmin` **before** setting `ENABLE_PHPMYADMIN=false`. Editing `.env` alone does not stop a running container. If it is already absent from the Compose configuration, verify the old container belongs to this installation and stop and remove that container only. Do not use `--remove-orphans` or bring the stack down for this change. Avoid new site overrides that define their own `phpmyadmin` service.

## Upgrade from 6.4.2

1. Preserve the existing `.env`, local Compose files, database, protected keys and named volumes. Use the exact current project and site overlays. If MariaDB uses a local `sha256:` image pin, retain it and confirm that it matches the existing database container. If an external API `env_file` supplies the scheduled backup passphrase key, retain that file and make sure the site override still references it after the canonical Compose file is overlaid. Do not copy the file into the archive or display its contents.
2. Verify the archive with the adjacent trusted `SHA256SUMS` and extract it into a **separate private staging directory**; do not extract over the installed tree. From the **existing installation directory**, invoke the updater from the separately extracted archive with stdin closed:

   ```bash
   bash /absolute/staging/radiusstack-6.4.3/upgrade.sh --to 6.4.3 --archive /absolute/release/radiusstack-source.tar.gz </dev/null
   ```

3. Verify the installed version, the exact migration additions and existing migration checksums, the retained database identity/volume, site settings, documentation, authentication and accounting. Source rollback does not roll back SQL; on a post-overlay failure keep writers stopped until compatibility and backup recovery have been reviewed.
4. Upgrade and migrate both HA nodes before enabling accounting retention, running Full Sync, or relying on new Auth Logs metadata across both peers. Follow [the EAP-TLS guide](EAP_TLS.md) for mixed versions, key preservation and independent standby authentication verification.

The updater from the new archive stops and removes the old phpMyAdmin container for this Compose project, even if no longer present in the current configuration. It starts the cookie-login replacement only after a successful migration and explicit opt-in. Older updaters may restart the legacy service; use the new updater, or stop and remove only the legacy container before applying a source-only update. Do not roll back to the automatic-login service.

**Do not use GitHub-download mode until the exact 6.4.3 tag, release asset and trusted digest have been published and independently verified.** Consult the adjacent `BUILD_INFO.txt` for the checks actually performed on the package.

---


# RadiusStack 6.4.2

Source package for fresh installations and upgrades from **6.4.1**. See the [6.4.2 release notes](RELEASE_6.4.2.md). The updater applies the new EAP-TLS HA replica migration (`20261208_eap_tls_ha_replica.sql`) and any pending bundled migrations. For an older installation, review the previous release guidance below and rehearse using a disposable copy of the actual source and database state.

## Fresh installation

Obtain `radiusstack-source.tar.gz` and its matching trusted `SHA256SUMS`. Run `sha256sum -c SHA256SUMS` from their directory before extraction. Extract the archive and enter `radiusstack-6.4.2`:

```sh
bash setup_env.sh
docker compose config -q
docker compose up -d --build
```

The wizard creates a private `.env`; the archive supplies only `.env.example`. EAP-TLS remains tenant opt-in; EAP-TLS replication is automatic with HA. See the [EAP-TLS guide](EAP_TLS.md) for standalone and HA setup.

## Upgrade an existing installation

1. Take independent database and configuration backups and rehearse on a disposable copy. Preserve `.env`, Compose overrides, database and certificate volumes, generated RADIUS configuration and the local backup volume. For EAP-TLS, preserve the CA encryption key separately from the database and retain the RADIUS EAP server certificate and key on each node. Application JSON exports are not full database or PKI recovery.
2. Verify the archive with `sha256sum -c SHA256SUMS`. Leave the matching `SHA256SUMS` next to the archive and extract it outside the existing installation. Do not run the setup wizard over the existing `.env` or invoke the old installed updater.
3. With the **existing installation directory as your working directory**, run the separately extracted updater against the verified local archive:

   ```sh
   bash /absolute/path/radiusstack-6.4.2/upgrade.sh --to 6.4.2 --archive /absolute/path/radiusstack-source.tar.gz
   ```

4. Verify MariaDB health, the portal, existing authentication and accounting, and UDP statistics polling. The 6.4.1 polling fix and default Docker log rotation are preserved. If a container still has old logging settings, a restart will not update them; see [Docker logging](DOCKER_LOGGING.md) for inspection and recreation guidance. If the updater stops, inspect its log and the backup before retrying or restarting writers. A source rollback does not reverse SQL migrations.
5. Upgrade a validated HA pair standby-first and follow the [mixed-version and issuer-key instructions](EAP_TLS.md#signing-keys-upgrade-and-rotation). EAP-TLS replication follows `HA_ENABLED=true` and explicit `HA_ROLE` values. Retain the original EAP CA wrapping key until rewrap is complete, and preserve `HA_API_TOKEN` for existing token-wrapped issuers. Do not rely on failover until both nodes are upgraded, replication is confirmed and a real supplicant authenticates against both NAS targets.

Provision tenant CAs, issue credentials and revoke on the primary only. The authentication-only standby cannot replace the issuer. During a replication outage, it may still accept a revoked certificate until it receives the new state. Snapshots are limited to 512 active tenant CAs, 20,000 active certificate records and 6 MiB of encoded data. See the [EAP-TLS guide](EAP_TLS.md) for failover and recovery limits.

**Do not use GitHub-download mode until the exact 6.4.2 tag, release asset and trusted digest are published and independently verified.** Consult the adjacent `BUILD_INFO.txt`, if supplied, for the checks actually performed on the package.

---

# RadiusStack 6.4.1

Source package for fresh installations and upgrades from **6.4.0**. See the [6.4.1 release notes](RELEASE_6.4.1.md). This release adds no schema changes; the updater still checks for and applies any pending migrations bundled from previous releases. If upgrading an older installation, review the previous release guidance below and rehearse against a disposable copy of the actual source and database state before proceeding.

## Fresh installation

Obtain `radiusstack-source.tar.gz` and its matching trusted `SHA256SUMS`. Run `sha256sum -c SHA256SUMS` from their directory before extraction. Extract the archive and enter `radiusstack-6.4.1`:

```sh
bash setup_env.sh
docker compose config -q
docker compose up -d --build
```

The wizard creates a private `.env`; the archive supplies only `.env.example`. EAP-TLS remains opt-in and unavailable in HA mode. See the [EAP-TLS guide](EAP_TLS.md) for non-HA setup.

## Upgrade an existing installation

1. Take independent database and configuration backups and rehearse on a disposable copy. Preserve `.env`, Compose overrides, the database and certificate volumes, generated RADIUS configuration and the local backup volume. If EAP-TLS is configured, preserve its CA encryption key separately from the database and retain the shared EAP server certificate and key. Application JSON export is not full database or PKI recovery.
2. Verify the archive with `sha256sum -c SHA256SUMS`. Leave the matching `SHA256SUMS` next to the archive and extract it outside the existing installation. Do not run the setup wizard over the existing `.env` or invoke the old installed updater.
3. With the **existing installation directory as your working directory**, run the separately extracted updater against the verified local archive:

   ```sh
   bash /absolute/path/radiusstack-6.4.1/upgrade.sh --to 6.4.1 --archive /absolute/path/radiusstack-source.tar.gz
   ```

4. Verify that existing service containers use the new log settings (`json-file`, `max-size=200m`, `max-file=6`: up to five rotated logs plus the active log). A restart alone does not change a container's logging configuration. If the updater did not recreate MariaDB and it still has the old settings, schedule a database interruption, confirm the backup and persistent volume, then recreate only MariaDB using the installation's usual Compose project and overrides:

   ```sh
   docker compose up -d --no-deps --force-recreate mariadb
   docker inspect --format '{{json .HostConfig.LogConfig}}' "$(docker compose ps -q mariadb)"
   ```

   Do not remove the database volume. Check any local Compose overrides that replace the default logging settings.
5. Verify MariaDB health, the portal, existing authentication and accounting, and that UDP statistics polling continues without crashing. If the updater stops, inspect its log and the backup before retrying or restarting writers. A source rollback does not reverse any previously pending SQL migrations applied during the upgrade.

**Do not use GitHub-download mode until the exact 6.4.1 tag, release asset and trusted digest are published and independently verified.** Consult the adjacent `BUILD_INFO.txt`, if supplied, for the checks actually performed on the package.

---

# RadiusStack 6.4.0

Source package for fresh installations and upgrades from **6.3.0**. The package baseline is the verified 6.3.0 source; an older installed version marker is not proof that all prior migrations or package changes have been applied. For an older installation, identify and rehearse the actual source and database state on a disposable copy. See the [6.4.0 release notes](RELEASE_6.4.0.md) and [EAP-TLS guide](EAP_TLS.md).

## Fresh installation

Obtain `radiusstack-source.tar.gz` and its matching trusted `SHA256SUMS`. Run `sha256sum -c SHA256SUMS` from their directory before extraction. Extract the archive and enter `radiusstack-6.4.0`:

```sh
bash setup_env.sh
docker compose config -q
docker compose up -d --build
```

The wizard creates a private `.env`; the archive supplies only `.env.example`. For tenant opt-in, trusted HTTPS, server identity and signing-key prerequisites, see the [EAP-TLS guide](EAP_TLS.md).

## Upgrade from 6.3.0

1. Take independent database and configuration backups; make a disposable copy for rehearsal. Preserve `.env`, Compose overrides, database and certificate volumes, generated RADIUS configuration and any local backup volume. If EAP-TLS was already configured, retain its CA encryption key separately from the database and preserve the shared EAP server certificate and key. Application JSON exports do not provide full database/PKI recovery.
2. From the archive directory, verify `sha256sum -c SHA256SUMS`. Leave the matching checksum file next to the archive, with the exact `radiusstack-source.tar.gz` digest entry. Extract the archive to a **separate directory outside the installation**. Do not run the setup wizard against your existing `.env` or use the old installed updater.
3. With the **existing installation directory as your working directory**, execute the bundled 6.4.0 updater from the verified extracted directory:

   ```sh
   bash /absolute/path/radiusstack-6.4.0/upgrade.sh --to 6.4.0 --archive /absolute/path/radiusstack-source.tar.gz
   ```

4. The EAP-TLS migrations add tenant CA, user, enrolment, device certificate and policy records. For instances with the earlier EAP-TLS policy, the former 15-minute default changes to 24 hours; other configured values and already issued link expiries are unchanged. A source rollback does not reverse SQL migrations. If the updater stops, inspect its log, the database and the backup before restarting writers or retrying.
5. On the rehearsal copy, verify the portal, existing authentication and accounting, and preserved settings and data. If you intend to use EAP-TLS, also verify trusted HTTPS enrolment and real supplicant authentication through the intended direct NAS before enabling it for users. Keep HA disabled on unvalidated pairs; enabling HA does not provide EAP-TLS failover.

**Do not use GitHub-download mode until the exact 6.4.0 tag, release asset and trusted digest are published and independently verified.** Consult the adjacent `BUILD_INFO.txt`, if supplied, for the checks actually performed on the package.

## Previous release guidance

# RadiusStack 6.3.0

Complete server source for fresh installs and upgrades from **6.2.3**. See [6.3.0 release notes](RELEASE_6.3.0.md) and the [administrator SAML guide](SAML.md).

## Fresh installation

Verify the archive with `sha256sum -c SHA256SUMS`, extract it and enter `radiusstack-6.3.0`:

```sh
bash setup_env.sh
docker compose config -q
docker compose up -d --build
```

The wizard creates a private `.env`; the archive contains only `.env.example`. Keep local recovery access when setting up SAML. SAML and IdP group elevation are off by default and do not change NAS or RADIUS user authentication.

## Upgrade from 6.2.3

Take an independent database and configuration backup. Preserve your private `.env`, Compose overrides, database, certificates and persistent backup volume. The additive SAML migrations create administrator bindings and provider configuration, then add the IdP-managed flag. Source rollback does not undo SQL migrations.

**Do not use GitHub-download mode for 6.3.0 until the exact GitHub tag, source asset and trusted digest are published and verified.** For a local archive, verify the adjacent checksum, extract to a separate directory, and run the bundled updater with the **existing installation directory as your working directory**:

```sh
bash /absolute/path/radiusstack-6.3.0/upgrade.sh --to 6.3.0 --archive /absolute/path/radiusstack-source.tar.gz
```

Do not run the setup wizard over the existing customized `.env`. Use the bundled updater rather than an updater from 6.2.2 or earlier, which may omit the Nginx config. See the adjacent `BUILD_INFO.txt` for the checks actually performed. Leave HA disabled on unvalidated pairs.

## Previous release guidance

# RadiusStack 6.2.3

Complete server source for fresh installs and upgrades, including all changes since **6.2.2**. See [RELEASE_6.2.3.md](RELEASE_6.2.3.md), [LARGE_JSON_RESTORE.md](LARGE_JSON_RESTORE.md) and [AUDIT_COVERAGE.md](AUDIT_COVERAGE.md).

## Fresh installation

Verify `radiusstack-source.tar.gz` against its adjacent `SHA256SUMS`, extract it and enter `radiusstack-6.2.3`, then:

```sh
bash setup_env.sh
docker compose config -q
docker compose up -d --build
```

The archive has `.env.example` and the Bash wizard, **not .env**. The wizard creates a private mode-0600 file; review host identity, ports and secrets. Preserve shared primary keys/token when configuring an HA secondary; leave HA disabled on unvalidated pairs.

## Upgrade from 6.2.2

Keep the existing private `.env`, Compose overrides, database, generated RADIUS configuration, certificates and persistent backup volume. Take an independent backup and rehearse on a copy first. This release adds no new SQL migration relative to 6.2.2; the existing migration set is retained. A source rollback does not undo database DDL or restore changes.

**Do not run `./upgrade.sh --to 6.2.3` in GitHub-download mode until Dean publishes and verifies the exact tag, source asset and trusted digest.** The staged directory is not a GitHub download source.

**For the first upgrade from 6.2.2 or earlier, you must use the verified 6.2.3 bundled updater from a separate extracted directory. Do not invoke the older installed updater: it does not deploy web_ui/nginx.conf, so the new upload limits would remain inactive.** Verify the adjacent `SHA256SUMS`, extract the archive outside the existing installation, then run the command below with the **existing installation directory as the working directory**:

```sh
bash /absolute/path/radiusstack-6.2.3/upgrade.sh --to 6.2.3 --archive /absolute/path/radiusstack-source.tar.gz
```

The 6.2.3 updater backs up, deploys and restores Nginx configuration, documentation, README, wizard and public environment template alongside application code. It does not overwrite private `.env` or Compose overrides, and refuses symlinked newly managed targets. A failed upgrade leaves writers stopped for database/rollback review; recreate services after that review if any bind-mounted files/directories were replaced.

Do not run setup_env.sh over an existing customized `.env`. See the adjacent BUILD_INFO.txt for the original-updater gap reproduction, fresh-install checks and verified bundled-updater rehearsal. The 700 MB restore limit is decimal bytes; allow staging/database disk headroom, and check any external proxy limits. The older manual backup-generation endpoint is unchanged.

## Previous release guidance

# RadiusStack 6.2.2

Complete server source for fresh installations and upgrades, including all changes since 6.2.1. See [RELEASE_6.2.2.md](RELEASE_6.2.2.md) and [LOCAL_JSON_BACKUPS.md](LOCAL_JSON_BACKUPS.md).

## Fresh installation

Verify the archive against its adjacent SHA256SUMS, extract it, enter `radiusstack-6.2.2`, then:

```sh
bash setup_env.sh
docker compose config -q
docker compose up -d --build
```

The wizard creates a private mode-0600 `.env`; the package contains only `.env.example`. Review the host identity, ports and secrets before starting. For HA, reuse shared primary keys on the secondary. All initialization SQL and migrations are included, including the new local backup tables and persistent `/backups` volume.

## Upgrade

Keep the existing private `.env`, Compose overrides, database, generated RADIUS dictionary, certificates and backup volumes. Take an independent backup and rehearse on a copy first. The additive migration creates `backup_jobs` and `local_backups`; source rollback does not undo database DDL.

**Do not run `./upgrade.sh --to 6.2.2` in GitHub-download mode until Dean publishes and verifies the exact 6.2.2 source asset and trusted digest.** This declaration stages files only; it does not publish or upgrade a running installation.

For a local archive, first verify the adjacent SHA256SUMS. An installed updater with `--archive` support can be run from the existing installation directory:

```sh
./upgrade.sh --to 6.2.2 --archive /absolute/path/radiusstack-source.tar.gz
```

If the installed updater lacks this support, use the verified 6.2.2 bundled updater copied to a separate executable path, still invoked from the existing installation directory. Do not assume the new archive repairs an old updater before it starts. Do not run setup_env.sh over an existing customized `.env`. See BUILD_INFO.txt alongside the staged archive for actual fresh-install and local-upgrade validation. Published-download and lossless two-peer HA operation are not established by this package.

## Previous release guidance

# RadiusStack 6.2.1 source candidate

**Not yet published.** This is a manually staged source candidate. Do not use the remote-download upgrade command until Dean publishes the exact 6.2.1 GitHub tag, asset, and verifiable digest. HA remains unvalidated for lossless two-node operation; see [RELEASE_6.2.1.md](RELEASE_6.2.1.md).

Fresh install: verify and extract `radiusstack-source.tar.gz`, run `bash setup_env.sh` to create a private `.env`, then validate with `docker compose config -q` and build the migrator, RADIUS and API images before starting services. The initialization schema includes `expected_plan_pod_enforcements` on the HA reconcile state table.

Upgrade: retain the existing private `.env`, Compose overrides, database and certificates. The 6.2.1 migration adds `expected_plan_pod_enforcements` without deleting existing data. The bundled updater supports `--to 6.2.1 --archive /absolute/path/radiusstack-source.tar.gz` with an adjacent matching `SHA256SUMS`; run it only on a **disposable copy** first, after confirming the already-installed updater supports `--archive`. A source rollback does not undo database migrations. Never substitute the staged candidate path for a published GitHub Release asset.

---

# RadiusStack 6.2.0 source candidate

**Known HA data-integrity risk:** do not enable HA on unvalidated pairs. See [RELEASE_6.2.0.md](RELEASE_6.2.0.md) for the committed-write ordering, scanner, and restart limitations. The local 192.168.4.37 installation was marked 6.1.1; preserve its full source and database before replacing files. This source candidate has not been published to GitHub.

Fresh installation: extract the verified `radiusstack-source.tar.gz`, run `bash setup_env.sh` to generate a private `.env`, then from that directory validate, refresh images and build explicitly:

```sh
docker compose config -q
docker compose pull --ignore-buildable mariadb web_ui phpmyadmin
docker compose build --pull db-migrate radius api
docker compose up -d
```

The source archive must include all `db-init` and `db-migrations` SQL and must not contain `.env`. `--pull` checks for newer patched images within the selected tag; it does not change a runtime major version or update an already-running container on its own. During an upgrade, this **new** updater checks fresh bases and pulls registry-hosted images **before downtime**, but an existing installation executes its **already-installed older updater first**; the new behavior takes effect only after that updater has been installed for subsequent upgrades. For the first upgrade using an older updater, release engineering must separately preflight `docker build --pull` and the staged images without changing production containers. The registry-hosted image pull uses the existing Compose configuration; if a release changes an image tag, independently pre-pull and validate that new tag before downtime. Refresh and test the pinned major/minor lines at every release, including Node, FreeRADIUS, MariaDB, Python, Nginx and phpMyAdmin; do not use an untested `latest` runtime tag. The Node API now targets Node 24 LTS instead of end-of-life Node 18. Rehearse container builds and application/RADIUS behavior on a disposable copy before deploying this candidate; a fresh base or major runtime can break dependencies/configuration. A failed registry pull stops the upgrade preflight rather than silently using a cached base. Node dependencies are installed by `npm install` (no lockfile), so image refresh alone does not guarantee reproducible dependency versions or fix dependency-level vulnerabilities. Existing installations remain unchanged until rebuilt/recreated from a verified release. The updater does **not** recreate MariaDB automatically: a fresh pull alone leaves the currently running database image untouched; update it separately with a database backup, MariaDB version-compatibility review and a verified restart.

Before GitHub publication, the installed updater's remote-download mode will not find 6.2.0. The bundled updater also supports `--to 6.2.0 --archive /absolute/path/radiusstack-source.tar.gz`; it requires an adjacent, matching `SHA256SUMS` and checks the archive before downtime. Use that bundled script from the installation directory, **not** an older installed updater that has no `--archive` option. It backs up code and dumps the whole database, then applies pending migrations and starts services. It does not roll back database DDL if a later step fails. Preserve `.env`, Compose overrides and certificate volumes. For published upgrades, use `./upgrade.sh --to 6.2.0` only after the exact GitHub asset and `sha256:` Release digest have been published and verified.

---

# RadiusStack 6.1.3 source candidate

This candidate is not yet a published GitHub Release or project tag. The installed updater is `upgrade.sh` (not `update.sh`). It fetches the named `radiusstack-source.tar.gz` asset from the GitHub Release tagged `6.1.3` and requires its published SHA-256 digest. The local release directory is not its download source. **Do not run `./upgrade.sh --to 6.1.3` before Dean publishes and verifies that exact asset.** Rehearse on a copy of the installation and preserve the private `.env`, database, certificates, Compose overrides, and generated RADIUS configuration.

## Changes since 6.1.2

The downstream destination modal has Hour, Day, Week, Month and Year totals, per-second rates, a seven-unit chart, manual Refresh and default-on Auto-refresh. Names are bold and clickable. See [RELEASE_6.1.3.md](RELEASE_6.1.3.md). The complete archive retains the 6.1.2 vendor feature and all earlier migrations.

## Fresh installation (after publication)

Extract `radiusstack-6.1.3/` and run `bash setup_env.sh` (or copy `.env.example` to a mode-0600 private `.env` and configure it), then validate Compose. The initialization schema includes both `mac_auth_devices.vendor_name` and `downstream_proxy_stats_minutes`.

## Upgrade from 6.1.1 or 6.1.2 (after publication)

From the **existing installation**, run `./upgrade.sh --to 6.1.3` only after the GitHub Release asset and digest have been published and verified. The migration runner applies pending vendor and downstream-statistics migrations in order, preserving existing data; an existing instance already on 6.1.2 receives only the new statistics table. The currently installed updater runs first; a fixed updater inside the new archive cannot repair an older updater before it starts. Schema changes are not rolled back with source.

## Historical 6.1.2 guidance

# RadiusStack 6.1.2 source candidate

This is a declared **candidate**, not a published GitHub Release or a project tag. **Do not run `./upgrade.sh --to 6.1.2` until Dean has published the exact `6.1.2` tag and `radiusstack-source.tar.gz`, independently verified its SHA-256 digest, and rehearsed the upgrade on a copy of the installation.** The installed 6.1.1 updater is the script that runs first; do not assume a fixed script inside this archive can repair an earlier updater before it starts. Preserve the existing private `.env`, database, certificates, generated configuration, and Compose overrides. The archive contains `.env.example` and `setup_env.sh`, but no `.env`.

## Changes since 6.1.1

MAC-auth vendor names are resolved locally at creation (including auto-create), stored, and backfilled in bounded batches. The per-tenant display checkbox defaults on; unknown vendors show `(Unknown Device Vendor)`. Settings cards have the requested RadSec/Notifications/Reply Attribute Catalogue visual changes, TOTP expiry is in General Settings, and Profile shows the authenticated administrator role below the version. See [RELEASE_6.1.2.md](RELEASE_6.1.2.md) for details. The complete archive retains all 6.1.1 files and earlier migrations.

## Fresh installation (after publication)

Extract the verified `radiusstack-6.1.2/` archive and run `bash setup_env.sh`, or copy `.env.example` to `.env`, set private values, and restrict mode to 0600. For HA secondaries, reuse shared keys and token from the primary. Validate with `docker compose config -q` before starting the stack. The initialization schema already includes `mac_auth_devices.vendor_name`.

## Upgrade from 6.1.1 (after publication and rehearsal)

The migration adds one nullable `vendor_name` column to `mac_auth_devices`; the API performs a bounded backfill of existing rows after startup. A rollback of source does not roll back database DDL. Do not run the command below before the published asset's digest and the previous installation's updater path have been verified:

```sh
./upgrade.sh --to 6.1.2
```

## Historical 6.1.1 guidance

### RadiusStack 6.1.1 source release

This document describes the **declared source version**, not a published GitHub Release. The `6.1.1` tag and release asset do not exist merely because `VERSION` changes. **Do not run an asset-based upgrade until Dean publishes the exact tag and source asset, verifies their digest, and rehearses the upgrade on a copy of the installation.** This archive has `.env.example` and `setup_env.sh` but **no `.env`**. Keep the existing installation's private `.env`, Compose overrides, database volumes, certificates and backups.

## Changes since 6.1.0

- Users and MAC-auth devices can be disabled/re-enabled in their edit forms; disabled identities appear red. The API uses tenant-scoped `Auth-Type := Reject` for local authentication; proxy-only downstream accepts intentionally remain valid. No schema migration is required.
- Disabling another admin's MFA now requires Admins read-write permission.
- Unused user/executive and failed-auth PDF exports are removed, with their Chromium/Puppeteer runtime dependency. JSON reports remain; clients calling PDF endpoints need to migrate.
- Browser-rendered RADIUS/admin data is escaped in affected pages to prevent HTML and inline-handler injection.
- Fresh-install setup gains the Bash `setup_env.sh` wizard, and the release archive omits `.env` entirely. See [RELEASE_6.1.1.md](RELEASE_6.1.1.md) for details and [RELEASE_6.1.0.md](RELEASE_6.1.0.md) for the preceding release's features.

## Fresh installation

After obtaining and verifying the published archive, extract it and enter `radiusstack-6.1.1`. Run `bash setup_env.sh` to create a private mode-0600 `.env` (choose HA Y or N, then answer the setup prompts), **or** run `cp .env.example .env && chmod 600 .env` and replace every public default secret before exposing the service. On an HA secondary, reuse the primary's shared HA token and encryption/session keys rather than generating independent values. Set the actual host IP/DNS, ports and peer address for your installation. Then:

```sh
docker compose -f docker-compose.yml config -q
docker compose -f docker-compose.yml up -d --build
```

Verify migrations and the API, web and Radius listeners on a disposable environment before production use. Test both members of an HA pair before relying on failover.

## Upgrade from 6.1.0

**Do not run this command until the 6.1.1 GitHub Release asset is actually published and its metadata exposes the correct `sha256:` digest.** Back up independently and rehearse the exact published asset on a copy of the installation first. Run the installed upgrader from the existing installation directory, not a script extracted from the new archive:

```sh
./upgrade.sh --to 6.1.1
```

The installed updater requires an existing `.env` and preserves it; a fresh archive has no `.env`. Do not replace the private file with `.env.example`. If the old installation's updater cannot process the published archive, stop: a corrected updater inside the new archive cannot repair the old updater before it starts. Use only a separately verified bootstrap path. These changes do not require a new schema migration, but older migrations remain packaged for upgrades from earlier versions. The exact published-asset upgrade and two-member failover have **not** been rehearsed by this declaration. Database DDL from any migration is not rolled back by a source rollback.

## Release identity

Planned Git tag: `6.1.1` (no `v`). Planned asset: `radiusstack-source.tar.gz`, rooted at `radiusstack-6.1.1/`. The local candidate is not a published release. After Dean publishes it, verify the downloaded asset digest against the Release metadata and both extracted version markers before using an updater on a customer system.

## Optional `rsview` PATH shortcut

Run `./rsview` from the installation directory, or, after installing, create a shortcut on the Docker host:

```sh
sudo ln -s /absolute/install/path/rsview /usr/local/bin/rsview
```

Replace the source with the absolute path to the installed `rsview`. If the destination exists, inspect it instead of overwriting it. Setup and upgrade do not create a system-wide link.
