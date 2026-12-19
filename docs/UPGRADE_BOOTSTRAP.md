# Upgrade note: release-pinned updater bootstrap (6.4.5)

The original updater used the requested release's source but kept running the installed script. When advancing to 6.4.4, that could omit the two new phpMyAdmin Compose fragments from the overlay, fail Compose validation before migration and restore the old source with writers stopped. The bootstrap-capable updater selects the exact target archive's updater first. The target updater owns the build, backup, source overlay, migration and rollback. The change adds no schema migration.

See [Upgrade](UPGRADE.md#updater-bootstrap-for-existing-installations) for the one-time trusted entry point and the local archive route. The original 6.4.4 package and its published checksums are unchanged. Operators using 6.4.4 today should not target 6.4.4 again; use the launcher when a newer verified target is available.

Maintain the target updater's `--to VERSION --archive /absolute/path/radiusstack-source.tar.gz` apply-only interface. The launcher supplies a private archive and matching manifest, and never executes the copy fetched from `main`, even if it is byte-identical to the verified target script.

## FreeRADIUS readiness (6.4.5)

An updater containing this fix runs the target RADIUS image's `/usr/local/sbin/radiusstack-restore-ready` healthcheck before completing the upgrade. The check requires `radiusd` as PID 1 and both UDP authentication/accounting listeners to be bound. A startup shell alone no longer satisfies the check. On a persistent failure, the updater stops writers and restores old code; it does not undo applied database migrations.

The launcher still runs the exact verified target updater. An older archive, including 6.4.4, retains its own readiness behavior even when launched by a newer bootstrap. The check does not change RadSec configuration or repair missing certificates.
