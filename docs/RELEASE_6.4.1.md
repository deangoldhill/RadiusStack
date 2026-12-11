# RadiusStack 6.4.1

Maintenance release from **6.4.0**.

- **UDP statistics:** Fixed a crash during UDP statistics polling.
- **Docker logs:** Every bundled Compose service uses `json-file` rotation at `200m` per file, retaining up to five rotated files plus the active log (`max-file=6`). Existing containers pick up the new settings only on recreation, not on restart. Verify MariaDB after upgrading; if the updater left it unchanged, recreate it during a maintenance window with the existing database volume. See [Docker logging](DOCKER_LOGGING.md).
- **Database:** No schema changes from 6.4.0. Previously bundled migrations remain available for older installations.
- **EAP-TLS:** HA support is not included in 6.4.1. The 6.4.0 guard remains in place: EAP-TLS is unavailable in HA mode. Existing non-HA EAP-TLS support is unchanged.

## Install or upgrade

Follow the [upgrade guide](UPGRADE.md). Verify `radiusstack-source.tar.gz` against its matching adjacent `SHA256SUMS` and extract it outside the installation. With the **existing installation as your working directory**, invoke the bundled updater from the separately extracted package, not the old installed updater:

```sh
bash /absolute/path/radiusstack-6.4.1/upgrade.sh --to 6.4.1 --archive /absolute/path/radiusstack-source.tar.gz
```

Back up independently and rehearse on a disposable copy before upgrading. Do not use GitHub-download mode until the exact tag, asset and trusted digest are published and independently verified.
