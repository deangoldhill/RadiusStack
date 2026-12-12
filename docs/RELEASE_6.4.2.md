# RadiusStack 6.4.2

6.4.2 adds opt-in tenant EAP-TLS authentication failover for two-node HA pairs, with an authentication-only standby. Standalone EAP-TLS and existing password authentication are unchanged.

## EAP-TLS high availability

- Upgrade **both nodes** before opting in. With `HA_ENABLED=true` on both, keep explicit `HA_ROLE=primary` and `HA_ROLE=secondary` settings and set `EAP_TLS_HA_ENABLED=true` on both. Verify the expected server name and trusted CA on each node, check the standby's replication confirmation and test real supplicant authentication through a directly connected IPv4 RADIUS NAS before relying on failover. RadSec and downstream proxying are not supported for EAP-TLS.
- Provision tenant CAs, issue device credentials and revoke on the **primary only**. The existing encrypted HA channel replicates public tenant CA certificates and authentication records, not signing keys, enrolment codes or device private keys. The in-app role controls disallow promotion of the standby while EAP-TLS HA is enabled. NAS failover starts a new EAP exchange and does not require promotion.
- Replication is asynchronous. The primary continues to authenticate valid devices during a peer link outage. A revocation prevents new authentications on the primary, but the standby uses its last replicated state and may still accept a revoked certificate until replication catches up. Recent issuances and disables may also be missing. Revocation does not disconnect established sessions.
- The encoded snapshot is limited to **512 active tenant CAs**, **20,000 active certificate records** and **6 MiB**. Issuance and re-enablement that would exceed a limit are rejected; revocation and disabling remain available. Ordinary HA Full Sync does not copy EAP-TLS issuer data or bypass these limits. See the [EAP-TLS guide](EAP_TLS.md) for setup, failover checks and recovery.

## Database and operations

- The bundled updater applies the EAP-TLS HA replica schema and any pending migrations. Source rollback does not reverse SQL migrations.
- The UDP statistics polling fix and default Docker `json-file` rotation (`200m`, `max-file=6`: five rotated logs plus the active log) were introduced in 6.4.1 and are retained. A container restart does not apply logging changes; see [Docker logging](DOCKER_LOGGING.md) if a container still has old settings.

## Install or upgrade from 6.4.1

Follow the [upgrade guide](UPGRADE.md) for fresh install and upgrade steps. Back up independently and rehearse on a disposable copy. Verify `radiusstack-source.tar.gz` against its matching adjacent trusted `SHA256SUMS` using `sha256sum -c SHA256SUMS`; extract it outside the installation. With the **existing installation as your working directory**, run the updater from the separately extracted package, not the old installed updater:

```sh
bash /absolute/path/radiusstack-6.4.2/upgrade.sh --to 6.4.2 --archive /absolute/path/radiusstack-source.tar.gz
```

Keep the existing private `.env`; do not rerun the setup wizard over it. Do not use GitHub-download mode until the exact tag, source asset and trusted digest are published and independently verified.
