# RadiusStack 6.4.9

Source release for fresh installations and upgrades from 6.4.8. It adds one migration for the HA queue. Existing ledger rows remain unchanged.

- On a paused primary, config import no longer requires an empty HA queue. During certificate-inclusive in-place restore, committed replacement retires superseded configuration replay entries without deleting them or retiring audit/accounting entries. A rolled-back restore leaves the pause and original queue eligibility intact.
- A successful restore no longer creates a persistent HA hold. Old hold markers are ignored without deleting them. Ordinary pause remains in effect, and an active or interrupted restore still blocks HA operations until verified recovery.
- Use the primary to **Pause HA → Import config → Import the EAP server certificate and key on the secondary if different (include the CA chain when needed) → Log Reconcile → Resume HA → Full Sync**. Keep the secondary out of client service until verified. Full Sync does not delete secondary-only users, and the dedicated tenant EAP-TLS projection is separate.
- The local Documentation page includes Docker-based offline extraction of encrypted deployment environment values. The standalone [environment data recovery guide](env_data_recovery.md) is included in the source package.

See the [upgrade guide](UPGRADE.md) and [HA restore workflow](PORTAL_PKI_IN_PLACE.md). This package is not published; use the checksum-verified, separately extracted updater with `--archive` as documented.
