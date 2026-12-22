# RadiusStack 6.4.10

Source release for fresh installations and upgrades from 6.4.9. No database schema migrations are added. Preserve the existing MariaDB volume and the node-local `database_health` volume on upgrade.

- **Global Settings → System Health & Containers → Database statistics** now lists Entire Database, Users table, Audit log, Auth log, and Accounting. Sizes represent MariaDB data and index allocation, not disk free space or backup size. The `≈` marker identifies engine row estimates. The Users count is the exact number of distinct login identities, excluding MAC-auth devices; its size includes all credential and check rows. Use the `?` beside Database statistics for these definitions.
- The Last 7 days column shows daily UTC record counts from samples actually collected on this node. Missing samples are gaps, not zeroes. History persists across container restarts and is not replicated by HA or included in database backups.
- The NAS Clients table now requests 25, 50, or 100 rows per page with server-side search and sorting. Totals reflect the selected scope and filter; requests beyond the last page return the last available page. `GET /api/nas` still returns the legacy array when neither `page` nor `page_size` is supplied.

See [the upgrade guide](UPGRADE.md). Until this asset is published, use the checksum-verified updater extracted separately from the archive with `--archive`.
