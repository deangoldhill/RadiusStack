# Authentication methods in Auth Logs

**Method** describes the terminal RADIUS authentication attempt, not the transport. TTLS and PEAP describe the negotiated outer tunnel, even when it uses PAP or MS-CHAPv2 inside. TLS means EAP-TLS, not RadSec. ClearText identifies non-EAP RADIUS PAP (`User-Password`); it does not indicate whether the network transport is encrypted. Non-EAP CHAP and MS-CHAP use their own labels. Old rows and attempts that stop before a supported method is known are stored as `NULL` and display as **Unknown**. Connection failures that never reach RADIUS post-auth do not create an authentication row.

The Auth Logs, failed-auth and per-user report APIs expose `auth_method`. They do not return the historical `pass` field. New rows keep that legacy column empty; JSON auth-log export and restore omit historical authentication secrets. This change does not purge existing data in place: handle any older database copies and backups under the existing credential-retention policy.

## HA upgrade constraint

Apply the additive `20261215_authlog_method.sql` migration to **both** databases before starting a new API/RADIUS writer. Older RADIUS writers can keep using the existing column list during that database-first step. A non-NULL method must never be discarded to make replay into an unmigrated peer succeed; the normal retry holds that row until the receiving schema is ready. Avoid Full Sync and log reconciliation during the version transition; reconcile only after both nodes have the same schema and application version. Do not replay by clearing the queue or resetting cursors. Mixed-version log writes from old RADIUS do not acquire a method retroactively.
