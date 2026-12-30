# RadiusStack maintenance diagnostics

Run from the RadiusStack installation's `scripts` directory on the Docker host:

```bash
cd /opt/radiusstack/scripts
./maintenance-tasks.sh
```

Or use the full script path from another working directory:

```bash
/opt/radiusstack/scripts/maintenance-tasks.sh --topic overview
```

The installed script selects the running Compose `api` container whose physical working directory matches the parent of `scripts/`. It will not fall back to a different stack if that installation is stopped, and it refuses ambiguous matches. Use `--path DIR` to select a different working directory, `--project NAME` for a specific Compose project, or both to require both matches. A standalone copy outside `scripts/` retains the current/script-directory preference and the single-running-API fallback. The menu pins the selected API; relaunch if that container is replaced. Use the intended Docker context and an account allowed to inspect and exec into the API container.

Topics: `ha`, `audit`, `auth`, `accounting`, `backups`, `sessions`, and `overview`. Each offers `--mode summary|counts|history|all`. In the menu, `B` goes back and `Q` or EOF quits. Opening the menu alone does not query the database.

The helper does not start, stop or restart services, read host `.env`, or modify data. Database diagnostics use bounded read-only queries. Counts marked capped are lower bounds; unavailable does not mean zero. Recent evidence is limited to known log/audit categories and does not expose raw log or audit bodies, credentials, or session identities. Retention counts show candidates, not guaranteed deletions. Backup diagnostics do not open archives.

## Scheduled cleanup limits

Accounting, Auth Log and Audit Log Maintenance remain opt-in Global Settings. Each enabled task waits its configured check interval, or at least **10 minutes**, after its preceding attempt finishes in the current API process. Partial and failed attempts also cool down; being paused before any HA batch starts does not start a cooldown. The scheduler checks once a minute, so the next run can begin later. The cooldown is in memory and is not carried across API restarts or failover.

| Task | Standalone candidates per run | HA candidates per run |
| --- | ---: | ---: |
| Accounting | 10,000 | 5,000 |
| Auth Log | 20,000 | 10,000 |
| Audit Log | 10,000 | 5,000 |

These are ceilings, not deletion guarantees. Accounting excludes open or plan-protected rows and HA accounts for outstanding proof retries within the cap. In HA log cleanup, identical copies count once; distinct versions count separately even if the record ID is the same. An HA task releases the producer gate after each complete batch, including its committed peer acknowledgement and local result. Pause waits for the active batch and does not admit another while paused. A later scheduled run continues from the last committed scan position. Ordinary HA delivery and Full Sync retain their existing controls.

New interval edits must be 10 minutes or more. Smaller values already stored or restored remain enabled if previously enabled and run at the effective 10-minute minimum. They are not rewritten or given new defaults. Configure on the primary and upgrade both nodes; the v1 retention wire format and stored-policy comparison are unchanged. An old standby may refuse progress for pages with tied timestamps because its scan can order decimal IDs as text. A check that rejects a misordered page deliberately keeps local data intact.

Upgrades manage only `scripts/maintenance-tasks.sh`, not the rest of `scripts/`. A preexisting root-level `maintenance-tasks.sh` is left intact; use the new path for installation-scoped selection.
