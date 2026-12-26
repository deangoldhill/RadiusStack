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

Upgrades manage only `scripts/maintenance-tasks.sh`, not the rest of `scripts/`. A preexisting root-level `maintenance-tasks.sh` is left intact; use the new path for installation-scoped selection.
