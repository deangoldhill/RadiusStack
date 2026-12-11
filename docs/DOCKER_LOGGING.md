# Docker log rotation

The RadiusStack Compose file sets Docker's `json-file` driver for every service, including the one-shot database migrator. Each log rolls at `200m`. Docker counts the active file in `max-file`, so `max-file: "6"` keeps up to five rotated files plus the active one. Rotation is size-based, not time-based. Debug logging can shorten the time covered by the retained files.

New containers pick up these settings automatically. Existing containers must be recreated; `docker compose restart` does not change their logging policy. Plan a maintenance window for any existing database container that an upgrade leaves in place, and verify `docker compose config` and the local image selection before recreating it. Preserve named volumes and do not use `down -v`. Export any logs you still need before recreation; Docker removes the old container's log history when it removes that container. Treat debug logs as sensitive and use debug mode only while diagnosing a problem.

From the installation directory, verify the actual logging configuration without reading log contents:

```sh
docker compose ps --all --quiet | xargs -r docker inspect --format '{{.Name}} {{json .HostConfig.LogConfig}}'
```

This policy applies to the RadiusStack Compose project only, not unrelated Docker workloads on the host.
