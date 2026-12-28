# Recover encrypted deployment settings from a RadiusStack backup

Use the RadiusStack API Docker image to decrypt the deployment environment attachment in a backup. The image already includes the extractor, Node.js 24, and its dependencies. You do **not** need Node.js or npm on the host, and the command does not restart RadiusStack or restore the backup.

## Use the installed helper (6.4.14 or later)

In an interactive terminal on the Docker host, run this from the installation directory:

```bash
./scripts/env_data_restore --config /absolute/path/to/backup.json
```

The default output is `/absolute/path/to/backup.json.env-data.json`, a new owner-only file. Use `--output /absolute/private/directory/legacy.env` for an older attachment that contains the exact original file bytes. If the installed API container is unavailable, add `--image LOCAL-API-IMAGE` to select an already built compatible image. The helper prompts for the backup passphrase without echoing, runs offline, refuses to overwrite any file or output to `.env`, and never applies the recovered values. Store the output as a secret. If the helper is not installed, use the Docker procedure below.

## 1. Find the backup on the Docker host

Run the command on the machine where Docker runs and where the backup JSON is saved. If you downloaded it on your laptop, copy it privately to that machine first. Use the **full path to the backup file**, with the exact spelling and capitalization.

Example: `/root/RadiusStack/api/radius_full_backup_2026-12-21.json`. The backup does not have to be in the `api` directory.

## 2. Set your paths and run the extractor

Change the first three lines as needed, then paste the whole block into an interactive terminal on the Docker host:

```bash
BACKUP='/root/RadiusStack/api/radius_full_backup_2026-12-21.json'
RECOVERY_DIR='/root/radiusstack-recovery'
OUTPUT='radiusstack-recovered-settings.json'

if [ ! -f "$BACKUP" ]; then
  printf 'Backup file not found: %s\n' "$BACKUP" >&2
else
  install -d -m 700 "$RECOVERY_DIR" &&
  IMAGE=$(docker inspect --format '{{.Image}}' radius_api) &&
  docker run --rm -it --network none \
    --mount "type=bind,src=$BACKUP,dst=/backup.json,readonly" \
    --mount "type=bind,src=$RECOVERY_DIR,dst=/recovery" \
    "$IMAGE" node /app/extract-env-reference.js /backup.json "/recovery/$OUTPUT"
fi
```

| What to change | What it means |
| --- | --- |
| `BACKUP` | Full path to the existing backup JSON **on the host**. Replace the example directory **and** filename with yours. |
| `RECOVERY_DIR` | Full path to a private folder **on the host** where you want the result. The command creates it if needed. If you are not using root, choose a directory under your own home directory, for example `RECOVERY_DIR="$HOME/radiusstack-recovery"`. |
| `OUTPUT` | New output **filename only**, without a directory or slashes. Pick a different name if it already exists. |
| `radius_api` | Default RadiusStack API container name. If yours is different, run `docker ps --format '{{.Names}}'` and replace `radius_api` with the actual API container name. |

**Leave `/backup.json`, `/recovery`, and `/app/extract-env-reference.js` unchanged.** They are paths inside the temporary container. Docker makes the host backup visible as `/backup.json` (read-only) and the host output directory visible as `/recovery`. Do not put your host paths after `extract-env-reference.js`.

If the API container is unavailable, use a **locally available RadiusStack API image from 6.4.8 or later** that includes the extractor. Replace the `IMAGE=$(docker inspect … radius_api) &&` line with `IMAGE='your-local-image-tag' &&`. Use the RadiusStack API image, not a bare Node image: the extractor and its dependencies are packaged with the API. Keep `-it`; the script needs an interactive terminal. `--network none` disconnects the temporary container from the network.

## 3. Enter the passphrase and find the result

Enter the **backup passphrase you chose when you created the backup**, then press Enter. Nothing appears as you type. Do not put the passphrase in the command.

The result is **`RECOVERY_DIR/OUTPUT` on the host**. With the example above, that is:

```text
/root/radiusstack-recovery/radiusstack-recovered-settings.json
```

You can check the file without printing its contents:

```bash
stat -c '%a %n' "$RECOVERY_DIR/$OUTPUT"
```

The expected mode is `600`. The extractor will not overwrite an existing output file. The temporary container is removed when it exits; the output file stays on the host.

## What the output contains

- **6.4.8 deployment environment attachment:** JSON containing the actual exported API settings, including any included passwords and keys. It is **not** the original `.env` and must not be sourced or copied over it. Review and map values manually (for example, API `DB_PASS` corresponds to Compose `DB_PASSWORD`, and `TZ` corresponds to `TIMEZONE`).
- **Older encrypted `.env` attachment:** Use the same command, but choose `OUTPUT='legacy.env'`. The extractor recovers the original archived file bytes. If that backup used a separate passphrase for the `.env` attachment, enter that one.

The recovered file contains **unencrypted secrets**. Keep it in private storage and do not paste it into chat, tickets, or logs. The extractor only writes the recovered file; it does not apply any settings.

## If it fails

- **Backup file not found / bind source does not exist:** Check `BACKUP` on the Docker host. Use the exact filename and case. A path on your laptop is not visible to Docker running on a different machine.
- **No such container:** Confirm the API container name or use a locally available RadiusStack API image as described above.
- **Cannot find `node:readline/promises`:** You are likely running `node` on the host with an older Node.js version. Use the Docker command above.
- **Archive has no encrypted deployment reference:** The downloaded JSON does not contain that attachment. Check that you selected **Include encrypted deployment environment variables** when creating the backup.
- **Incorrect passphrase or damaged encrypted deployment reference:** Retry with the original backup passphrase and confirm you are using the original, unmodified download.
- **Output already exists:** Change `OUTPUT` to a new filename; the existing file is left untouched.
