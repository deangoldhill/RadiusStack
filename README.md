# RadiusStack

RadiusStack is a self-hosted RADIUS platform for Wi-Fi, VPN, and network access. It brings FreeRADIUS, MariaDB, a REST API, and a web dashboard together in Docker Compose.

## Features

- Manage users, MAC devices, NAS clients, profiles, and usage plans in the web UI.
- Monitor live sessions, authentication and accounting logs, reports, and administrator activity.
- Use SAML 2.0 for administrator sign-in with Microsoft Entra ID or Okta, with a local recovery account. RADIUS authentication is unchanged.
- Enrol devices with tenant-scoped EAP-TLS and password-protected `.p12` or `.pfx` bundles on non-HA installations with direct IPv4 RADIUS NAS clients. See the [EAP-TLS guide](docs/EAP_TLS.md).
- Use administrator and user TOTP, RadSec, certificates, backups, and API integrations. Open **API Schema** in the portal for context-aware route examples and the API Tester.
- Organize customers with tenant isolation; high availability is available for multi-server setups.

## Install

1. Verify the RadiusStack source archive against the matching trusted `SHA256SUMS` (`sha256sum -c SHA256SUMS`), extract it, then enter its directory. Alternatively, if Git is installed:

   ```sh
   git clone https://github.com/deangoldhill/RadiusStack.git
   cd RadiusStack
   ```

   Starting the stack requires Docker with Compose v2. Guided setup needs Bash and standard Linux utilities, **not Python or OpenSSL**.

2. Choose **either** setup method before starting the stack:

   - **Guided setup:** run `bash setup_env.sh`. Answer the first HA question with Y or N (case-insensitive); it cannot be skipped. For the other prompts, press Enter for fresh random passwords and keys, `Europe/London`, and the standard ports, or type your own compatible values. The wizard creates a private `.env` from `.env.example` and refuses to overwrite an already customized file.
   - **Manual setup:** run `cp .env.example .env && chmod 600 .env`, then edit `.env`. Change the public `DB_ROOT_PASSWORD`, `DB_PASSWORD`, `JWT_SECRET`, and `RADSEC_PASSPHRASE_ENCRYPTION_KEY` defaults yourself.

   Leave `RADSEC_SERVER_DNS` at its default unless your RadSec certificate/clients require a different DNS name. Review published ports if they conflict with other services.
3. Start the stack:

   ```sh
   docker compose up -d --build
   ```

Open `http://<your-server>:<WEB_UI_PORT>` (port 80 by default). Keep your customized `.env` private and retain it for future upgrades.

## Upgrade

Verify `radiusstack-source.tar.gz` with its matching adjacent `SHA256SUMS`, then extract it outside the existing installation. From the **existing installation directory**, invoke the updater from the separately extracted 6.4.0 package:

```sh
bash /absolute/path/radiusstack-6.4.0/upgrade.sh --to 6.4.0 --archive /absolute/path/radiusstack-source.tar.gz
```

Do not use the old installed updater or rerun the setup wizard over an existing `.env`. Do not use GitHub-download mode for 6.4.0 until the exact tag, asset and trusted digest are published and independently verified. See the [upgrade guide](docs/UPGRADE.md) for backups, migrations and rehearsal steps, and the [6.4.0 release notes](docs/RELEASE_6.4.0.md) for changes.

## Running in HA

Install RadiusStack on two separate servers. In each server's `.env`, set:

- `HA_ENABLED=true` on both.
- `HA_ROLE=primary` on one and `HA_ROLE=secondary` on the other.
- `HA_DB_OFFSET=1` on the first server and `HA_DB_OFFSET=2` on the second; keep each offset with its server even if roles change.
- `HA_PEER_IP` to the **other** server's reachable IPv4 address on each node.
- `HA_API_TOKEN` to the same unique value of at least 32 characters on both nodes.
- Copy the primary node's `JWT_SECRET` and `RADSEC_PASSPHRASE_ENCRYPTION_KEY` to the secondary as well, so authenticated sessions and encrypted settings remain usable after failover. Do not publish these values.
- Keep `API_PORT` the same on both nodes (default `3000`) and allow the servers to reach each other on that port.

Guided setup asks whether HA is enabled, which node is primary, and the other node's IPv4 address. It fills in role, peer IP and node-specific database offset; on the secondary, enter the shared keys from the primary instead of generating new ones. The peer API port is derived from this node's `API_PORT`, so both nodes must use the same port.

Start both stacks with `docker compose up -d --build`, then check **Settings → High Availability Status** in Global. Configuration syncs from primary to secondary; use the HA controls to review sync and manage roles. Keep HA disabled on unvalidated pairs. EAP-TLS is not available in HA mode. See the [upgrade guide](docs/UPGRADE.md) before upgrading.

## Help and support

See the [RadiusStack Wiki](https://github.com/deangoldhill/RadiusStack/wiki) for setup and feature guides. To report a problem or request a feature, [open a support ticket on GitHub Issues](https://github.com/deangoldhill/RadiusStack/issues/new) and include your RadiusStack version, what you expected, what happened, and relevant logs (without passwords or keys).
