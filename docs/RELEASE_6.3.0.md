# RadiusStack 6.3.0

Changes since **6.2.3**. This source package supports clean installation and upgrades.

## Administrator SAML 2.0

- Sign in to the administrator portal through Microsoft Entra ID, Okta, or a compatible SAML identity provider. SAML is for the web administration portal only; RADIUS and RadSec authentication are unchanged.
- Configure the identity provider under **Global → Settings → SAML Administrator Authentication**. Link existing administrators or create SAML-only accounts without a local password. Use the RadiusStack username by default, or opt in to custom IdP identities. Keep a separate local recovery administrator.
- Optionally grant Platform super administrator rights for a matching signed group GUID, and separately opt in to automatic creation of eligible administrators. The group grant lasts only for the SAML session and does not create permanent locally stored privileges or API credentials. Use a Security group with Microsoft Entra when emitting **Security groups → Group ID**.
- Auto-provisioned users show **IdP Super Admin**. Their local permission controls stay locked until a local Global administrator converts the account to password sign-in. Group-derived sessions cannot turn a temporary grant into lasting administrator credentials.
- SAML audit events and opt-in API diagnostics distinguish verification, identity mapping, group decisions and provisioning without dumping assertions or group values.

## Administration and Settings

- Consolidated SAML setup in its own widget. Removed the obsolete multi-tenancy toggle without changing tenant isolation.
- Moved setting explanations into compact, keyboard-accessible help popups. Improved the Radius Stats Maintenance header and the TOTP enrollment expiry field layout.
- Improved administrator deletion controls and tenant-scoped MFA handling. Self-deletion and deletion of the designated recovery account remain blocked.
- Updated the in-app documentation and [administrator SAML setup guide](SAML.md), including Entra and Okta field mappings and troubleshooting.

The 6.2.3 backup, restore, and audit changes are retained. SAML provider trust and administrator bindings are instance-local and are not replicated by RadiusStack HA. Use a database backup for SAML disaster recovery; JSON backup/restore is not a way to transfer those bindings to a fresh host.

## Install or upgrade

Verify `radiusstack-source.tar.gz` using the adjacent `SHA256SUMS`. Fresh installs use `bash setup_env.sh` to create a private `.env`; no `.env` is packaged.

**For an upgrade, use the verified bundled 6.3.0 updater from a separate extracted directory, with your existing installation as the working directory.** Do not run the GitHub-download upgrade until the exact asset and trusted digest have been published and verified.

```sh
bash /absolute/path/radiusstack-6.3.0/upgrade.sh --to 6.3.0 --archive /absolute/path/radiusstack-source.tar.gz
```

See [upgrade guidance](UPGRADE.md) for backup, persistent configuration and SQL migration details. See the adjacent `BUILD_INFO.txt` for release-specific verification.
