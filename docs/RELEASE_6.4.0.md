# RadiusStack 6.4.0

Changes from the **6.3.0 source package**.

## Tenant EAP-TLS device enrolment

- Opt in under **Settings → EAP-TLS** in a selected tenant. Provision a tenant client CA, enable EAP-TLS, then enable it for a user in **Users → Edit User → EAP-TLS devices**. Enrol, review and revoke device certificates from there. RADIUS may need a scheduled restart to load a newly enabled tenant CA. Existing password authentication remains available.
- Supported on a non-HA installation with a directly connected IPv4 RADIUS NAS. EAP-TLS is not supported through RadSec or downstream proxy routing. There is no SCEP, automatic renewal or tenant client CA rotation.
- Share a one-time enrolment link or code privately. The recipient uses the trusted HTTPS portal to download a password-protected PKCS#12 device identity as `.p12` or `.pfx` (same format). Configure the supplicant to validate the **shared RADIUS EAP server CA** and expected server name. The tenant client CA signs device certificates; it is not the server trust anchor.
- **Settings → EAP-TLS → Enrolment policy** sets link expiry in hours (default 24, maximum 168; rounded to the nearest minute) and minimum bundle password length (default 12, configurable 5–30; absolute limit 128 UTF-8 bytes). Link expiry changes apply only to new links; current password policy applies at redemption. An existing early EAP-TLS policy still set to the former 15-minute default moves to 24 hours; other values are preserved.
- Set a dedicated `EAP_TLS_CA_ENCRYPTION_KEY` and `EAP_TLS_SERVER_NAME` before enabling the feature. For PKI recovery, retain a database backup, the encryption key separately, and the shared RADIUS server certificate and private key. Application JSON export is not a PKI backup. See the [EAP-TLS guide](EAP_TLS.md).

## API Schema and in-app documentation

- **API Schema** replaces the **API Docs** label. The context-aware API Tester stages editable JSON examples and multipart fields where applicable. It requires confirmation before writes; public enrolment and SAML browser steps are reference-only. Do not enter live enrolment codes, passwords or IdP assertions in the tester.
- Global **Settings → EAP Certificate Manager** remains the place to manage the shared EAP server certificate. The new tenant **EAP-TLS** settings manage device trust separately. The 6.3.0 administrator SAML, scheduled local backups and large JSON restore remain available.
- The catalogue covers ten EAP-TLS routes and five public SAML browser-flow routes, alongside administrator SAML configuration and NAS/downstream statistics examples. The in-app guide includes the 6.4.0 upgrade procedure, EAP-TLS provisioning and API Schema guidance without changing its wiki snapshot.

## Install or upgrade

Use the [6.4.0 upgrade guide](UPGRADE.md). Verify `radiusstack-source.tar.gz` with the matching adjacent `SHA256SUMS`. For an existing installation, run the bundled 6.4.0 updater from a separately extracted directory, keeping the **existing installation as your working directory**:

```sh
bash /absolute/path/radiusstack-6.4.0/upgrade.sh --to 6.4.0 --archive /absolute/path/radiusstack-source.tar.gz
```

Do not use GitHub-download mode until the exact tag, asset and trusted digest are published and independently verified. Keep HA disabled on unvalidated pairs; EAP-TLS is unavailable in HA mode. See the adjacent `BUILD_INFO.txt`, if supplied with the package, for the checks actually performed.
