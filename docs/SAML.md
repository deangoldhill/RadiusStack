# Administrator SAML 2.0

RadiusStack supports one trusted identity provider for administration across the instance. Tenant memberships and permissions stay in RadiusStack. This does not federate RADIUS/RadSec users or change credentials used by API integrations.

## Configure in the portal

Before enabling SAML, designate a separate local Global super-admin with a unique password and `admins` read-write permission. The recovery username defaults to `admin`; do not link this account to SAML. TOTP is recommended for the recovery account, but is not a SAML prerequisite. Verify the local password sign-in in a separate browser, including the TOTP code if prompted.

Sign in with a local Global super-admin with write access to Settings and Admins. Go to **Global → Settings → SAML Administrator Authentication**. Use the widget to configure the provider and turn on **Enable**. Leave **Allow custom IdP identity** off unless administrators need a provider subject different from their RadiusStack username. The in-app [Administrator SAML Authentication guide](/documentation.html#administrator-saml) maps the provider settings to the corresponding Microsoft Entra ID and Okta fields. **SSO Login** appears only when SAML is enabled and the provider configuration is valid. No API restart is needed for portal changes.

### Optional: Platform super administrator group claim

In **SAML Administrator Authentication**, turn on **Enable Platform super administrator group claim** and enter the group's GUID, then click **Save SAML settings**. Leave **Auto-provision Platform super administrator group claim** off unless members without an existing SAML link should be able to sign in. Both options are off by default. Turning off the group claim also turns off auto-provisioning.

- **Microsoft Entra ID:** Create a dedicated Entra **Security** group, add only the intended administrators, and copy its **Object ID** (GUID). In **Enterprise apps → [RadiusStack app] → Single sign-on → Attributes & Claims**, select **Add a group claim**, choose **Security groups** and emit **Group ID** as `http://schemas.microsoft.com/ws/2008/06/identity/claims/groups`. Do not emit group names or role claims. To limit group overage, you can instead assign the security group to the enterprise app under **Users and groups** and choose **Groups assigned to the application**; members must be direct members for this option. Enter that same group Object ID in RadiusStack. Test with a member and a nonmember. See [Microsoft’s group claim guide](https://learn.microsoft.com/en-us/entra/identity/hybrid/connect/how-to-connect-fed-group-claims).
- **Okta:** Configure your SAML app to emit an attribute with the same exact name, `http://schemas.microsoft.com/ws/2008/06/identity/claims/groups`, with the configured group GUID as a value for members of the intended group. A statement that sends only group names does not match. Preview the assertion for a member and a nonmember before enabling the feature.

Only a matching GUID in the signed SAML assertion elevates the session. An absent claim, a nonmatching GUID, or a group overage indicator instead of the group values does not elevate or auto-provision. Elevation overrides the administrator record's permissions for that SAML session only; it does not change the record's permanent role. If auto-provisioning is enabled, a matching member can receive a new SAML-only administrator account with no permanent Platform super administrator role, local password, or API key. A username collision does not link or take over an existing local account.

An existing account is eligible for SAML sign-in only with the exact issuer and subject binding. An unlinked user is eligible for automatic provisioning only if auto-provisioning is on, the signed group claim matches, and the exact subject can be used as a unique RadiusStack username (at most 50 characters, no leading/trailing whitespace or control characters). No fallback to looking up groups in Microsoft Graph is performed. A previously linked administrator without a matching group claim retains only their stored RadiusStack permissions; an auto-provisioned account has no stored administrative access to fall back to. Check both member and nonmember outcomes in separate sign-ins.

Automatically provisioned accounts appear as **IdP Super Admin**, not as a stored Platform super administrator. This badge identifies how the account is managed; it is not proof that the group claim was present in the current session. The Platform role, module permissions and tenant assignments are locked while SAML remains linked. A local Global super-administrator with Admins write access can uncheck **SAML Authentication**, set a local password and choose the local role, permissions and tenant access, then save the conversion together. A manually linked account is not IdP-managed merely because one of its sessions was elevated.

Only a local Global super-administrator with Settings write access can change SAML trust. Group-elevated sessions can perform normal platform and tenant operations, but cannot create, change, or delete administrator identities or credentials, change tenant administrator assignments or MFA, or run credential-bearing database backups or restores. These restrictions prevent a temporary IdP grant from becoming local administrator credentials.

## Legacy environment bootstrap

The environment variables below are initial defaults for installations configured before the web editor was introduced. Once any SAML configuration is saved in the portal, the database settings take precedence, including an explicit disable. Provider configuration and account links are not replicated by RadiusStack HA; plan backups and changes accordingly.

1. Choose the browser-facing HTTPS portal origin. Use this origin consistently, including any nonstandard port. The reverse proxy must forward `/auth/saml/*` and `/api/*` to RadiusStack without rewriting the SAML callback or requiring a separate interactive login to reach it.
2. In Microsoft Entra ID (Enterprise Application) or Okta (SAML 2.0 App Integration), register the following values, based on that origin:
   - **Identifier / Audience URI:** `https://radius.example.com/auth/saml/metadata`
   - **Reply URL / Single sign-on URL (ACS):** `https://radius.example.com/auth/saml/acs`
   - **Sign-on URL:** `https://radius.example.com/login.html`
3. Assign the intended IdP users to the application, require MFA at the IdP, and configure SAML response/assertion signing. With a standard Microsoft Entra configuration, a blank Subject Claim uses the sign-in UPN. For other providers, a blank Subject Claim uses a persistent NameID. To use the immutable Entra Object ID instead, explicitly choose the Object ID claim and use custom identities as described below. Never use a first name, display name, or a user-editable value as the link.
4. Keep and test a separate local recovery administrator as described above. The recovery username defaults to `admin` and can be set explicitly.
5. Add the configuration to RadiusStack's deployment environment and recreate the API. Start with a single test administrator before switching day-to-day accounts:

   | Setting | Value |
   | --- | --- |
   | `RADIUSSTACK_SAML_ENABLED` | `true` to expose SSO; defaults to `false`. |
   | `RADIUSSTACK_SAML_PORTAL_ORIGIN` | Exact HTTPS origin, with no path. |
   | `RADIUSSTACK_SAML_IDP_ENTRY_POINT` | IdP HTTPS SSO URL (not its metadata URL). |
   | `RADIUSSTACK_SAML_IDP_ISSUER` | Exact IdP entity ID / issuer, distinct from the RadiusStack Entity ID. |
   | `RADIUSSTACK_SAML_IDP_CERTS` | IdP public signing certificate(s), PEM format. A single-quoted Compose `.env` value can use literal `\n` line breaks. For rollover, include current and next certificates before switching signing keys, then remove the retired certificate. No private key is needed. |
   | `RADIUSSTACK_SAML_SUBJECT_CLAIM` | Exact claim name to override the default: Entra UPN for standard Microsoft Entra connections, persistent NameID otherwise. |
   | `RADIUSSTACK_SAML_RECOVERY_USERNAME` | Local recovery super-admin; defaults to `admin`. |

   `docker compose up -d --no-deps api` applies environment changes on the deployed Compose project. Service-provider metadata is at `/auth/saml/metadata` when configured. Sign-in starts from RadiusStack; unsolicited IdP-initiated responses are not accepted.

## Create or link a SAML administrator

In **Global → Admins**, open **Add Administrator** or **Edit** and check **SAML Authentication** near the top of the form. The password field is hidden while SAML is selected, and a new SAML-only account has no local password. Assign permissions and tenant access in RadiusStack, then save the form.

- **Default username matching:** RadiusStack uses the exact administrator username as the expected provider subject. With a standard Microsoft Entra connection and a blank **Subject Claim**, use the administrator's exact Entra sign-in UPN (for example, `alex@contoso.com`) as the RadiusStack username, not their mailbox address or display name.
- **Custom identity:** Turn on **Allow custom IdP identity** in the SAML Administrator Authentication widget to expose the editable **Identity provider user ID** field. It defaults to the RadiusStack username for a new link. To keep a different RadiusStack username or use an immutable Entra Object ID, enter the exact subject value the IdP sends for that administrator after configuring the appropriate **Subject Claim**. This can also be an Okta user ID or a verified persistent NameID, depending on the provider configuration. Enter the subject value, not the claim name.

Keep your recovery session open and use **SSO Login** in a separate browser to verify the identity and the account's assigned tenant or Global access. By default, IdP claims do not grant RadiusStack permissions or provision accounts automatically. SAML portal sessions are separate from API keys and expire after one hour or an API restart. Signing out of RadiusStack does not sign out of the IdP.

## Change provider settings or return to username matching

Existing links whose subject differs from the RadiusStack username are preserved: RadiusStack treats **Allow custom IdP identity** as enabled for existing distinct mappings. To turn it off, first align each linked subject with its exact RadiusStack username and verify that the IdP sends the matching value. Edit links in place; no unlinking is required.

Changing the provider issuer or **Subject Claim** requires confirmation and keeps existing links. Verify that each updated issuer and claim identifies the intended administrator, update affected links in place, and test SSO again. Provider changes invalidate existing SAML sessions. Update or remove a UPN-based link before the UPN is renamed or reassigned.

## Remove SAML authentication or delete an administrator

SAML-enabled accounts do not accept new local password sign-ins. Existing API keys remain valid, including any previously delivered by a local portal login. Rotate unused or exposed keys separately; coordinate any integration rotations.

To switch an account back to local sign-in, open **Edit** and uncheck **SAML Authentication**. If the account is IdP-managed or has no local password, enter one in the revealed password field before saving. Saving restores local password sign-in and invalidates the account's SAML sessions.

Administrators with `admins` read-write permission and the correct scope may delete other administrators, but cannot delete themselves or the designated recovery administrator. To delete the current recovery administrator, first designate and verify a replacement.

If the IdP is down, use the normal password form with the designated local recovery account. Turning off **Enable** in the SAML Administrator Authentication widget hides **SSO Login** but does not restore password sign-in for SAML-enabled accounts. Use the recovery account to switch individual accounts to local sign-in where necessary.

## Troubleshoot sign-in

- Check the **SAML login** event in **Audit Logs** for the failure reason and attempt reference. To see the steps leading to a failure, enable **API Debug Mode**, retry from the RadiusStack sign-in page, and run `docker compose logs --since 10m api` from the RadiusStack directory. SAML diagnostics omit assertion contents, identity values, cookies, and keys.
- With a standard tenant-specific Microsoft Entra connection, a blank **Subject Claim** uses `http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name`, normally mapped to `user.userprincipalname`. For default username matching, verify that the RadiusStack username exactly matches the sign-in UPN. For an immutable Object ID override, enable **Allow custom IdP identity**, set **Subject Claim** to `http://schemas.microsoft.com/identity/claims/objectidentifier`, and enter the user's Object ID from the issuing tenant in **Identity provider user ID**. There is no automatic fallback if the selected attribute is missing.
- In Entra, choose **Sign SAML response and assertion** with **SHA-256**. Verify that the configured public signing certificate is the one used by the enterprise app, and that the **Reply URL** and **Identifier** match the copyable values in RadiusStack exactly.
