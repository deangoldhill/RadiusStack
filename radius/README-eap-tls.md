# Direct-NAS EAP-TLS

This implementation terminates EAP-TLS on the normal IPv4 RADIUS authentication listener (UDP/1812). The authenticated RADIUS client's **transport source IP** must match exactly one `nas.nasname` SQL row owned by a tenant. Loopback, RadSec/TCP, upstream EAP proxying, and NAS or certificate-user profiles configured for a downstream authentication route are not supported for EAP-TLS. `NAS-IP-Address` and the EAP outer identity never establish tenant ownership or certificate permissions. Other EAP methods can authenticate locally but are not forwarded using an outer identity; non-EAP RADIUS/RadSec retain the existing native authentication and accounting paths.

## Start and reload

1. Apply the backend's EAP-TLS SQL migration before starting this image.
2. Mount the backend's **public-only** certificate volume read-only at `/certs_eap_tls`. Enabled tenant N requires `/certs_eap_tls/tenant-N.pem` to exactly match the public PEM in `eap_tls_tenants.ca_certificate`. Do not mount or expose any tenant CA key or supply the backend's key-decryption secret to RADIUS.
3. Retain the existing `/certs_shared/server.pem` and `/certs_shared/server.key` for server authentication. Configure supplicants with the server's trust anchor and expected DNS name; a tenant issuer is not the supplicant's server trust anchor.
4. Recreate/restart RADIUS after enabling a new tenant or changing its client CA. Startup validates the backend contract and public CA files before loading the trust bundle. A missing, invalid, conflicting or mismatched enabled CA prevents startup. User disable, tenant disable, revocation, expiry, and loss of SQL or the selected public CA are checked on every new EAP-TLS authentication and reject without a restart. These changes do not disconnect an already-established network session.

## Binding

FreeRADIUS 3.2 does not export a SHA-256 leaf fingerprint. Its TLS verifier supplies the actual peer leaf via a protected temporary PEM, from which the policy keeps a short-lived, single-use proof correlated with internal request state and the transport source. The EAP-TLS virtual server consumes the proof after TLS succeeds and verifies the DER SHA-256, serial, validity, client-auth EKU, exact selected tenant CA, enabled user/tenant, and active account in SQL. The certificate's bound username selects the existing tenant-scoped reply/profile/VLAN and plan, and is returned as RADIUS `User-Name`. Certificate CN and other certificate display names do not identify the account. This EAP-TLS context requires a client certificate, uses TLS 1.2, disables resumption, and rejects mixed EAP/PAP requests. PEAP and TTLS use their existing TLS context.

## Tests

- `python -B -m unittest discover -s radius/tests -v`
- `bash radius/tests/eap_tls_docker.sh RADIUS_IMAGE EAPOL_TEST_IMAGE SSH_HOST` runs real handshakes with disposable CA material, MariaDB and an internal Docker network with no published ports. The EAP client image must contain `eapol_test`. Override `EAP_TLS_TEST_SUBNET_PREFIX` if the fixture subnet overlaps an existing network.
