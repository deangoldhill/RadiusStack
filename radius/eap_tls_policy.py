"""Certificate authorization for direct-NAS EAP-TLS (FreeRADIUS 3.2)."""
import configparser
import contextlib
import hashlib
import ipaddress
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
import time

PROOFS = Path('/run/radiusstack-eap-tls')
BUNDLE = PROOFS / 'client-trust.pem'
PUBLIC_CA = Path('/certs_eap_tls')
PEM = re.compile(rb'\s*-----BEGIN CERTIFICATE-----\s+[A-Za-z0-9+/=\s]+?-----END CERTIFICATE-----\s*')
NONCE = re.compile(r'[a-fA-F0-9]{64}')

# Initiated by the TLS virtual server only; no SQL receives an outer identity.
BINDING = '''
SELECT t.tenant_id, t.ca_certificate, c.serial, u.username
  FROM eap_tls_tenants t
  JOIN eap_tls_certificates c ON c.tenant_id = t.tenant_id
  JOIN eap_tls_users u ON u.tenant_id = c.tenant_id AND BINARY u.username = BINARY c.username
  JOIN radcheck anchor ON anchor.id = u.credential_id AND anchor.tenant_id = u.tenant_id
                      AND BINARY anchor.username = BINARY u.username AND anchor.attribute = 'Cleartext-Password'
 WHERE t.enabled = 1 AND u.enabled = 1
   AND BINARY c.fingerprint_sha256 = %s
   AND c.revoked_at IS NULL AND c.expires_at > UTC_TIMESTAMP(6)
   AND t.tenant_id = (SELECT CASE WHEN COUNT(*) = 1 THEN MAX(n.tenant_id) ELSE NULL END
                        FROM nas n WHERE BINARY n.nasname = %s)
   AND NOT EXISTS (SELECT 1 FROM radcheck r WHERE r.tenant_id = t.tenant_id
                    AND r.username = anchor.username AND r.attribute = 'Auth-Type'
                    AND r.value = 'Reject')
   AND NOT EXISTS (SELECT 1 FROM nas n JOIN downstream_radius_destinations d
                         ON d.id = n.downstream_destination_id AND d.tenant_id = t.tenant_id
                    WHERE BINARY n.nasname = %s AND d.proxy_traffic IN ('auth','both'))
   AND NOT EXISTS (SELECT 1 FROM radusergroup g JOIN profile_downstream_routes r
                         ON r.tenant_id = g.tenant_id AND r.profile_name = g.groupname
                         JOIN downstream_radius_destinations d
                         ON d.id = r.destination_id AND d.tenant_id = g.tenant_id
                    WHERE g.tenant_id = t.tenant_id AND BINARY g.username = BINARY u.username
                      AND d.proxy_traffic IN ('auth','both'))
   AND NOT EXISTS (SELECT 1 FROM radusergroup g JOIN radgroupcheck r
                         ON r.tenant_id = g.tenant_id AND r.groupname = g.groupname
                    WHERE g.tenant_id = t.tenant_id AND BINARY g.username = BINARY u.username
                      AND r.attribute = 'NAS-IP-Address'
                      AND NOT EXISTS (SELECT 1 FROM radgroupcheck allowed
                                       WHERE allowed.tenant_id = g.tenant_id AND allowed.groupname = g.groupname
                                         AND allowed.attribute = 'NAS-IP-Address' AND allowed.value = %s))
 LIMIT 2
'''


def openssl(*args):
    return subprocess.run(['openssl', *map(str, args)], check=True, timeout=2,
                          stdin=subprocess.DEVNULL, capture_output=True).stdout


def leaf_identity(leaf):
    der = openssl('x509', '-in', leaf, '-outform', 'DER')
    serial = openssl('x509', '-in', leaf, '-noout', '-serial').strip()
    if not re.fullmatch(rb'serial=[0-9a-fA-F]{1,40}', serial):
        raise ValueError('Invalid leaf serial')
    return hashlib.sha256(der).hexdigest(), int(serial.split(b'=')[1], 16)


def ca_pem(value):
    value = value.encode('ascii') if isinstance(value, str) else value
    if not isinstance(value, bytes) or len(value) > 65536 or not PEM.fullmatch(value):
        raise ValueError('Expected one public CA certificate')
    return value.strip() + b'\n'


def published_ca(tenant, value):
    if not isinstance(tenant, int) or tenant < 1:
        raise ValueError('Invalid tenant ID')
    expected = ca_pem(value)
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    with os.fdopen(os.open(PUBLIC_CA / f'tenant-{tenant}.pem', flags), 'rb') as cert:
        if not stat.S_ISREG(os.fstat(cert.fileno()).st_mode) or cert.read(65537) != (
            value.encode('ascii') if isinstance(value, str) else value
        ):
            raise ValueError('Published client CA does not match SQL')
    return expected


def verify_leaf(leaf, ca):
    try:
        ca = ca_pem(ca)
        with tempfile.NamedTemporaryFile() as issuer:
            issuer.write(ca)
            issuer.flush()
            if b'CA:TRUE' not in openssl('x509', '-in', issuer.name, '-ext', 'basicConstraints', '-noout'):
                return False
            if b'CA:FALSE' not in openssl('x509', '-in', leaf, '-ext', 'basicConstraints', '-noout'):
                return False
            if b'TLS Web Client Authentication' not in openssl('x509', '-in', leaf, '-ext', 'extendedKeyUsage', '-noout'):
                return False
            openssl('verify', '-purpose', 'sslclient', '-verify_depth', '0', '-check_ss_sig',
                    '-no-CAfile', '-no-CApath', '-no-CAstore', '-trusted', issuer.name, leaf)
        return True
    except (OSError, ValueError, subprocess.SubprocessError):
        return False


def query(sql, args=()):
    # FreeRADIUS exec intentionally strips the process environment.
    sys.path.insert(0, '/opt/native-radius-deps')
    import pymysql
    cfg = configparser.ConfigParser(interpolation=None)
    with open('/run/radiusstack-radsec-db.cnf', encoding='utf-8') as defaults:
        cfg.read_file(defaults)
    settings = cfg['client']
    with pymysql.connect(host=settings['host'], user=settings['user'],
                         password=settings['password'], database=settings['database'],
                         charset='utf8mb4', connect_timeout=2, read_timeout=2, write_timeout=2) as conn:
        with conn.cursor() as cursor:
            cursor.execute(sql, args)
            return cursor.fetchall()


def startup():
    PROOFS.mkdir(mode=0o700, exist_ok=True)
    PROOFS.chmod(0o700)
    # A failed startup never inherits trust or pending verifications from a previous server.
    for path in PROOFS.iterdir():
        if path.is_file():
            path.unlink()
    # Parse all authorization schema references even when no feature is enabled.
    query(BINDING, ('0' * 64, '0.0.0.0', '0.0.0.0', '0.0.0.0'))
    ha_enabled = os.environ.get('HA_ENABLED', '').lower() in ('true', '1', 'yes', 'on')
    if ha_enabled:
        (PROOFS / 'ha-disabled').touch(mode=0o600)
    roots = []
    seen = set()
    candidates = () if ha_enabled else query('SELECT tenant_id, ca_certificate FROM eap_tls_tenants WHERE enabled = 1')
    for tenant, certificate in candidates:
        root = published_ca(tenant, certificate)
        with tempfile.NamedTemporaryFile() as ca:
            ca.write(root)
            ca.flush()
            if b'CA:TRUE' not in openssl('x509', '-in', ca.name, '-ext', 'basicConstraints', '-noout'):
                raise ValueError('EAP-TLS trust root must be a CA')
            openssl('verify', '-check_ss_sig', '-no-CAfile', '-no-CApath', '-no-CAstore',
                    '-trusted', ca.name, ca.name)
            # Reject ambiguous tenant CA ownership (even differing certs with the same key).
            key = openssl('x509', '-in', ca.name, '-pubkey', '-noout')
            if key in seen:
                raise ValueError('EAP-TLS tenants cannot share a CA key')
            seen.add(key)
        roots.append(root)
    # A syntactically valid, unmanaged CA keeps TLS loadable when no tenant is enabled.
    # The TLS virtual server still requires an enabled, live tenant, CA and binding.
    if not roots:
        sentinel = PEM.search(Path('/certs_shared/ca.pem').read_bytes())
        if sentinel is None:
            raise ValueError('No public server CA certificate found')
        roots.append(ca_pem(sentinel[0]))
    with BUNDLE.open('xb') as bundle:
        bundle.write(b''.join(roots))


def proof_path(nonce, source, port):
    if (PROOFS / 'ha-disabled').exists():
        raise ValueError('EAP-TLS is unavailable in HA mode')
    if not NONCE.fullmatch(nonce) or port != '1812':
        raise ValueError('Not a direct EAP-TLS request')
    address = ipaddress.IPv4Address(source)
    if address.is_loopback or address.is_unspecified or address.is_multicast:
        raise ValueError('Not a direct unicast source')
    return PROOFS / f'{nonce}.{address}.proof'


def record_leaf(nonce, source, port, path):
    target = proof_path(nonce, source, port)
    path = Path(path)
    if path.parent != PROOFS or not re.fullmatch(r'[a-zA-Z0-9_-]+\.client\.[a-zA-Z0-9]+', path.name):
        raise ValueError('Invalid FreeRADIUS verifier path')
    # FreeRADIUS owns the directory and this file and deletes it after this callback.
    # A private hard link retains the same inode until post-handshake authorization.
    for stale in PROOFS.glob('*.proof'):
        with contextlib.suppress(FileNotFoundError):
            if time.time() - stale.stat().st_ctime > 90:
                stale.unlink()
    os.link(path, target, follow_symlinks=False)


def binding_for_leaf(path, source):
    fingerprint, serial = leaf_identity(path)
    rows = query(BINDING, (fingerprint, source, source, source))
    if len(rows) != 1:
        raise ValueError('Missing/ambiguous certificate policy')
    tenant, ca, database_serial, username = rows[0]
    if not isinstance(database_serial, str) or not re.fullmatch(r'[a-fA-F0-9]{1,40}', database_serial):
        raise ValueError('Invalid certificate metadata serial')
    if int(database_serial, 16) != serial or not verify_leaf(path, published_ca(tenant, ca)):
        raise ValueError('Certificate does not match this tenant CA and metadata')
    if not isinstance(tenant, int) or tenant < 1 or not isinstance(username, str) or not username:
        raise ValueError('Invalid bound identity')
    raw = username.encode('utf-8')
    if len(raw) > 253 or any(ord(ch) < 32 or ord(ch) == 127 for ch in username):
        raise ValueError('Invalid RADIUS username')
    # Return a scalar xlat result, not SQL or an attribute-list program.
    return f'{tenant}:{username}'


def consume_leaf(nonce, source, port):
    proof = proof_path(nonce, source, port)
    with tempfile.TemporaryDirectory(dir=PROOFS) as tmp:
        private = Path(tmp) / proof.name
        proof.rename(private)  # atomically consume before policy lookup, even if lookup fails
        if time.time() - private.stat().st_mtime > 90:
            raise ValueError('Expired TLS verification proof')
        return binding_for_leaf(private, source)


def main():
    try:
        method, *args = sys.argv[1:]
        if method == 'startup' and not args:
            startup()
        elif method == 'record':
            record_leaf(*args)
        elif method == 'consume':
            sys.stdout.buffer.write(consume_leaf(*args).encode('utf-8'))
        else:
            raise ValueError('Unknown EAP-TLS operation')
    except Exception as exc:
        # SQL errors may contain credentials/metadata; never echo SQL or supplicant input.
        print(f'EAP-TLS {sys.argv[1:2]} failed ({type(exc).__name__})', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
