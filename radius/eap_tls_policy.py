"""Certificate authorization for direct UDP and authenticated RadSec EAP-TLS."""
import configparser
import contextlib
import hashlib
import ipaddress
import json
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
PROC1 = Path('/proc/1')
RADIUS_EXECUTABLES = ('radiusd', 'freeradius')
MAX_HA_ROOTS = 512
MAX_HA_PEM_BYTES = 8192
PEM = re.compile(rb'\s*-----BEGIN CERTIFICATE-----\s+[A-Za-z0-9+/=\s]+?-----END CERTIFICATE-----\s*')
NONCE = re.compile(r'[a-fA-F0-9]{64}')

# Shared local authorization checks; no SQL receives an outer identity.
LOCAL_RESTRICTIONS = '''
   AND BINARY c.fingerprint_sha256 = %s AND c.expires_at > UTC_TIMESTAMP(6)
   AND t.tenant_id = (SELECT CASE WHEN COUNT(*) = 1 THEN MAX(n.tenant_id) ELSE NULL END
                        FROM nas n WHERE BINARY n.nasname = %s)
   AND NOT EXISTS (SELECT 1 FROM radcheck r WHERE r.tenant_id = t.tenant_id
                    AND r.username = anchor.username AND r.attribute = 'Auth-Type'
                    AND r.value = 'Reject')
   AND NOT EXISTS (SELECT 1 FROM mac_auth_devices m WHERE m.tenant_id = t.tenant_id
                    AND m.mac_address = anchor.username)
   AND NOT EXISTS (SELECT 1 FROM nas n JOIN downstream_radius_destinations d
                         ON d.id = n.downstream_destination_id AND d.tenant_id = t.tenant_id
                    WHERE BINARY n.nasname = %s AND d.proxy_traffic IN ('auth','both'))
   AND NOT EXISTS (SELECT 1 FROM radusergroup g JOIN profile_downstream_routes r
                         ON r.tenant_id = g.tenant_id AND r.profile_name = g.groupname
                         JOIN downstream_radius_destinations d
                         ON d.id = r.destination_id AND d.tenant_id = g.tenant_id
                    WHERE g.tenant_id = t.tenant_id AND BINARY g.username = BINARY c.username
                      AND d.proxy_traffic IN ('auth','both'))
   AND NOT EXISTS (SELECT 1 FROM radusergroup g JOIN radgroupcheck r
                         ON r.tenant_id = g.tenant_id AND r.groupname = g.groupname
                    WHERE g.tenant_id = t.tenant_id AND BINARY g.username = BINARY c.username
                      AND r.attribute = 'NAS-IP-Address'
                      AND NOT EXISTS (SELECT 1 FROM radgroupcheck allowed
                                       WHERE allowed.tenant_id = g.tenant_id AND allowed.groupname = g.groupname
                                         AND allowed.attribute = 'NAS-IP-Address' AND allowed.value = %s))
 LIMIT 2
'''

BINDING = '''
SELECT t.tenant_id, t.ca_certificate, c.serial, u.username
  FROM eap_tls_tenants t
  JOIN eap_tls_certificates c ON c.tenant_id = t.tenant_id
  JOIN eap_tls_users u ON u.tenant_id = c.tenant_id AND BINARY u.username = BINARY c.username
  JOIN radcheck anchor ON anchor.id = u.credential_id AND anchor.tenant_id = u.tenant_id
                      AND BINARY anchor.username = BINARY u.username AND anchor.attribute = 'Cleartext-Password'
 WHERE t.enabled = 1 AND u.enabled = 1 AND c.revoked_at IS NULL
''' + LOCAL_RESTRICTIONS

# Presence in the public projection is the replica's EAP eligibility signal.
# Still require the exact local credential anchor and all local NAS/user policy.
REPLICA_BINDING = '''
SELECT t.tenant_id, t.ca_certificate, c.serial, c.username
  FROM eap_tls_ha_replica_tenants t
  JOIN eap_tls_ha_replica_certificates c ON c.tenant_id = t.tenant_id
  JOIN radcheck anchor ON anchor.id = c.credential_id AND anchor.tenant_id = c.tenant_id
                      AND BINARY anchor.username = BINARY c.username AND anchor.attribute = 'Cleartext-Password'
 WHERE 1 = 1
''' + LOCAL_RESTRICTIONS

AUTHORITATIVE_ROOTS = 'SELECT tenant_id, ca_certificate FROM eap_tls_tenants WHERE enabled = 1'
# Bound both the size and number of rows transferred from the standby projection.
REPLICA_ROOTS = (f'SELECT tenant_id, CASE WHEN OCTET_LENGTH(ca_certificate) <= {MAX_HA_PEM_BYTES}'
                 f' THEN ca_certificate END FROM eap_tls_ha_replica_tenants LIMIT {MAX_HA_ROOTS + 1}')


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


def deployment_mode(env):
    # Legacy truthy spellings must not fall through to standalone authority.
    ha_flag = env.get('HA_ENABLED', '').lower()
    ha_enabled = ha_flag in ('true', '1', 'yes', 'on')
    if not ha_enabled and ha_flag not in ('', 'false', '0', 'no', 'off'):
        raise ValueError('Invalid HA_ENABLED flag')
    if not ha_enabled:
        return 'standalone'
    role = env.get('HA_ROLE')
    if env.get('HA_ENABLED') != 'true' or role not in ('primary', 'secondary'):
        raise ValueError('EAP-TLS HA requires HA and an explicit primary or secondary deployment role')
    return f'ha-{role}'


def validate_replica_roots(roots, bundle):
    # Parse and verify each root's self-signature independently. The batch
    # OpenSSL store then checks dates and remaining path constraints; no root
    # can rely on a different tenant's certificate for its signature.
    from cryptography import x509
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    seen = set()
    with tempfile.TemporaryDirectory() as tmp:
        files = []
        for tenant, pem in roots.items():
            ca = x509.load_pem_x509_certificate(pem)
            if (ca.public_bytes(Encoding.PEM) != pem or
                    not ca.extensions.get_extension_for_class(x509.BasicConstraints).value.ca):
                raise ValueError('EAP-TLS trust root must be a canonical public CA')
            ca.verify_directly_issued_by(ca)
            key = ca.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
            if key in seen:
                raise ValueError('EAP-TLS tenants cannot share a CA key')
            seen.add(key)
            path = Path(tmp) / f'{tenant}.pem'
            path.write_bytes(pem)
            files.append(path)
        trusted = Path(tmp) / 'trust.pem'
        trusted.write_bytes(bundle)
        openssl('verify', '-check_ss_sig', '-no-CAfile', '-no-CApath', '-no-CAstore',
                '-trusted', trusted, *files)


def trust_snapshot(mode, *, validate=True):
    roots = {}
    wire_roots = {}
    seen = set()
    sql = REPLICA_ROOTS if mode == 'ha-secondary' else AUTHORITATIVE_ROOTS
    candidates = () if mode == 'ha-disabled' else query(sql)
    if mode == 'ha-secondary' and len(candidates) > MAX_HA_ROOTS:
        raise ValueError('EAP-TLS HA trust root limit exceeded')
    for tenant, certificate in candidates:
        if not isinstance(tenant, int) or tenant < 1 or tenant in roots:
            raise ValueError('Invalid or duplicate EAP-TLS trust tenant')
        if mode == 'ha-secondary':
            if not isinstance(certificate, (str, bytes)) or len(certificate) > MAX_HA_PEM_BYTES:
                raise ValueError('Invalid EAP-TLS HA public CA size')
            root = ca_pem(certificate)
        else:
            root = published_ca(tenant, certificate)
        if validate and mode != 'ha-secondary':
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
        roots[tenant] = root
        wire_roots[tenant] = {'tenantId': tenant, 'caCertificate': (
            certificate.decode('ascii') if isinstance(certificate, bytes) else certificate)}
    bundle = b''.join(roots[tenant] for tenant in sorted(roots))
    if validate and mode == 'ha-secondary' and roots:
        validate_replica_roots(roots, bundle)
    # A syntactically valid, unmanaged CA keeps TLS loadable when no tenant is enabled.
    # The TLS virtual server still requires an enabled, live tenant, CA and binding.
    if not bundle:
        sentinel = PEM.search(Path('/certs_shared/ca.pem').read_bytes())
        if sentinel is None:
            raise ValueError('No public server CA certificate found')
        bundle = ca_pem(sentinel[0])
    return bundle, {
        'mode': mode,
        # Same order, fields, and compact ASCII encoding as the projection's
        # HA receipt. Distinct from the digest of the local OpenSSL CA bundle.
        'roots_checksum': hashlib.sha256(json.dumps(
            [wire_roots[tenant] for tenant in sorted(wire_roots)], separators=(',', ':')
        ).encode('ascii')).hexdigest(),
        'bundle_sha256': hashlib.sha256(bundle).hexdigest(),
        'tenant_ca_sha256': {str(tenant): hashlib.sha256(root).hexdigest() for tenant, root in roots.items()},
    }


def check_schema(mode):
    query(REPLICA_BINDING if mode == 'ha-secondary' else BINDING,
          ('0' * 64, '0.0.0.0', '0.0.0.0', '0.0.0.0'))


def startup():
    mode = deployment_mode(os.environ)
    process = {}
    if mode != 'ha-disabled':
        name, _, start = pid1_identity()
        if name in RADIUS_EXECUTABLES:
            raise ValueError('Cannot rebind the running RADIUS daemon to new boot trust')
        process['pid1_start_ticks'] = start
    PROOFS.mkdir(mode=0o700, exist_ok=True)
    PROOFS.chmod(0o700)
    # A failed startup never inherits trust or pending verifications from a previous server.
    (PROOFS / 'trust-manifest.json').unlink(missing_ok=True)
    for path in PROOFS.iterdir():
        if path.is_file():
            path.unlink()
    # Validate the full schema for this path, even with an empty trust set.
    check_schema(mode)
    bundle, manifest = trust_snapshot(mode)
    if mode == 'ha-disabled':
        (PROOFS / 'ha-disabled').touch(mode=0o600)
    with BUNDLE.open('xb') as stream:
        stream.write(bundle)
    BUNDLE.chmod(0o600)
    boot_id = os.urandom(16).hex()
    with tempfile.NamedTemporaryFile(mode='w', dir=PROOFS, delete=False, encoding='utf-8') as output:
        json.dump({'boot_id': boot_id, **manifest, **process}, output, sort_keys=True)
    os.replace(output.name, PROOFS / 'trust-manifest.json')
    return boot_id, manifest


def read_manifest():
    with (PROOFS / 'trust-manifest.json').open(encoding='utf-8') as stream:
        return json.load(stream)


def trust_status():
    # Read-only: never replace the PEM or bind a new manifest to a running daemon.
    prepared = read_manifest()
    boot_id = prepared.pop('boot_id')
    prepared.pop('pid1_start_ticks', None)
    mode = prepared['mode']
    if mode not in ('standalone', 'ha-disabled', 'ha-primary', 'ha-secondary'):
        raise ValueError('Invalid EAP-TLS runtime mode')
    if hashlib.sha256(BUNDLE.read_bytes()).hexdigest() != prepared['bundle_sha256']:
        raise ValueError('Prepared EAP-TLS bundle does not match manifest')
    check_schema(mode)
    _, desired = trust_snapshot(mode)
    return {'boot_id': boot_id, 'prepared': prepared, 'desired': desired,
            'reload_required': prepared != desired}


def pid1_identity():
    # /proc/PID/stat comm may contain spaces and parentheses; field 3 follows
    # the final ')', and field 22 is the kernel process start time in ticks.
    name, _, tail = (PROC1 / 'stat').read_text().partition('(')[2].rpartition(')')
    fields = tail.split()
    return name, fields[0], int(fields[19])


def daemon_ready(expected_start):
    # The shipped Status-Server client ACL has no loopback client. Do not open
    # another listener or copy the existing shared secret into a probe command.
    # This is a process/listener check, not an authenticated RADIUS round trip.
    _, state, start = pid1_identity()
    if state in 'TtZXx' or start != expected_start:
        return False
    executable = (PROC1 / 'exe').readlink()
    if executable.name not in RADIUS_EXECUTABLES:
        return False
    with (PROC1 / 'net/udp').open() as udp:
        next(udp, None)
        listeners = set()
        for line in udp:
            fields = line.split()
            if (len(fields) >= 10 and fields[1:4] == ['00000000:0714', '00000000:0000', '07']):
                listeners.add(f'socket:[{fields[9]}]')
    if not listeners:
        return False
    for fd in (PROC1 / 'fd').iterdir():
        with contextlib.suppress(FileNotFoundError):  # worker may close an unrelated fd
            if str(fd.readlink()) in listeners:
                _, state, start = pid1_identity()
                return (state not in 'TtZXx' and start == expected_start
                        and (PROC1 / 'exe').readlink() == executable)
    return False


def bundle_matches(digest):
    # Secondary CA bundles cannot exceed the bounded projection (or a sentinel).
    limit = MAX_HA_ROOTS * (MAX_HA_PEM_BYTES + 1)
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    with os.fdopen(os.open(BUNDLE, flags), 'rb') as bundle:
        if not stat.S_ISREG(os.fstat(bundle.fileno()).st_mode):
            return False
        data = bundle.read(limit + 1)
    return len(data) <= limit and hashlib.sha256(data).hexdigest() == digest


def ha_ready():
    manifest = read_manifest()
    if manifest['mode'] != 'ha-secondary':
        raise ValueError('EAP-TLS readiness is only available on an opted-in standby')
    check_schema('ha-secondary')
    # Strict cryptographic validation happens before receiver commit and at boot.
    # Comparing exact wire and bundle bytes here must not spawn OpenSSL per CA.
    _, desired = trust_snapshot('ha-secondary', validate=False)
    if not bundle_matches(manifest['bundle_sha256']):
        raise ValueError('EAP-TLS manifest or actual bundle changed')
    live = daemon_ready(manifest['pid1_start_ticks'])
    if manifest != read_manifest():
        raise ValueError('EAP-TLS manifest changed during readiness check')
    keys = ('mode', 'roots_checksum', 'bundle_sha256')
    prepared = {key: manifest[key] for key in keys}
    desired = {key: desired[key] for key in keys}
    return {'boot_id': manifest['boot_id'], 'prepared': prepared, 'desired': desired,
            'reload_required': prepared != desired, 'daemon_ready': live}


def local_ready(tenant):
    manifest = read_manifest()
    if manifest['mode'] not in ('standalone', 'ha-primary'):
        raise ValueError('Local EAP-TLS activation requires an authoritative RADIUS node')
    start = manifest['pid1_start_ticks']
    if not daemon_ready(start):
        return {'daemon_ready': False}
    status = trust_status()
    live = (manifest == read_manifest() and status['boot_id'] == manifest['boot_id']
            and daemon_ready(start))
    for snapshot in (status['prepared'], status['desired']):
        snapshot['tenant_ca_sha256'] = snapshot['tenant_ca_sha256'].get(str(tenant))
    return {**status, 'daemon_ready': live}


def runtime_manifest():
    # Exec xlats have no deployment environment; use only the boot snapshot.
    if (PROOFS / 'ha-disabled').exists():
        raise ValueError('EAP-TLS is unavailable in HA mode')
    manifest = read_manifest()
    if manifest['mode'] not in ('standalone', 'ha-primary', 'ha-secondary'):
        raise ValueError('EAP-TLS runtime mode is not active')
    return manifest


def radsec_context(port, source_port, radsec_tenant):
    # Both values for RadSec come from the accepted request, not its AVPs.
    # The C module checks the kernel peer port and supplies the tenant only
    # after certificate AND source assignment authorization.
    if port == '1812' and radsec_tenant == '0':
        return 0, ''
    if (port == '2083' and re.fullmatch(r'[1-9][0-9]{0,4}', source_port)
            and int(source_port) <= 65535 and re.fullmatch(r'[1-9][0-9]{0,9}', radsec_tenant)):
        return int(radsec_tenant), f'.radsec.{source_port}.{radsec_tenant}'
    raise ValueError('Unsupported or unauthorized EAP-TLS transport')


def proof_path(nonce, source, port, source_port='0', radsec_tenant='0'):
    runtime_manifest()
    if not NONCE.fullmatch(nonce):
        raise ValueError('Invalid EAP-TLS nonce')
    _, transport = radsec_context(port, source_port, radsec_tenant)
    address = ipaddress.IPv4Address(source)
    if address.is_loopback or address.is_unspecified or address.is_multicast:
        raise ValueError('Not a direct unicast source')
    return PROOFS / f'{nonce}.{address}{transport}.proof'


def record_leaf(nonce, source, port, path, source_port='0', radsec_tenant='0'):
    target = proof_path(nonce, source, port, source_port, radsec_tenant)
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


def binding_for_leaf(path, source, radsec_tenant=0):
    manifest = runtime_manifest()
    secondary = manifest['mode'] == 'ha-secondary'
    fingerprint, serial = leaf_identity(path)
    rows = query(REPLICA_BINDING if secondary else BINDING, (fingerprint, source, source, source))
    if len(rows) != 1:
        raise ValueError('Missing/ambiguous certificate policy')
    tenant, ca, database_serial, username = rows[0]
    if radsec_tenant and tenant != radsec_tenant:
        raise ValueError('Device certificate policy does not match the authenticated RadSec tenant')
    if not isinstance(database_serial, str) or not re.fullmatch(r'[a-fA-F0-9]{1,40}', database_serial):
        raise ValueError('Invalid certificate metadata serial')
    if not isinstance(tenant, int) or tenant < 1 or not isinstance(username, str) or not username:
        raise ValueError('Invalid bound identity')
    root = ca_pem(ca) if secondary else published_ca(tenant, ca)
    if manifest['tenant_ca_sha256'].get(str(tenant)) != hashlib.sha256(root).hexdigest():
        raise ValueError('Tenant CA changed; reload required')
    if int(database_serial, 16) != serial or not verify_leaf(path, root):
        raise ValueError('Certificate does not match this tenant CA and metadata')
    raw = username.encode('utf-8')
    if len(raw) > 253 or any(ord(ch) < 32 or ord(ch) == 127 for ch in username):
        raise ValueError('Invalid RADIUS username')
    # Return a scalar xlat result, not SQL or an attribute-list program.
    return f'{tenant}:{username}'


def consume_leaf(nonce, source, port, source_port='0', radsec_tenant='0'):
    proof = proof_path(nonce, source, port, source_port, radsec_tenant)
    tenant, _ = radsec_context(port, source_port, radsec_tenant)
    with tempfile.TemporaryDirectory(dir=PROOFS) as tmp:
        private = Path(tmp) / proof.name
        proof.rename(private)  # atomically consume before policy lookup, even if lookup fails
        if time.time() - private.stat().st_mtime > 90:
            raise ValueError('Expired TLS verification proof')
        return binding_for_leaf(private, source, tenant)


def main():
    try:
        method, *args = sys.argv[1:]
        if method == 'startup' and not args:
            boot_id, manifest = startup()
            print(f"EAP-TLS trust prepared boot={boot_id} mode={manifest['mode']} "
                  f"bundle_sha256={manifest['bundle_sha256']}", flush=True)
        elif method == 'trust-status' and not args:
            status = trust_status()
            print(json.dumps(status, sort_keys=True))
            return 2 if status['reload_required'] else 0
        elif method == 'ha-ready' and not args:
            status = ha_ready()
            print(json.dumps(status, separators=(',', ':')))
            return (2 if status['reload_required'] else 0) if status['daemon_ready'] else 1
        elif method == 'local-ready' and len(args) == 1 and re.fullmatch(r'[1-9][0-9]{0,15}', args[0]):
            status = local_ready(int(args[0]))
            print(json.dumps(status, separators=(',', ':')))
            return (2 if status['reload_required'] else 0) if status['daemon_ready'] else 1
        elif method == 'record':
            record_leaf(*args)
        elif method == 'consume':
            sys.stdout.buffer.write(consume_leaf(*args).encode('utf-8'))
        else:
            raise ValueError('Unknown EAP-TLS operation')
    except Exception as exc:
        if sys.argv[1:2] in (['ha-ready'], ['local-ready']):
            print('{"daemon_ready":false}')
        # SQL errors may contain credentials/metadata; never echo SQL or supplicant input.
        print(f'EAP-TLS {sys.argv[1:2]} failed ({type(exc).__name__})', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
