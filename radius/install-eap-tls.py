"""Install EAP-TLS hooks into the pinned upstream FreeRADIUS 3.2.10 layout."""
from pathlib import Path

RADD = Path('/opt/etc/raddb')


def replace_once(source, old, new):
    if source.count(old) != 1:
        raise ValueError(f'Expected exactly one FreeRADIUS config anchor: {old!r}')
    return source.replace(old, new, 1)


def install_eap(source):
    start = '\n\ttls {\n'
    index = source.index(start) + len(start)
    # Independent TLS context: never change PEAP/TTLS trust, keys, or cache.
    return (source[:index - len(start)] + '''
    tls-config radiusstack-client-tls {
        private_key_file = /certs_shared/server.key
        certificate_file = /certs_shared/server.pem
        ca_file = /run/radiusstack-eap-tls/client-trust.pem
        auto_chain = no
        tls_min_version = "1.2"
        tls_max_version = "1.2"
        cache {
            enable = no
        }
        verify {
            tmpdir = /run/radiusstack-eap-tls
            client = "/usr/bin/python3 /opt/native-radius/eap_tls_policy.py record %{session-state:RadiusStack-EAP-TLS-Nonce} %{Packet-Src-IP-Address} %{Packet-Dst-Port} %{TLS-Client-Cert-Filename} %{Packet-Src-Port} %{%{control:RadiusStack-RadSec-Verified-Tenant}:-0}"
        }
    }
''' + start + replace_once(source[index:].split('\n\t}', 1)[0],
                            '\ttls = tls-common', '\ttls = radiusstack-client-tls\n\t\tvirtual_server = radiusstack-eap-tls')
            + '\n\t}' + source[index:].split('\n\t}', 1)[1])


def install_site(source):
    source = replace_once(source, '\nauthorize {\n\tnative_proxy_auth\n', '''
authorize {
    if (&EAP-Message) {
        if (&User-Password || &CHAP-Password || &MS-CHAP-Response || &MS-CHAP2-Response) {
            reject
        }
        # Only our server-created challenge state can recover this nonce.
        if (!&session-state:RadiusStack-EAP-TLS-Nonce) {
            update session-state {
                &RadiusStack-EAP-TLS-Nonce := "%{randstr:32h}"
            }
        }
    }
    else {
        native_proxy_auth
    }
''')
    authorize, end, rest = source.partition('\nauthenticate {')
    if not end:
        raise ValueError('Missing authenticate section')
    authorize = replace_once(authorize, '\n\tsuffix\n', '''
    # EAP-TLS cannot be classified on the first Identity message; never select
    # an outer-identity-based upstream transport for any EAP conversation.
    if (!&EAP-Message) {
        suffix
    }
''')
    source = authorize + end + rest
    source = replace_once(source, '\n\t\tok = return\n#\t\tupdated = return\n\t}\n', '''
        ok = return
    }
    # Identity and NAK can lead to EAP-TLS. Do not authorize them using the
    # outer name, and do not run password modules on a TLS-method packet.
    if (&request:EAP-Type == 1 || &request:EAP-Type == 3 || &request:EAP-Type == 13) {
        if (&control:Auth-Type != EAP) {
            reject
        }
        return
    }
''')
    return replace_once(source, '\npost-auth {\n\tcheck_plan_limits\n\tstrict_nas_check\n', '''
post-auth {
    if (&control:RadiusStack-EAP-TLS-User) {
        update request {
            &User-Name := &control:RadiusStack-EAP-TLS-User
            &SQL-User-Name := "%{control:RadiusStack-EAP-TLS-User}"
        }
        check_plan_limits
    }
    else {
        if (&EAP-Message) {
            # Never turn an upstream-only password-EAP route into a local accept.
            native_proxy_select_auth
            if (&control:Tmp-String-7 != "N") {
                reject
            }
        }
        check_plan_limits
        strict_nas_check
    }
''')


def install_auth_logging(default, inner):
    # The native certificate server and password tunnels are children of
    # default. Log only the terminal outer reply, not inner decisions.
    accept = '\n\t-sql\n'
    reject = '\n\t\t# log failed authentications in SQL, too.\n\t\t-sql\n'
    challenge = '\n\tPost-Auth-Type Challenge {\n'
    eap = '\n\t#  Allow EAP authentication.\n\teap\n'
    default = replace_once(default, eap, '\n\t#  Allow EAP authentication.\n\tAuth-Type EAP {\n\t\tauth_log_eap_method\n\t\teap\n\t}\n')
    before, post = default.split('\npost-auth {\n', 1)
    default = before + '\npost-auth {\n' + replace_once(post, accept, '\n\tauth_log_non_eap_method' + accept)
    default = replace_once(default, reject, '\n\t\t# log failed authentications in SQL, too.\n\t\tauth_log_non_eap_method\n\t\t-sql\n')
    default = replace_once(default, challenge, challenge + '\t\tauth_log_eap_challenge\n')
    before, post = inner.split('\npost-auth {\n', 1)
    inner = before + '\npost-auth {\n' + replace_once(post, accept, '\n\t# Terminal authentication logs are written by the outer server.\n')
    inner = replace_once(inner, reject, '\n\t\t# The outer server logs the terminal reject.\n')
    return default, inner


LEGACY_TENANT = "(COALESCE((SELECT setting_value FROM settings WHERE setting_key = 'multi_tenant_enabled'), 'false') <> 'true' OR "
LEGACY_SOURCE = " END))"
TEST = "'%{control:RadiusStack-EAP-TLS-Tenant}'"


def scope_sql(source, expected, plans=False):
    import re
    # Preserve every legacy predicate verbatim and use the verified tenant in
    # certificate auth, even when the install is in legacy single-tenant mode.
    pattern = re.escape(LEGACY_TENANT) + r'(\w+\.)?tenant_id <=> .*?' + re.escape(LEGACY_SOURCE)

    def scope(match):
        column = (match[1] or '') + 'tenant_id'
        return f"(({TEST} = '' AND {match[0]}) OR {column} = NULLIF({TEST}, ''))"

    head, marker, tail = source.partition('simul_count_query =') if not plans else (source, '', '')
    head, count = re.subn(pattern, scope, head)
    if count != expected:
        raise ValueError(f'Unexpected number of legacy authorization scope predicates: {count}')
    if not plans:
        # Disable the legacy case-insensitive and MAC alias expansions for the
        # certificate path. Comparing the canonical name in binary avoids aliasing.
        head, users = re.subn(
            r"WHERE \(([cru])\.username = '%\{SQL-User-Name\}' OR \(",
            lambda m: (f"WHERE (({TEST} <> '' AND BINARY {m[1]}.username = UNHEX('%{{hex:&User-Name}}')) OR "
                       f"({TEST} = '' AND ({m[1]}.username = '%{{SQL-User-Name}}' OR ("), head)
        if users != 3:
            raise ValueError('Unexpected legacy username authorization queries')
        head, closings = re.subn(r'\n\t\)\) \\\n\tAND \(\(', '\n\t)))) \\\n\tAND ((', head)
        if closings != users:
            raise ValueError('Unexpected legacy username query grouping')
    return head + marker + tail


def main():
    for config, install in (('mods-available/eap', install_eap), ('sites-available/default', install_site)):
        path = RADD / config
        path.write_text(install(path.read_text()))
    default = RADD / 'sites-available/default'
    inner = RADD / 'sites-available/inner-tunnel'
    outer_config, inner_config = install_auth_logging(default.read_text(), inner.read_text())
    default.write_text(outer_config)
    inner.write_text(inner_config)
    path = RADD / 'mods-config/sql/main/mysql/queries.conf'
    path.write_text(scope_sql(path.read_text(), 5))
    path = RADD / 'policy.d/check_plan_limits'
    path.write_text(scope_sql(path.read_text(), 3, plans=True))


if __name__ == '__main__':
    main()
