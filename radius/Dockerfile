# syntax=docker/dockerfile:1.4
FROM freeradius/freeradius-server:3.2.10-alpine AS radsec-module
RUN apk add --no-cache build-base openssl-dev talloc-dev pcre-dev
# Header omitted by the upstream SDK; byte-for-byte from FreeRADIUS 9071ea041 (3.2.10).
COPY freeradius-3.2.10-dlist.h /opt/include/freeradius/dlist.h
COPY rlm_radiusstack_radsec.c /src/rlm_radiusstack_radsec.c
RUN cc -O2 -Wall -Wextra -Werror -fPIC -shared -I/opt/include -L/opt/lib \
    -o /rlm_radiusstack_radsec.so /src/rlm_radiusstack_radsec.c \
    -lfreeradius-server -lfreeradius-radius -lssl -lcrypto -ltalloc

FROM freeradius/freeradius-server:3.2.10-alpine

RUN apk add --no-cache openssl mariadb-client mariadb-connector-c tzdata jq
RUN printf "[client]\nskip-ssl = true\n[freeradius]\nskip-ssl = true\n" > /etc/my.cnf

RUN ln -s /opt/etc/raddb/mods-available/sql /opt/etc/raddb/mods-enabled/sql

ENV DB_HOST=mariadb DB_NAME=radius

# Completely overwrite the SQL module file to prevent any ghost variables or TLS requirements
RUN <<'EOF' cat > /opt/etc/raddb/mods-available/sql
sql {
    driver = "rlm_sql_mysql"
    dialect = "mysql"
    server = "$ENV{DB_HOST}"
    port = 3306
    login = "$ENV{DB_USER}"
    password = "$ENV{DB_PASSWORD}"
    radius_db = "$ENV{DB_NAME}"
    read_clients = yes
    read_groups = yes
    read_profiles = yes
    # Default string attributes
    group_attribute = "SQL-Group"

    # Table configuration for queries.conf
    acct_table1 = "radacct"
    acct_table2 = "radacct"
    postauth_table = "radpostauth"
    authcheck_table = "radcheck"
    authreply_table = "radreply"
    groupcheck_table = "radgroupcheck"
    groupreply_table = "radgroupreply"
    usergroup_table = "radusergroup"
    client_table = "nas"

    pool {
        start = 5
        min = 5
        max = 50
        spare = 3
        uses = 0
        lifetime = 0
        idle_timeout = 60
        retry_delay = 1
    }

    $INCLUDE ${modconfdir}/${.:name}/main/${dialect}/queries.conf
}
EOF

# FreeRADIUS 3.2-supported extension point: replace the MySQL queries.conf file.
# This is deliberately query-only; no custom uninvoked policy is added.
COPY queries.conf /opt/etc/raddb/mods-config/sql/main/mysql/queries.conf

# Router-only private source stamp, with RadSec peers continuing to use their
# actual Packet-Src-IP-Address. Only the loopback backend may consume stamps.

# The project-owned queries.conf includes the post-auth Called-Station-Id insert.
# Do not patch vendor queries here; the copied file is the single source of truth.

RUN sed -i 's/^[[:space:]]*#[[:space:]]*sql[[:space:]]*$/\tsql/g' /opt/etc/raddb/sites-available/default && \
    sed -i 's/^[[:space:]]*#[[:space:]]*sql[[:space:]]*$/\tsql/g' /opt/etc/raddb/sites-available/inner-tunnel && \
    sed -i 's/^[[:space:]]*#[[:space:]]*-sql[[:space:]]*$/\t-sql/g' /opt/etc/raddb/sites-available/default && \
    sed -i 's/^[[:space:]]*#[[:space:]]*-sql[[:space:]]*$/\t-sql/g' /opt/etc/raddb/sites-available/inner-tunnel

RUN sed -i 's|private_key_file =.*|private_key_file = /certs_shared/server.key|g' /opt/etc/raddb/mods-available/eap && \
    sed -i 's|certificate_file =.*|certificate_file = /certs_shared/server.pem|g' /opt/etc/raddb/mods-available/eap

# 1. Ensure the deprecated automatic copying is OFF
RUN sed -i 's/use_tunneled_reply = yes/use_tunneled_reply = no/g' /opt/etc/raddb/mods-available/eap

# 2. Fixed Filter: Explicitly use outer.session-state to avoid parse errors
RUN awk '/post-auth \{/ && !done { \
    print; \
    print "\tupdate reply {"; \
    print "\t\t&MS-MPPE-Send-Key !* ANY"; \
    print "\t\t&MS-MPPE-Recv-Key !* ANY"; \
    print "\t\t&MS-MPPE-Encryption-Policy !* ANY"; \
    print "\t\t&MS-MPPE-Encryption-Types !* ANY"; \
    print "\t\t&EAP-Message !* ANY"; \
    print "\t\t&Message-Authenticator !* ANY"; \
    print "\t}"; \
    print "\tupdate outer.session-state {"; \
    print "\t\t&outer.session-state: := &reply:[*]"; \
    print "\t}"; \
    done=1; next } 1' /opt/etc/raddb/sites-available/inner-tunnel > /tmp/inner-tunnel.tmp && \
    mv /tmp/inner-tunnel.tmp /opt/etc/raddb/sites-available/inner-tunnel

RUN mkdir -p /opt/etc/raddb/policy.d
RUN <<'EOF' cat > /opt/etc/raddb/policy.d/check_plan_limits
plan_cycle_baseline {
    update request {
        &Tmp-String-0 := "%{sql: INSERT INTO user_plan_usage (username, tenant_id, cycle_started_at, base_input_octets, base_output_octets, base_session_seconds) SELECT up.username, up.tenant_id, NOW(), COALESCE(SUM(a.acctinputoctets), 0), COALESCE(SUM(a.acctoutputoctets), 0), COALESCE(SUM(a.acctsessiontime), 0) FROM user_plans up JOIN plans p ON p.id = up.plan_id AND p.tenant_id = up.tenant_id LEFT JOIN radacct a ON a.username = up.username AND a.tenant_id = up.tenant_id LEFT JOIN user_plan_usage pu ON pu.username = up.username AND pu.tenant_id = up.tenant_id WHERE up.username = '%{SQL-User-Name}' AND (COALESCE((SELECT setting_value FROM settings WHERE setting_key = 'multi_tenant_enabled'), 'false') <> 'true' OR up.tenant_id <=> (SELECT CASE WHEN COUNT(*) = 1 THEN MAX(tenant_id) ELSE -1 END FROM nas WHERE nasname = CASE WHEN '%{Packet-Src-IP-Address}' = '127.0.0.1' THEN '%{RadiusStack-Source-IP}' ELSE '%{Packet-Src-IP-Address}' END)) AND pu.username IS NULL GROUP BY up.username, up.tenant_id}"
        &Tmp-String-1 := "%{sql: UPDATE user_plan_usage pu JOIN user_plans up ON up.username = pu.username AND up.tenant_id = pu.tenant_id JOIN plans p ON p.id = up.plan_id AND p.tenant_id = up.tenant_id LEFT JOIN (SELECT username, tenant_id, COALESCE(SUM(acctinputoctets), 0) AS total_input_octets, COALESCE(SUM(acctoutputoctets), 0) AS total_output_octets, COALESCE(SUM(acctsessiontime), 0) AS total_session_seconds FROM radacct WHERE username = '%{SQL-User-Name}' GROUP BY username, tenant_id) t ON t.username = pu.username AND t.tenant_id = pu.tenant_id SET pu.cycle_started_at = NOW(), pu.base_input_octets = COALESCE(t.total_input_octets, 0), pu.base_output_octets = COALESCE(t.total_output_octets, 0), pu.base_session_seconds = COALESCE(t.total_session_seconds, 0) WHERE pu.username = '%{SQL-User-Name}' AND (COALESCE((SELECT setting_value FROM settings WHERE setting_key = 'multi_tenant_enabled'), 'false') <> 'true' OR up.tenant_id <=> (SELECT CASE WHEN COUNT(*) = 1 THEN MAX(tenant_id) ELSE -1 END FROM nas WHERE nasname = CASE WHEN '%{Packet-Src-IP-Address}' = '127.0.0.1' THEN '%{RadiusStack-Source-IP}' ELSE '%{Packet-Src-IP-Address}' END)) AND ((p.reset_period = 'daily' AND DATE(pu.cycle_started_at) < CURDATE()) OR (p.reset_period = 'weekly' AND YEARWEEK(pu.cycle_started_at, 1) < YEARWEEK(CURDATE(), 1)) OR (p.reset_period = 'monthly' AND DATE_FORMAT(pu.cycle_started_at, '%Y-%m') < DATE_FORMAT(CURDATE(), '%Y-%m')))}"
    }
}

check_plan_limits {
    plan_cycle_baseline

    update request {
        &Tmp-String-2 := "%{sql: SELECT CASE WHEN p.data_limit_mb > 0 AND ((COALESCE(t.total_input_octets, 0) - COALESCE(pu.base_input_octets, 0) + COALESCE(t.total_output_octets, 0) - COALESCE(pu.base_output_octets, 0)) / 1048576) >= p.data_limit_mb THEN 'EXCEEDED' WHEN p.time_limit_seconds > 0 AND (COALESCE(t.total_session_seconds, 0) - COALESCE(pu.base_session_seconds, 0)) >= p.time_limit_seconds THEN 'EXCEEDED' ELSE 'OK' END FROM user_plans up JOIN plans p ON p.id = up.plan_id AND p.tenant_id = up.tenant_id LEFT JOIN user_plan_usage pu ON pu.username = up.username AND pu.tenant_id = up.tenant_id LEFT JOIN (SELECT username, tenant_id, COALESCE(SUM(acctinputoctets), 0) AS total_input_octets, COALESCE(SUM(acctoutputoctets), 0) AS total_output_octets, COALESCE(SUM(acctsessiontime), 0) AS total_session_seconds FROM radacct WHERE username = '%{SQL-User-Name}' GROUP BY username, tenant_id) t ON t.username = up.username AND t.tenant_id = up.tenant_id WHERE up.username = '%{SQL-User-Name}' AND (COALESCE((SELECT setting_value FROM settings WHERE setting_key = 'multi_tenant_enabled'), 'false') <> 'true' OR up.tenant_id <=> (SELECT CASE WHEN COUNT(*) = 1 THEN MAX(tenant_id) ELSE -1 END FROM nas WHERE nasname = CASE WHEN '%{Packet-Src-IP-Address}' = '127.0.0.1' THEN '%{RadiusStack-Source-IP}' ELSE '%{Packet-Src-IP-Address}' END)) LIMIT 1}"
    }

    if (&Tmp-String-2 == "EXCEEDED") {
        update reply {
            &Reply-Message := "Access Denied: Plan limits exceeded"
        }
        reject
    }
}
EOF

RUN <<'EOF' cat > /opt/etc/raddb/policy.d/strict_nas
strict_nas_check {
    update request {
        &Tmp-String-1 := "%{sql: SELECT groupname FROM radusergroup WHERE username = '%{User-Name}' LIMIT 1}"
        &Tmp-Integer-0 := "%{sql: SELECT COUNT(*) FROM radgroupcheck WHERE groupname = '%{Tmp-String-1}' AND attribute = 'NAS-IP-Address'}"
        &Tmp-Integer-1 := "%{sql: SELECT COUNT(*) FROM radgroupcheck WHERE groupname = '%{Tmp-String-1}' AND attribute = 'NAS-IP-Address' AND value = '%{%{outer.request:NAS-IP-Address}:-%{NAS-IP-Address}}'}"
    }
    if (&Tmp-String-1 != "" && &Tmp-Integer-0 > 0 && &Tmp-Integer-1 == 0) {
        update reply {
            &Reply-Message := "Access Denied: NAS-IP-Address not permitted"
        }
        reject
    }
}
EOF

RUN awk '/post-auth \{/ && !done { print; print "\tcheck_plan_limits\n\tstrict_nas_check"; done=1; next } 1' /opt/etc/raddb/sites-available/default > /tmp/default.tmp && mv /tmp/default.tmp /opt/etc/raddb/sites-available/default && \
    awk '/post-auth \{/ && !done { print; print "\tcheck_plan_limits\n\tstrict_nas_check"; done=1; next } 1' /opt/etc/raddb/sites-available/inner-tunnel > /tmp/inner-tunnel.tmp && mv /tmp/inner-tunnel.tmp /opt/etc/raddb/sites-available/inner-tunnel


# --- TOTP POLICY INSTALLATION ---
RUN [ -e /opt/etc/raddb/mods-enabled/totp ] || ln -s /opt/etc/raddb/mods-available/totp /opt/etc/raddb/mods-enabled/totp

RUN <<'EOF' cat > /opt/etc/raddb/policy.d/totp_sql
totp_sql_authorize {
    if (&control:TOTP-Secret) {
        if (!&User-Password) {
            reject
        }
        if (User-Password !~ /^(.*)([0-9]{6})$/) {
            update reply {
                &Reply-Message := "TOTP code required"
            }
            reject
        }
        update request {
            &Tmp-String-0 := "%{1}"
            &Tmp-String-1 := "%{2}"
            &User-Password := "%{Tmp-String-0}"
            &TOTP-Password := "%{Tmp-String-1}"
        }
    }
    ok
}
EOF

RUN awk '\
/^authorize \{/ { in_auth=1 } \
/^\}/ { in_auth=0 } \
/^[[:space:]]*-?sql[[:space:]]*$/ && in_auth && !done1 { \
  print; \
  print "\ttotp_sql_authorize"; \
  done1=1; \
  next \
} \
/Auth-Type PAP \{/ && !done2 { \
  print "\tAuth-Type PAP {"; \
  print "\t\tif (&control:TOTP-Secret) {"; \
  print "\t\t\ttotp"; \
  print "\t\t\tif (!ok) {"; \
  print "\t\t\t\tupdate reply {"; \
  print "\t\t\t\t\t&Reply-Message := \"Invalid TOTP code\""; \
  print "\t\t\t\t}"; \
  print "\t\t\t\treject"; \
  print "\t\t\t}"; \
  print "\t\t}"; \
  done2=1; \
  next \
} \
{ print } \
' /opt/etc/raddb/sites-available/default > /tmp/default.tmp \
 && mv /tmp/default.tmp /opt/etc/raddb/sites-available/default

RUN ln -sf /opt/etc/raddb/sites-available/status /opt/etc/raddb/sites-enabled/status
RUN sed -i 's/ipaddr = 127\.0\.0\.1/ipaddr = 0.0.0.0/g' /opt/etc/raddb/sites-available/status || true
RUN sed -i '/client admin {/,/}/c\client docker_internal {\n\tipaddr = 172.16.0.0/12 \n\tsecret = RADIUS_STATUS_SECRET_GENERIC\n}\nclient docker_internal_lan {\n\tipaddr = 192.168.0.0/16\n\tsecret = RADIUS_STATUS_SECRET_GENERIC\n}' /opt/etc/raddb/sites-available/status


# Controlled VSA dictionary: static catalogue definitions plus a generated include.
COPY dictionary.radiusstack-vsa /opt/etc/raddb/dictionary.radiusstack-vsa
COPY generate-vsa-dictionary.sh /usr/local/sbin/generate-vsa-dictionary
RUN chmod 0755 /usr/local/sbin/generate-vsa-dictionary && printf '\n$INCLUDE dictionary.radiusstack-vsa\n' >> /opt/etc/raddb/dictionary

COPY generate-radsec-listener.sh /usr/local/sbin/generate-radsec-listener
COPY --from=radsec-module /rlm_radiusstack_radsec.so /opt/lib/rlm_radiusstack_radsec.so
COPY install-radsec-policy.py /opt/native-radius/install-radsec-policy.py
RUN chmod 0755 /usr/local/sbin/generate-radsec-listener

COPY entrypoint.sh /entrypoint.sh
COPY restore-ready.sh /usr/local/sbin/radiusstack-restore-ready
RUN chmod +x /entrypoint.sh /usr/local/sbin/radiusstack-restore-ready
LABEL org.radiusstack.pki-listener="1"
HEALTHCHECK --interval=2s --timeout=2s --start-period=25s --retries=3 CMD ["/usr/local/sbin/radiusstack-restore-ready"]
ENTRYPOINT ["/entrypoint.sh"]
# Native FreeRADIUS proxy; default site's public UDP listeners and RadSec remain intact.
RUN apk add --no-cache python3 py3-cryptography && { [ -e /opt/etc/raddb/mods-enabled/replicate ] || ln -s /opt/etc/raddb/mods-available/replicate /opt/etc/raddb/mods-enabled/replicate; }
RUN /usr/bin/python3 -c 'from cryptography import x509; assert callable(x509.Certificate.verify_directly_issued_by)'
COPY native_proxy.py /usr/local/sbin/generate-downstream
COPY native-proxy-policy /opt/etc/raddb/policy.d/native-proxy
RUN chmod 0755 /usr/local/sbin/generate-downstream
RUN python3 - <<'PYCONFIG'
import importlib.machinery
from pathlib import Path
module = importlib.machinery.SourceFileLoader('native_proxy', '/usr/local/sbin/generate-downstream').load_module()
p = Path('/opt/etc/raddb/sites-available/default')
p.write_text(module.install_site(p.read_text()))
proxy = Path('/opt/etc/raddb/proxy.conf')
proxy.write_text(proxy.read_text() + '\n$INCLUDE ${confdir}/native-downstream-proxy.conf\n')
Path('/opt/etc/raddb/native-downstream-proxy.conf').write_text('# generated at startup\n')
PYCONFIG

# The existing FreeRADIUS process loads the synchronous verifier in-process.
RUN apk add --no-cache py3-pip && python3 -m venv /opt/native-radius-venv && \
    /opt/native-radius-venv/bin/pip install --no-cache-dir --target /opt/native-radius-deps 'pyrad==2.6.0' 'PyMySQL==1.2.3'
ENV PYTHONPATH=/opt/native-radius:/opt/native-radius-deps
RUN mkdir -p /opt/native-radius
COPY downstream_helper.py /opt/native-radius/downstream_helper.py
COPY rlm_python_bridge.py /opt/native-radius/rlm_python_bridge.py
COPY native-python-module /opt/etc/raddb/mods-available/native_downstream_validate
COPY native-python-module-acct /opt/etc/raddb/mods-available/native_downstream_validate_acct
RUN ln -s /opt/etc/raddb/mods-available/native_downstream_validate /opt/etc/raddb/mods-enabled/native_downstream_validate && \
    ln -s /opt/etc/raddb/mods-available/native_downstream_validate_acct /opt/etc/raddb/mods-enabled/native_downstream_validate_acct

COPY eap_tls_policy.py /opt/native-radius/eap_tls_policy.py
COPY eap-tls-site /opt/etc/raddb/sites-enabled/radiusstack-eap-tls
COPY eap-tls-exec /opt/etc/raddb/mods-enabled/radiusstack_eap_tls_identity
COPY install-eap-tls.py /opt/native-radius/install-eap-tls.py
RUN printf '\nATTRIBUTE RadiusStack-EAP-TLS-Nonce 3900 string\nATTRIBUTE RadiusStack-EAP-TLS-Result 3901 string\nATTRIBUTE RadiusStack-EAP-TLS-Tenant 3902 string\nATTRIBUTE RadiusStack-EAP-TLS-User 3903 string\n' >> /opt/etc/raddb/dictionary && \
    /usr/bin/python3 /opt/native-radius/install-eap-tls.py
COPY auth-log-method /opt/etc/raddb/policy.d/auth-log-method
RUN printf '\nATTRIBUTE RadiusStack-Auth-Expected-EAP 3904 integer\nATTRIBUTE RadiusStack-Auth-Method 3905 string\nATTRIBUTE RadiusStack-RadSec-Verified-Tenant 3906 string\n' >> /opt/etc/raddb/dictionary
RUN /usr/bin/python3 /opt/native-radius/install-radsec-policy.py
