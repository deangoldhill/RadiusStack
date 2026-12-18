#!/bin/sh
set -eu
refuse() {
    echo 'RadiusStack private-key recovery is active or needs inspection. Refusing to start RADIUS.' >&2
    exit 1
}
[ "${BACKUP_PKI_RESTORE_MODE:-false}" != true ] && [ "${BACKUP_PKI_IN_PLACE_MODE:-false}" != true ] || refuse
marker=/certs_radsec/.portal-pki-restore
permit=/certs_radsec/.portal-pki-degraded-once
degraded=false
if [ -e "$marker" ] || [ -L "$marker" ]; then
    [ -f "$marker" ] && [ ! -L "$marker" ] && [ -f "$permit" ] && [ ! -L "$permit" ] || refuse
    container=$(cat /etc/hostname)
    jq -en --arg host "$container" --slurpfile m "$marker" --slurpfile p "$permit" '
      ($host | test("^[a-f0-9]{12,64}$")) and ($m|length)==1 and ($p|length)==1 and
      $m[0].wasRunning==true and $m[0].availability==true and
      ($m[0].id | test("^[a-f0-9]{32}$")) and $m[0].id==$p[0].id and
      ($p[0].listener | test("^[a-f0-9]{64}$")) and $m[0].target.id==$p[0].listener and
      ($p[0].listener | startswith($host)) and ($p[0].expires | type)=="number" and
      $p[0].expires>=now and $p[0].expires<=now+30' >/dev/null || refuse
    # Consume before loading certificates. No second automatic start can use it.
    rm "$permit" || refuse
    degraded=true
    echo 'PENDING PRIVATE-KEY RESTORE: attempting degraded RADIUS; RadSec and native EAP-TLS are disabled.' >&2
fi
if [ "$degraded" = true ]; then
    # Do not generate or modify any file on the journaled certificate mounts.
    for file in /certs_shared/server.pem /certs_shared/server.key /certs_shared/ca.pem; do
        [ -f "$file" ] && [ ! -L "$file" ] || refuse
    done
    certkey=$(openssl x509 -in /certs_shared/server.pem -noout -pubkey) || refuse
    privatekey=$(openssl pkey -in /certs_shared/server.key -passin pass: -pubout) || refuse
    [ -n "$certkey" ] && [ "$certkey" = "$privatekey" ] || refuse
    openssl x509 -in /certs_shared/ca.pem -noout >/dev/null || refuse
elif [ ! -f /certs_shared/server.pem ]; then
    mkdir -p /certs_shared
    echo "Generating default 10-year CA and EAP certificates..."
    openssl req -new -newkey rsa:2048 -days 3650 -nodes -x509         -keyout /certs_shared/ca.key -out /certs_shared/ca.pem         -subj "/C=US/ST=State/L=City/O=RadiusCA/CN=RadiusCA"

    name=${SERVER_NAME:-${EAP_TLS_SERVER_NAME:-}}
    if [ -n "$name" ]; then
        if ! printf '%s\n' "$name" | grep -Eq '^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)*$'; then
            echo 'FATAL: invalid EAP server DNS name' >&2; exit 1
        fi
        printf 'subjectAltName=DNS:%s\nextendedKeyUsage=serverAuth\n' "$name" > /certs_shared/server.ext
        set -- -extfile /certs_shared/server.ext
    else
        name=RadiusServer
        set --
    fi
    openssl req -new -newkey rsa:2048 -nodes         -keyout /certs_shared/server.key -out /certs_shared/server.csr         -subj "/C=US/ST=State/L=City/O=Radius/CN=$name"

    openssl x509 -req -days 3650 -in /certs_shared/server.csr         -CA /certs_shared/ca.pem -CAkey /certs_shared/ca.key -CAcreateserial         "$@" -out /certs_shared/server.pem

    rm -f /certs_shared/server.csr /certs_shared/ca.srl /certs_shared/server.ext
fi

# Imported server trust need not include a CA private key.
if [ "$degraded" = false ]; then
    chmod 644 /certs_shared/ca.pem /certs_shared/server.key /certs_shared/server.pem
    if [ -f /certs_shared/ca.key ]; then chmod 644 /certs_shared/ca.key; fi
fi

DB_HOST="${DB_HOST:-mariadb}"
DB_USER="${DB_USER:-radius}"
DB_PASS="${DB_PASSWORD:-}"
DB_NAME="${DB_NAME:-radius}"

DB_DEFAULTS=/run/radiusstack-radsec-db.cnf
umask 077
printf "[client]\nhost=%s\nuser=%s\npassword=%s\ndatabase=%s\n" "$DB_HOST" "$DB_USER" "$DB_PASS" "$DB_NAME" > "$DB_DEFAULTS"
chmod 0600 "$DB_DEFAULTS"

echo "Waiting for MariaDB at ${DB_HOST}..."
until mysql --skip-ssl -h "${DB_HOST}" -u "${DB_USER}" -p"${DB_PASS}" -D "${DB_NAME}" -e "SELECT 1" >/dev/null 2>&1; do
    sleep 2
done

/usr/local/sbin/generate-vsa-dictionary
if [ "$degraded" = true ]; then
    rm -f /opt/etc/raddb/sites-enabled/radsec
else
    /usr/local/sbin/generate-radsec-listener
fi

# SQL migrations must already be applied by the deployment's migrator.
# Fail closed on missing schema, invalid tenant routes or unsafe destinations.
/usr/local/sbin/generate-downstream
# Loads only public client CA certificates; the issuing keys are never mounted here.
if [ "$degraded" = true ]; then
    # A fresh unissued CA makes the native client-certificate verifier fail
    # closed, without keeping the prior daemon's trust manifest or proofs.
    rm -rf /run/radiusstack-eap-tls
    mkdir -m 0700 /run/radiusstack-eap-tls
    openssl req -newkey rsa:2048 -nodes -x509 -days 1 -subj /CN=RadiusStack-Degraded-No-Clients \
        -keyout /run/radiusstack-eap-tls/discard.key -out /run/radiusstack-eap-tls/client-trust.pem >/dev/null 2>&1
    rm /run/radiusstack-eap-tls/discard.key
else
    /usr/bin/python3 /opt/native-radius/eap_tls_policy.py startup
fi

DEBUG_MODE=$(mysql --skip-ssl -h "${DB_HOST}" -u "${DB_USER}" -p"${DB_PASS}" -D "${DB_NAME}" -N -B \
    -e "SELECT setting_value FROM settings WHERE setting_key='radius_debug';" 2>/dev/null)

if command -v radiusd >/dev/null 2>&1; then
    RAD_CMD="radiusd"
elif [ -x "/opt/sbin/radiusd" ]; then
    RAD_CMD="/opt/sbin/radiusd"
elif [ -x "/opt/bin/radiusd" ]; then
    RAD_CMD="/opt/bin/radiusd"
elif [ -x "/usr/sbin/radiusd" ]; then
    RAD_CMD="/usr/sbin/radiusd"
elif [ -x "/usr/local/sbin/radiusd" ]; then
    RAD_CMD="/usr/local/sbin/radiusd"
else
    echo "Searching for radiusd..."
    RAD_CMD=$(find / -type f -name radiusd -executable 2>/dev/null | head -n 1)
fi

if [ -z "$RAD_CMD" ]; then
    echo "FATAL ERROR: radiusd executable not found anywhere on the system!"
    exit 1
fi

if [ "$DEBUG_MODE" = "true" ]; then
    echo "Starting FreeRADIUS ($RAD_CMD) with threaded foreground logging; RadSec TLS requires worker threads..."
    exec "$RAD_CMD" -f -l stdout -xx
else
    echo "Starting FreeRADIUS ($RAD_CMD) in normal threaded foreground mode..."
    exec "$RAD_CMD" -f -l stdout
fi
