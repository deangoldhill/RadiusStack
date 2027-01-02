/* SPDX-License-Identifier: GPL-2.0-or-later */
/* FreeRADIUS 3.2 module: bind each RadSec request to its actual TLS socket.
 * Build against the SDK shipped by the same FreeRADIUS image as the listener.
 * No certificate or source is taken from a RADIUS attribute or a cache key. */
#include <freeradius/build.h>
#include <freeradius/radiusd.h>
#include <freeradius/modules.h>
#include <freeradius/tls.h>
#include <freeradius/listen.h>
#include <freeradius/xlat.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <arpa/inet.h>
#include <fcntl.h>
#include <limits.h>
#include <sys/stat.h>
#include <unistd.h>

#define RADSEC_PORT 2083
static bool lower_hex(char c)
{
    return (c >= 'a' && c <= 'f') || (c >= '0' && c <= '9');
}

/* Both the old NAS-leaf names and the new tenant-owned leaf names use this
 * shape; the numeric component is provenance only, NEVER authorization. */
static bool leaf_name(char const *cn)
{
    if (strncmp(cn, "nas-", 4) != 0) return false;
    char const *p = cn + 4;
    size_t digits = strspn(p, "0123456789");
    if (!digits || digits > 10 || p[digits] != '-') return false;
    p += digits + 1;
    if (strlen(p) != 32) return false;
    for (; *p; ++p) if (!lower_hex(*p)) return false;
    return true;
}

static bool certificate_matches(X509 *peer, char const *tenant, char const *stem)
{
    char path[128];
    int n = snprintf(path, sizeof(path), "/certs_radsec/tenant-%s/clients/%s.pem", tenant, stem);
    if (n < 0 || (size_t)n >= sizeof(path)) return false;
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) return false;
    struct stat info;
    if (fstat(fd, &info) != 0 || !S_ISREG(info.st_mode) || info.st_size > 65536) {
        close(fd);
        return false;
    }
    FILE *file = fdopen(fd, "r");
    if (!file) { close(fd); return false; }
    X509 *issued = PEM_read_X509(file, NULL, NULL, NULL);
    fclose(file);
    if (!issued) return false;
    unsigned char a[EVP_MAX_MD_SIZE], b[EVP_MAX_MD_SIZE];
    unsigned int alen = 0, blen = 0;
    bool matches = X509_digest(peer, EVP_sha256(), a, &alen) == 1 &&
                   X509_digest(issued, EVP_sha256(), b, &blen) == 1 &&
                   alen == 32 && blen == 32 && CRYPTO_memcmp(a, b, alen) == 0;
    X509_free(issued);
    return matches;
}

static rlm_rcode_t peer_policy(UNUSED void *instance, REQUEST *request)
{
    rad_listen_t *listener = request->listener;
    if (!listener || !request->packet) return RLM_MODULE_NOOP;
    listen_socket_t *socket = listener->data;
    bool radsec_socket = listener->tls && socket && socket->my_port == RADSEC_PORT;
    if (!radsec_socket && request->packet->dst_port != RADSEC_PORT) return RLM_MODULE_NOOP;
    if (!radsec_socket || request->packet->dst_port != RADSEC_PORT || !listener->parent || !request->client) return RLM_MODULE_REJECT;
    // FreeRADIUS 3.2 holds this mutex for the synthetic New-TLS-Connection
    // dispatch only. For real authorize/preacct requests take it ourselves.
    bool connecting = request->packet->code == PW_CODE_STATUS_SERVER;
    if (!connecting) pthread_mutex_lock(&socket->mutex);
    SSL *ssl = socket->ssn ? socket->ssn->ssl : NULL;
    struct sockaddr_in addr = {0};
    socklen_t len = sizeof(addr);
    X509 *peer = NULL;
    if (ssl && SSL_is_init_finished(ssl) && !SSL_session_reused(ssl) &&
        SSL_get_verify_result(ssl) == X509_V_OK && (!connecting || socket->state == LISTEN_TLS_CHECKING) &&
        getpeername(listener->fd, (struct sockaddr *)&addr, &len) == 0 && addr.sin_family == AF_INET &&
        (ntohl(addr.sin_addr.s_addr) >> 24) != 127 && // reserved for internal UDP source stamping
        request->packet->src_ipaddr.af == AF_INET && addr.sin_addr.s_addr == request->packet->src_ipaddr.ipaddr.ip4addr.s_addr &&
        ntohs(addr.sin_port) == request->packet->src_port && request->client->ipaddr.af == AF_INET &&
        request->client->ipaddr.prefix == 32 && addr.sin_addr.s_addr == request->client->ipaddr.ipaddr.ip4addr.s_addr) {
        peer = SSL_get1_peer_certificate(ssl);
    }
    if (!connecting) pthread_mutex_unlock(&socket->mutex);
    if (!peer) return RLM_MODULE_REJECT;

    rlm_rcode_t result = RLM_MODULE_REJECT;
    char source[INET_ADDRSTRLEN], cn[128], serial[65], tenant[16], query[1600];
    X509_NAME *name = X509_get_subject_name(peer);
    BIGNUM *serial_bn = ASN1_INTEGER_to_BN(X509_get0_serialNumber(peer), NULL);
    char *hex = serial_bn && !BN_is_negative(serial_bn) ? BN_bn2hex(serial_bn) : NULL;
    if (!hex || strlen(hex) > 64 || !inet_ntop(AF_INET, &addr.sin_addr, source, sizeof(source))) goto done;
    int cn_len = X509_NAME_get_text_by_NID(name, NID_commonName, cn, sizeof(cn));
    if (cn_len <= 0 || cn_len >= (int)sizeof(cn) - 1 || (size_t)cn_len != strlen(cn) || !leaf_name(cn)) goto done;
    size_t i;
    for (i = 0; hex[i]; ++i) {
        serial[i] = hex[i] >= 'A' && hex[i] <= 'F' ? hex[i] + 'a' - 'A' : hex[i];
        if (!lower_hex(serial[i])) goto done;
    }
    serial[i] = '\0';
    // Only canonical numeric / hex strings and inet_ntop output reach SQL.
    // Duplicate source addresses are ambiguous even if one row is disabled.
    int count = snprintf(query, sizeof(query), "%%{sql:SELECT IF(COUNT(*)=1,MAX(n.tenant_id),NULL) "
        "FROM radsec_credential_sets s JOIN radsec_credential_set_nas a ON a.credential_set_id=s.id "
        "JOIN nas n ON n.id=a.nas_id AND n.tenant_id=s.tenant_id "
        "JOIN tenant_settings t ON t.tenant_id=n.tenant_id AND t.setting_key='radsec_enabled' AND t.setting_value IN ('true','1') "
        "WHERE n.nasname='%s' AND n.radsec_enabled=1 AND s.serial='%s' AND s.common_name='%s' AND s.revoked_at IS NULL "
        "AND NOT EXISTS (SELECT 1 FROM radsec_clients c WHERE c.tenant_id=s.tenant_id AND c.serial=s.serial AND c.revoked_at IS NOT NULL) "
        "AND NOT EXISTS (SELECT 1 FROM nas other_nas WHERE other_nas.nasname=n.nasname AND other_nas.id<>n.id)}", source, serial, cn);
    if (count < 0 || (size_t)count >= sizeof(query)) goto done;
    ssize_t written = radius_xlat(tenant, sizeof(tenant), request, query, NULL, NULL);
    if (written < 1 || written > 10 || strlen(tenant) != (size_t)written || tenant[0] == '0' ||
        strspn(tenant, "0123456789") != (size_t)written || !certificate_matches(peer, tenant, cn + 4)) goto done;
    if (request->packet->code == PW_CODE_ACCESS_REQUEST) {
        /* Only the control list is trusted. Never stamp the incoming packet,
         * outgoing reply, or resumable state with this per-request proof. */
        DICT_ATTR const *da = dict_attrbyname("RadiusStack-RadSec-Verified-Tenant");
        if (!da) goto done;
        VALUE_PAIR *vp = fr_pair_afrom_da(request, da);
        if (!vp) goto done;
        if (fr_pair_value_from_str(vp, tenant, (size_t)written) < 0) {
            talloc_free(vp);
            goto done;
        }
        fr_pair_replace(&request->config, vp);
    }
    result = RLM_MODULE_OK;
done:
    OPENSSL_free(hex);
    BN_free(serial_bn);
    X509_free(peer);
    return result;
}

extern module_t rlm_radiusstack_radsec;
module_t rlm_radiusstack_radsec = {
    .magic = RLM_MODULE_INIT,
    .name = "radiusstack_radsec",
    .methods = {
        [MOD_AUTHORIZE] = peer_policy,
        [MOD_PREACCT] = peer_policy,
    },
};
