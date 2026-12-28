"""Private updater stream: retain only names needed for legacy state conversion."""
import json
import sys

NAMES = {'SERVER_NAME', 'RADSEC_SERVER_DNS', 'EAP_TLS_SERVER_NAME'}
API = NAMES | {'HA_ENABLED', 'HA_ROLE', 'HA_API_TOKEN', 'EAP_TLS_LOCAL_KEY',
    'EAP_TLS_CA_ENCRYPTION_KEY', 'EAP_TLS_PREVIOUS_HA_TOKEN',
    'PUSHBULLET_ENCRYPTION_KEY', 'RADSEC_PASSPHRASE_ENCRYPTION_KEY'} | {
    'RADIUSSTACK_SAML_' + key for key in ('ENABLED', 'PORTAL_ORIGIN', 'IDP_ENTRY_POINT',
        'IDP_ISSUER', 'IDP_CERTS', 'SUBJECT_CLAIM', 'RECOVERY_USERNAME')}

try:
    mode, = sys.argv[1:]
    model = json.load(sys.stdin)
    if mode == 'old':
        api, radius = model
        def env(container, allow):
            pairs = [item.split('=', 1) for item in container['Config']['Env']]
            result = {}
            for name, value in pairs:
                if name in allow:
                    if name in result:
                        raise ValueError('duplicate environment key')
                    result[name] = value
            return result
        data = {'api': env(api, API), 'radius': env(radius, NAMES)}
    elif mode == 'target':
        services = model['services']
        env = services['radius']['environment']
        if services['api']['environment'].get('DB_HOST') != 'mariadb' or services['api']['environment'].get('DB_NAME') != 'radius':
            raise ValueError('unexpected API database target')
        data = {key: env[key] for key in NAMES if key in env and env[key] is not None}
        if set(data) & {'EAP_TLS_SERVER_NAME'} or any(
            key.startswith('RADIUSSTACK_SAML_') or key in {
                'PUSHBULLET_ENCRYPTION_KEY', 'EAP_TLS_SERVER_NAME', 'EAP_TLS_CA_ENCRYPTION_KEY',
                'EAP_TLS_PREVIOUS_HA_TOKEN', 'EAP_TLS_HA_ENABLED', 'EAP_TLS_TMP_DIR'}
            for svc in ('api', 'radius') for key in services[svc]['environment']
        ):
            raise ValueError('retired settings still explicitly injected')
    else:
        raise ValueError('invalid mode')
    json.dump(data, sys.stdout)
except (ValueError, KeyError, TypeError):
    sys.exit('Cannot capture deployment inputs. Check the API database target and remove retired keys from target site Compose overrides; keep a private copy of the old inputs.')
