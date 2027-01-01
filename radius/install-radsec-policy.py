"""Attach the socket proof to the real RadSec virtual server, before routing."""
from pathlib import Path
import re

root = Path('/opt/etc/raddb')
site = root / 'sites-available/default'
text = site.read_text()
for section in ('authorize', 'preacct'):
    text, count = re.subn(rf'(?m)^(\s*{section}\s*\{{)[ \t]*$',
                          r'\1\n\tradiusstack_radsec', text)
    if count != 1:
        raise SystemExit(f'expected one default {section} section, found {count}')
existing = re.compile(r'(?m)^([ \t]*)Autz-Type New-TLS-Connection\s*\{[^{}]*\}')
section = '\tAutz-Type New-TLS-Connection {\n\t\tradiusstack_radsec\n\t}'
if 'Autz-Type New-TLS-Connection' in re.sub(r'(?m)^[ \t]*#[^\n]*', '', text):
    text, count = existing.subn(section, text)
    if count != 1:
        raise SystemExit('unrecognized default New-TLS-Connection policy')
else:
    text = text.replace('authorize {\n\tradiusstack_radsec',
                        'authorize {\n\tradiusstack_radsec\n' + section, 1)
    if section not in text:
        raise SystemExit('could not add default New-TLS-Connection policy')
site.write_text(text)
(root / 'mods-enabled/radiusstack_radsec').write_text('radiusstack_radsec {\n}\n')