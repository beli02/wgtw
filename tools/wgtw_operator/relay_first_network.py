#!/usr/bin/env python3
"""Root-owned, fixed firewall/NAT lifecycle, separate from transport."""
import json
import os
from pathlib import Path
import subprocess
import sys

from internet_exit import exit_rules

TAG = 'wgtw-relay-first'
TABLE = 'wgtw_exit'


def nft(*args, rules=None):
    return subprocess.check_output(['/usr/sbin/nft', *args], input=rules, text=True)


def owned_rules():
    result = json.loads(nft('-j', 'list', 'chain', 'inet', 'wgtw_filter', 'input'))
    return [entry['rule']['handle'] for entry in result['nftables']
            if entry.get('rule', {}).get('comment') == TAG]


def main():
    if os.geteuid() != 0 or sys.argv[1:] not in [['start'], ['stop']]:
        raise ValueError('root start/stop required')
    handles = owned_rules()
    tables = json.loads(nft('-j', 'list', 'tables'))['nftables']
    exists = any(x.get('table', {}).get('family') == 'ip' and
                 x.get('table', {}).get('name') == TABLE for x in tables)
    if sys.argv[1] == 'stop':
        rules = ''.join(f'delete rule inet wgtw_filter input handle {h}\n' for h in handles)
        if exists:
            rules += f'delete table ip {TABLE}\n'
    else:
        if handles or exists:
            raise ValueError('firewall state already exists')
        p = json.loads(Path('/opt/wgtw/control/profile.json').read_text())
        rules = exit_rules(p['network']['client_ip']).replace('wgtw_exit', TABLE)
        rules += ('insert rule inet wgtw_filter input meta nfproto ipv4 '
                  f'udp dport 56671-56730 counter accept comment "{TAG}"\n')
    if rules:
        nft('--check', '-f', '-', rules=rules)
        nft('-f', '-', rules=rules)


if __name__ == '__main__':
    main()
