"""IPv4 egress for the single authenticated test peer."""
import ipaddress
import json
from pathlib import Path
import subprocess
import re


def exit_rules(peer):
    peer=ipaddress.IPv4Address(peer)
    if Path('/proc/sys/net/ipv4/ip_forward').read_text().strip()!='1':
        raise ValueError('IPv4_forwarding_not_enabled')
    routes=json.loads(subprocess.check_output(['/usr/sbin/ip','-j','-4','route','get','1.1.1.1']))
    dev=routes[0].get('dev','')
    if not re.fullmatch(r'eth[0-9]+',dev) or not routes[0].get('gateway'):
        raise ValueError('unexpected_VPS_egress')
    return f'''create table ip wgtw_exit
add chain ip wgtw_exit restrict {{ type filter hook forward priority -10; policy accept; }}
add rule ip wgtw_exit restrict iifname "wgtw" ip daddr {{ 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 198.18.0.0/15, 224.0.0.0/3 }} drop
add rule ip wgtw_exit restrict iifname "wgtw" oifname "{dev}" ip saddr {peer} accept
add rule ip wgtw_exit restrict iifname "wgtw" drop
add rule ip wgtw_exit restrict iifname "{dev}" oifname "wgtw" ip daddr {peer} ct state established,related accept
add rule ip wgtw_exit restrict oifname "wgtw" drop
add chain ip wgtw_exit natout {{ type nat hook postrouting priority 90; policy accept; }}
add rule ip wgtw_exit natout iifname "wgtw" oifname "{dev}" ip saddr {peer} counter masquerade
'''
