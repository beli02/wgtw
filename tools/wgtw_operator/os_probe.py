#!/usr/bin/env python3
"""Verify only the explicitly selected OS /32 route; never use a fallback path."""
import argparse
import hashlib
import http.client
import ipaddress
import re
import socket
import subprocess

from common import read_json


def main():
    parser=argparse.ArgumentParser();parser.add_argument('--profile',required=True);parser.add_argument('--interface',required=True)
    parser.add_argument('--expected-exit')
    args=parser.parse_args()
    if not re.fullmatch('utun[0-9]+',args.interface):raise ValueError('invalid_interface')
    profile=read_json(args.profile);peer=profile['peer_ip']
    route=subprocess.run(['/sbin/route','-n','get',peer],capture_output=True,text=True,check=True).stdout
    if 'interface: '+args.interface not in route:raise ValueError('owned_tunnel_route_required')
    ping=subprocess.run(['/sbin/ping','-n','-c','3','-W','3000',peer],capture_output=True,text=True,timeout=15)
    counts=re.search(r'(\d+) packets transmitted, (\d+) packets received, ([0-9.]+)% packet loss',ping.stdout)
    if ping.returncode or not counts or (int(counts.group(1)),int(counts.group(2)))!=(3,3) or float(counts.group(3))!=0:
        raise ValueError('OS_tunnel_ping_failed')
    timing=re.search(r'([0-9.]+/[0-9.]+/[0-9.]+/[0-9.]+) ms',ping.stdout)
    print('wireguard_os_ping_pass packets=3 loss_percent='+counts.group(3)+(' rtt_min_avg_max_stddev_ms='+timing.group(1) if timing else ''),flush=True)
    connection=http.client.HTTPConnection(peer,int(profile['probe_port']),timeout=20)
    try:
        connection.request('GET','/blob');response=connection.getresponse();data=response.read(65537)
        expected=bytes((i*17+11)&255 for i in range(65536))
        if response.status!=200 or len(data)!=len(expected) or hashlib.sha256(data).digest()!=hashlib.sha256(expected).digest():raise ValueError('OS_tunnel_transfer_failed')
        print('wireguard_os_file_pass bytes=65536 sha256='+hashlib.sha256(data).hexdigest(),flush=True)
    finally:connection.close()
    if args.expected_exit:
        expected=ipaddress.IPv4Address(args.expected_exit)
        host='api.ipify.org'
        target=socket.getaddrinfo(host,443,socket.AF_INET,socket.SOCK_STREAM)[0][4][0]
        route=subprocess.check_output(['/sbin/route','-n','get',target],text=True,timeout=3)
        if not re.search(r'^\s*interface:\s*'+re.escape(args.interface)+r'\s*$',route,re.M):
            raise ValueError('public_probe_not_routed_through_tunnel')
        result=subprocess.check_output(['/usr/bin/curl','-q','-4','--noproxy','*','--max-time','20','--max-filesize','64','--fail','--silent',
                                        '--resolve',f'{host}:443:{target}',f'https://{host}/'],text=True,timeout=22)
        if ipaddress.IPv4Address(result.strip())!=expected:
            raise ValueError('public_IP_does_not_match_VPS')
        print('Public IPv4 exit verified: VPS IP matches.',flush=True)


if __name__=='__main__':
    try:main()
    except Exception as error:
        print('OS_probe_failed: '+(str(error) if isinstance(error,ValueError) else type(error).__name__),flush=True)
        raise SystemExit(1)
