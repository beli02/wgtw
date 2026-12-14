#!/usr/bin/env python3
"""Bounded synthetic file service, bound only to the dedicated WireGuard IP."""
import argparse
import ipaddress
import socketserver

DATA = bytes((i*17+11)&255 for i in range(65536))


class Handler(socketserver.StreamRequestHandler):
    def handle(self):
        self.connection.settimeout(10)
        try:
            first=self.rfile.readline(4097)
            if len(first)>4096 or first.strip() not in (b'GET /blob HTTP/1.1',b'GET /blob HTTP/1.0'):return
            total=len(first)
            for _ in range(20):
                line=self.rfile.readline(4097);total+=len(line)
                if total>8192:return
                if line in (b'\r\n',b'\n'):
                    header=b'HTTP/1.1 200 OK\r\nContent-Length: 65536\r\nConnection: close\r\nContent-Type: application/octet-stream\r\n\r\n'
                    self.connection.sendall(header+DATA);return
                if not line:return
        except (OSError,TimeoutError):return


if __name__=='__main__':
    parser=argparse.ArgumentParser();parser.add_argument('--address',required=True);args=parser.parse_args()
    address=ipaddress.IPv4Address(args.address)
    if not address.is_private:raise SystemExit(1)
    socketserver.TCPServer.allow_reuse_address=True
    with socketserver.TCPServer((str(address),7081),Handler) as server:server.serve_forever()
