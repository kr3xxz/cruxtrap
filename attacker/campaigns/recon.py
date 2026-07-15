#!/usr/bin/env python3
"""Reconnaissance — banner grabs, port probes, service discovery."""

import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))

from core import cli, config as cfg
from core.client import banner_grab, tcp_connect
from core.logging import AttackerLog
from core.randomizer import port_scan_ports, delay


def run(target, config, log, verbose=False):
    if verbose:
        print(f"[*] Phase 1: TCP probes on {target}")
    ports = port_scan_ports()
    open_ports = []
    for port in ports:
        result = tcp_connect(target, port, config.get('timeout', 3))
        log.write(f"tcp_probe port={port} open={result}")
        if verbose:
            print(f"    Port {port}: {'OPEN' if result else 'CLOSED'}")
        if result:
            open_ports.append(port)

    if verbose:
        print(f"[*] Phase 2: Banner grab on {len(open_ports)} open ports")
    for port in open_ports:
        b = banner_grab(target, port, config.get('timeout', 5))
        log.write(f"banner port={port} banner={b[:100] if b else ''}")
        if verbose:
            print(f"    Port {port}: {b[:80] if b else 'no banner'}")

    if verbose:
        print("[+] Reconnaissance complete")


def main():
    ns = cli.parse_args("Reconnaissance — banner grabs, port probes, service discovery")
    c = cfg.load('recon')
    log = AttackerLog('recon', verbose=ns.verbose)
    if ns.verbose:
        print(f"[*] Target: {ns.target}")
    run(ns.target, c, log, verbose=ns.verbose)


if __name__ == '__main__':
    main()
