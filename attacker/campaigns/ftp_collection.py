#!/usr/bin/env python3
"""FTP collection — anonymous auth attempts, file listing, file retrieval."""

import sys, os, time
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))

from core import cli, config as cfg
from core.client import FTPClient
from core.logging import AttackerLog
from core.randomizer import username, password, ftp_operations, delay


def run(target, port, config, log, verbose=False):
    ftp_cfg = config.get('ftp', {})
    min_ops = ftp_cfg.get('min_operations', 4)
    max_ops = ftp_cfg.get('max_operations', 8)

    if verbose:
        print(f"[*] Phase 1: FTP auth on {target}:{port}")

    client = FTPClient(target, port, config.get('timeout', 10))
    ok, msg = client.connect()
    if not ok:
        if verbose:
            print(f"[!] FTP connection failed: {msg}")
        return
    log.write(f"ftp_connect banner={msg}")

    # Try random creds then anonymous
    user = username()
    pwd = password()
    ok, msg = client.login(user, pwd)
    log.write(f"ftp_auth username={user} password={pwd} success={ok}")
    if verbose:
        print(f"    {user}:{pwd} -> {'SUCCESS' if ok else 'FAILED'}")
    if not ok:
        ok, msg = client.login('anonymous', 'anonymous@')
        log.write(f"ftp_auth username=anonymous password=anonymous@ success={ok}")
        if verbose:
            print(f"    anonymous:anonymous@ -> {'SUCCESS' if ok else 'FAILED'}")
        if not ok:
            if verbose:
                print("[!] All FTP auth attempts failed.")
            client.close()
            return
        user, pwd = 'anonymous', 'anonymous@'

    # Phase 2: FTP operations
    if verbose:
        print(f"[*] Phase 2: FTP operations on {target}")
    ops_map = {
        'LIST': lambda: client.list(),
        'PWD': lambda: client.pwd(),
        'CWD /': lambda: client.cwd('/'),
        'CWD /tmp': lambda: client.cwd('/tmp'),
        'CWD /var': lambda: client.cwd('/var/www'),
    }
    op_list = ftp_operations(min_ops, max_ops)
    for i, op in enumerate(op_list):
        time.sleep(delay(0.5, 2.0))
        if op in ops_map:
            ok, result = ops_map[op]()
            result_str = str(result[:80]) if isinstance(result, list) else str(result)
        else:
            result_str = f"(simulated: {op})"
            ok = True
        log.write(f"ftp_operation op={op} success={ok}")
        if verbose:
            print(f"    [{i+1}/{len(op_list)}] {op} -> {result_str[:80]}")

    client.close()
    if verbose:
        print("[+] FTP collection complete")


def main():
    ns = cli.parse_args("FTP collection — file harvesting from exposed FTP servers")
    c = cfg.load('ftp_collection')
    log = AttackerLog('ftp_collection', verbose=ns.verbose)
    if ns.verbose:
        print(f"[*] Target: {ns.target}:{ns.ftp_port}")
    run(ns.target, ns.ftp_port, c, log, verbose=ns.verbose)


if __name__ == '__main__':
    main()
