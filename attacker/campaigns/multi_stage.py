#!/usr/bin/env python3
"""Multi-stage attack — orchestrates all campaigns in sequence."""

import sys, os, time
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))

from core import cli, config as cfg
from core.logging import AttackerLog
from core.randomizer import phase_delay

from campaigns.recon import run as run_recon
from campaigns.ssh_discovery import run as run_ssh_discovery
from campaigns.ftp_collection import run as run_ftp_collection
from campaigns.http_recon import run as run_http_recon

PHASES = {
    'recon': run_recon,
    'ssh': run_ssh_discovery,
    'ftp': run_ftp_collection,
    'http': run_http_recon,
}


def run(target, ssh_port, ftp_port, http_port, config, log, verbose=False):
    order = config.get('order', ['recon', 'ssh', 'ftp', 'http'])

    for phase in order:
        if phase not in PHASES:
            if verbose:
                print(f"[!] Unknown phase '{phase}', skipping")
            continue

        if verbose:
            print(f"\n{'='*50}")
            print(f"[*] Stage: {phase.upper()}")
            print(f"{'='*50}")

        if phase == 'recon':
            run_recon(target, config, AttackerLog(f'multi_recon', verbose=verbose), verbose=verbose)
        elif phase == 'ssh':
            run_ssh_discovery(target, ssh_port, config, AttackerLog(f'multi_ssh', verbose=verbose), verbose=verbose)
        elif phase == 'ftp':
            run_ftp_collection(target, ftp_port, config, AttackerLog(f'multi_ftp', verbose=verbose), verbose=verbose)
        elif phase == 'http':
            run_http_recon(target, http_port, config, AttackerLog(f'multi_http', verbose=verbose), verbose=verbose)

        if phase != order[-1]:
            pause = phase_delay(3.0, 8.0)
            if verbose:
                print(f"[*] Inter-stage pause: {pause:.1f}s")
            time.sleep(pause)

    if verbose:
        print(f"\n[+] Multi-stage attack complete")


def main():
    ns = cli.parse_args("Multi-stage attack — all campaigns in sequence")
    c = cfg.load('full_attack')
    log = AttackerLog('multi_stage', verbose=ns.verbose)
    if ns.verbose:
        print(f"[*] Target: {ns.target}")
        print(f"[*] SSH: {ns.target}:{ns.ssh_port}")
        print(f"[*] FTP: {ns.target}:{ns.ftp_port}")
        print(f"[*] HTTP: {ns.target}:{ns.http_port}")
    run(ns.target, ns.ssh_port, ns.ftp_port, ns.http_port, c, log, verbose=ns.verbose)


if __name__ == '__main__':
    main()
