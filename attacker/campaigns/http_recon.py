#!/usr/bin/env python3
"""HTTP reconnaissance — path discovery, user-agent rotation, form probing."""

import sys, os, time
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))

from core import cli, config as cfg
from core.client import HTTPClient
from core.logging import AttackerLog
from core.randomizer import http_paths, user_agent, delay


def run(target, port, config, log, verbose=False):
    http_cfg = config.get('http', {})
    min_paths = http_cfg.get('min_paths', 8)
    max_paths = http_cfg.get('max_paths', 25)

    client = HTTPClient(config.get('timeout', 10))

    if verbose:
        print(f"[*] Phase 1: Root probe with varied UAs on {target}:{port}")

    for _ in range(3):
        ua = user_agent()
        status, size, headers = client.get(f"http://{target}:{port}/", ua)
        log.write(f"http_root user_agent={ua[:40]} status={status}")
        if verbose:
            server = headers.get('Server', 'unknown') if headers else 'unknown'
            print(f"    UA: {ua[:40]}... -> HTTP {status} (Server: {server})")
        time.sleep(delay(0.3, 1.0))

    if verbose:
        print(f"[*] Phase 2: Path discovery ({min_paths}-{max_paths} paths)")

    ua = user_agent()
    paths = http_paths(min_paths, max_paths)
    for i, path in enumerate(paths):
        time.sleep(delay(0.3, 1.5))
        status, size, headers = client.get(f"http://{target}:{port}{path}", ua)
        log.write(f"http_path path={path} status={status} size={size}")
        if verbose:
            print(f"    [{i+1}/{len(paths)}] {path} -> HTTP {status} ({size}b)")

    if verbose:
        print("[+] HTTP reconnaissance complete")


def main():
    ns = cli.parse_args("HTTP recon — path discovery, UA rotation, form probing")
    c = cfg.load('http_recon')
    log = AttackerLog('http_recon', verbose=ns.verbose)
    if ns.verbose:
        print(f"[*] Target: {ns.target}:{ns.http_port}")
    run(ns.target, ns.http_port, c, log, verbose=ns.verbose)


if __name__ == '__main__':
    main()
