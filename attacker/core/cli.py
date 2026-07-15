"""CLI argument parser for all campaigns."""

import argparse


def build_parser(description: str) -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=description)
    parser.add_argument("--target", required=True, help="Target IP or hostname")
    parser.add_argument("--ssh-port", type=int, default=2222, help="SSH port (default: 2222)")
    parser.add_argument("--ftp-port", type=int, default=2121, help="FTP port (default: 2121)")
    parser.add_argument("--http-port", type=int, default=8080, help="HTTP port (default: 8080)")
    parser.add_argument("--speed", choices=["fast", "medium", "slow"], default="medium", help="Attack speed profile")
    parser.add_argument("--delay", type=float, default=None, help="Override delay between commands (seconds)")
    parser.add_argument("--seed", type=int, default=None, help="RNG seed for reproducibility")
    parser.add_argument("--repeat", type=int, default=1, help="Number of times to repeat the campaign")
    parser.add_argument("--verbose", "-v", action="store_true", help="Verbose output")
    return parser


def parse_args(description: str) -> argparse.Namespace:
    parser = build_parser(description)
    return parser.parse_args()
