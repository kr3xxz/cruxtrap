"""Configuration loader — YAML + CLI override merge.
No CruxTrap knowledge. Pure config for attacker behaviour."""

import os
import yaml


_CONFIG_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "configs")

_DEFAULT_CONFIG_PATH = os.path.join(_CONFIG_DIR, "default.yaml")


def load(campaign_name: str | None = None, overrides: dict | None = None) -> dict:
    cfg = _load_file(_DEFAULT_CONFIG_PATH)

    if campaign_name:
        campaign_cfg_path = os.path.join(_CONFIG_DIR, f"{campaign_name}.yaml")
        if os.path.exists(campaign_cfg_path):
            campaign_cfg = _load_file(campaign_cfg_path)
            _deep_merge(cfg, campaign_cfg)

    if overrides:
        _deep_merge(cfg, overrides)

    return cfg


def _load_file(path: str) -> dict:
    with open(path) as f:
        return yaml.safe_load(f) or {}


def _deep_merge(base: dict, overlay: dict) -> None:
    for key, value in overlay.items():
        if key in base and isinstance(base[key], dict) and isinstance(value, dict):
            _deep_merge(base[key], value)
        else:
            base[key] = value
