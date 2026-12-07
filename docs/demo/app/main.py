"""The README's example project: scanned by PatchSight, never run."""

import requests
import yaml


def load_settings(path):
    with open(path) as f:
        return yaml.full_load(f)


def fetch(url):
    return requests.get(url, timeout=10)
