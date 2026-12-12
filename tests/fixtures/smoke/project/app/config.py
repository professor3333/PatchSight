"""A configuration loader: the call the smoke check expects to find."""

import yaml


def load(path):
    with open(path) as stream:
        return yaml.full_load(stream)
