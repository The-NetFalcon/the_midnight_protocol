"""Loads the signature ruleset from a JSON file (bundled default, or a
custom path so investigators can extend the ruleset without touching code)."""

import json
import os
from typing import Optional

_DEFAULT_RULES_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "rules.json")


def load_rules(path: Optional[str] = None) -> dict:
    path = path or _DEFAULT_RULES_PATH
    with open(path, "r") as f:
        rules = json.load(f)

    for key in ("domain_blocklist", "ip_blocklist", "user_agent_blocklist", "payload_signatures"):
        rules.setdefault(key, [])

    return rules
