# SPDX-License-Identifier: AGPL-3.0-only
"""Reading NIST's ACVP vectors (third_party/acvp)."""

import json
import pathlib

VECTORS = pathlib.Path(__file__).resolve().parent.parent / "third_party" / "acvp"


def groups(name):
    return json.loads((VECTORS / f"{name}.json").read_text())["testGroups"]


def h(s):
    return bytes.fromhex(s)
