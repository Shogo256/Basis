# SPDX-License-Identifier: AGPL-3.0-only
"""The PKCS#11 token as several processes share it (formal/tla/Token.tla),
checked by TLC: with the directory's lock and the master key's epoch
checked (Locked), every reachable state of two processes keeps the four
safety properties; without them, as the module was first written, TLC
finds each one broken, so the properties are not vacuous and the model
still has the race in it. Skipped without TLC ($TLC, else `tlc` on the
path; the dev shell leaves tlaplus out, `nix shell nixpkgs#tlaplus` has it).
"""

import os
import pathlib
import shutil
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
TLA = ROOT / "formal" / "tla"
TLC = os.environ.get("TLC") or shutil.which("tlc")
PROPERTIES = ["PinsAsLastSet", "WrapsOpenCurrentKey", "SealedUnderCurrentKey", "NoStaleUse", "FailsCounted"]


def tlc(config_text):
    # TLC reads the model beside the spec, by name.
    with tempfile.TemporaryDirectory() as tmp:
        shutil.copy(TLA / "Token.tla", tmp)
        (pathlib.Path(tmp) / "model.cfg").write_text(config_text)
        run = subprocess.run([TLC, "-workers", "4", "-deadlock", "-config", "model.cfg", "-metadir", "states", "Token.tla"],
                             capture_output=True, text=True, cwd=tmp, timeout=1800)
        return run.stdout + run.stderr


@unittest.skipUnless(TLC, "needs TLC")
class TokenModel(unittest.TestCase):
    def test_the_locked_token_keeps_every_property(self):
        out = tlc((TLA / "Token_TRUE.cfg").read_text())
        self.assertIn("No error has been found", out, out[-3000:])

    def test_without_the_lock_each_property_breaks(self):
        base = (TLA / "Token_FALSE.cfg").read_text()
        for prop in PROPERTIES:
            with self.subTest(prop):
                cfg = "\n".join(f"INVARIANTS TypeOK {prop}" if l.startswith("INVARIANTS") else l for l in base.splitlines())
                out = tlc(cfg)
                self.assertIn(f"Invariant {prop} is violated", out, out[-3000:])


if __name__ == "__main__":
    unittest.main()
