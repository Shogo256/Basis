# SPDX-License-Identifier: AGPL-3.0-only
"""The PKCS#11 token as several processes share it (formal/tla/Token.tla),
checked by TLC: with the directory's lock and the master key's epoch
checked (Locked), every reachable state of two processes keeps the safety
properties; without them, as the module was first written, TLC finds each
one broken, so the properties are not vacuous and the model still has the
race in it. Likewise the link proposed between the module and a hardware
token (formal/tla/Link.tla): with sequence numbers, a reply record and the
boot count (Robust) every property holds; without, each breaks. Skipped without TLC ($TLC, else `tlc` on the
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
LINK_PROPERTIES = ["AtMostOnce", "CountedOnce", "NoStaleLogin"]


def tlc(config_text, spec="Token"):
    # TLC reads the model beside the spec, by name.
    with tempfile.TemporaryDirectory() as tmp:
        shutil.copy(TLA / f"{spec}.tla", tmp)
        (pathlib.Path(tmp) / "model.cfg").write_text(config_text)
        run = subprocess.run([TLC, "-workers", "4", "-deadlock", "-config", "model.cfg", "-metadir", "states", f"{spec}.tla"],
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


    def test_the_proposed_link_keeps_every_property(self):
        out = tlc((TLA / "Link_TRUE.cfg").read_text(), "Link")
        self.assertIn("No error has been found", out, out[-3000:])

    def test_without_its_records_the_link_breaks_each(self):
        base = (TLA / "Link_FALSE.cfg").read_text()
        for prop in LINK_PROPERTIES:
            with self.subTest(prop):
                cfg = "\n".join(f"INVARIANTS {prop}" if l.startswith("INVARIANTS") else l for l in base.splitlines())
                out = tlc(cfg, "Link")
                self.assertIn(f"Invariant {prop} is violated", out, out[-3000:])


if __name__ == "__main__":
    unittest.main()
