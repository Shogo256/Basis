# SPDX-License-Identifier: AGPL-3.0-only
"""What ships depends on nothing from outside: the basis crate and the
PKCS#11 module take no crate from a registry or a git repository, only
Rust's standard library and each other, so a compromised package upstream
has no way in. Read from their Cargo.lock files and manifests, which cargo
keeps exact. The layer-3 checker depends on ρ alone, and ρ, which compiles
the kernels, on nothing (checked when its checkout is beside this one).
(The rustls adapter depends on rustls and ring by its nature; it is not
part of what ships.)"""

import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
SHIPPED = {"host": {"basis"}, "pkcs11": {"basis", "basis-pkcs11"}}
# Not shipped, but what checks it and what compiles its kernels.
TOOLS = {ROOT / "check": {"basis-check", "rho-lang"}, ROOT.parent / "ρ_Lang": {"rho-lang"}}


def packages(lock):
    """(name, source or None) for every package in a Cargo.lock."""
    out = []
    for block in lock.split("[[package]]")[1:]:
        name = re.search(r'^name = "([^"]+)"', block, re.M).group(1)
        source = re.search(r'^source = "([^"]+)"', block, re.M)
        out.append((name, source.group(1) if source else None))
    return out


class NoOutsideDependencies(unittest.TestCase):
    def test_the_lock_files_hold_our_own_packages_alone(self):
        for crate, allowed in SHIPPED.items():
            with self.subTest(crate):
                found = packages((ROOT / crate / "Cargo.lock").read_text())
                self.assertEqual({n for n, _ in found}, allowed, crate)
                self.assertEqual([n for n, s in found if s], [], f"{crate}: packages from outside")

    def test_the_checker_and_the_compiler_take_nothing_from_outside(self):
        for path, allowed in TOOLS.items():
            lock = path / "Cargo.lock"
            if not lock.exists():
                continue
            with self.subTest(path.name):
                found = packages(lock.read_text())
                self.assertEqual({n for n, _ in found}, allowed, path.name)
                self.assertEqual([n for n, s in found if s], [], f"{path.name}: packages from outside")

    def test_the_manifests_name_no_crate_from_outside(self):
        for crate in SHIPPED:
            with self.subTest(crate):
                text = (ROOT / crate / "Cargo.toml").read_text()
                for section in re.findall(r"^\[((?:[a-z-]+\.)?(?:dev-|build-)?dependencies)\]\n(.*?)(?=^\[|\Z)", text, re.M | re.S):
                    for line in section[1].splitlines():
                        line = line.split("#")[0].strip()
                        if line:
                            self.assertIn("path =", line, f"{crate} [{section[0]}]: {line}")


if __name__ == "__main__":
    unittest.main()
