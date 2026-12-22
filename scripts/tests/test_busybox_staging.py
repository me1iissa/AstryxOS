#!/usr/bin/env python3
"""
Host-side tests for the applet links of the busybox staging: which names
scripts/install-busybox-cli.sh links, and that the scripts which stage a real
program under such a name replace the link.  On the build host the link names the
host's own /bin/busybox, so writing through it fails or damages the host.
Standard library and bash; downloads and compilers are replaced by stubs, no
network, no image is written.

    python3 -m unittest discover -s scripts/tests -v
"""
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
APPLETS = "bin/sh bin/ls bin/tar sbin/init usr/bin/ssl_client usr/bin/vi"
BUSYBOX = "#!/bin/sh\nfor a in %s; do echo $a; done\n" % APPLETS


class Staging(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp(prefix="busybox-staging-test-"))
        self.addCleanup(shutil.rmtree, self.root)
        self.disk = self.root / "build/disk"
        self.env = {k: v for k, v in os.environ.items() if not k.startswith("ASTRYXOS_")}
        self.env.update(HOME=str(self.root / "home"), PATH=f"{self.root}/stubs:{os.environ['PATH']}")
        self.ff = self.root / "home/.cache/astryxos-firefox-musl"
        self.tls = self.root / "home/.cache/astryxos-tls/rootfs"
        self.file("scripts/upstream-fetch.py", "")
        shutil.copy(REPO / "scripts/musl-closure.sh", self.root / "scripts")    # sourced
        self.file(self.ff / "apk-tools/sbin/apk.static", "")
        self.file(self.ff / "rootfs/etc/apk/keys/k", "")

    def file(self, path, text):
        path = self.root / path
        path.parent.mkdir(parents=True, exist_ok=True)
        path.unlink(missing_ok=True)     # it may be a link to the host's busybox
        path.write_text(text)
        path.chmod(0o755)
        return path

    def run_script(self, name, *args, **env):
        shutil.copy(REPO / "scripts" / name, self.root / "scripts" / name)
        r = subprocess.run(["bash", str(self.root / "scripts" / name), *args], text=True,
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env={**self.env, **env})
        self.assertEqual(r.returncode, 0, r.stdout)

    def plant_link(self, name, target):
        """An applet link whose target stands in for the host's /bin/busybox."""
        link = self.disk / name
        link.parent.mkdir(parents=True, exist_ok=True)
        link.unlink(missing_ok=True)
        link.symlink_to(target)

    def each_target(self):
        host = self.file("host-busybox", "host")
        yield "present", host
        self.assertEqual(host.read_text(), "host", "the staging wrote to the host's busybox")
        yield "absent", self.root / "no-busybox"
        self.assertFalse((self.root / "no-busybox").exists())

    def assert_staged(self, name, text):
        path = self.disk / name
        self.assertFalse(path.is_symlink(), name)
        self.assertEqual(path.read_text(), text)

    def test_init_is_linked_only_on_request(self):
        self.file(self.ff / "rootfs/bin/busybox.static", BUSYBOX)
        self.file("stubs/file", "#!/bin/sh\necho statically linked\n")
        self.file(self.disk / "usr/bin/vi", "another package's")
        init = self.disk / "sbin/init"

        self.run_script("install-busybox-cli.sh")
        for name in ("bin/sh", "bin/ls"):
            self.assertEqual(os.readlink(self.disk / name), "/bin/busybox")
        self.assert_staged("usr/bin/vi", "another package's")
        self.assertFalse(init.is_symlink())

        self.run_script("install-busybox-cli.sh", ASTRYXOS_BUSYBOX_INIT="1")
        self.assertEqual(os.readlink(init), "/bin/busybox")
        self.run_script("install-busybox-cli.sh")
        self.assertFalse(init.is_symlink(), "left over from the earlier run")
        # An init that is not ours stays.
        self.file(init, "real init")
        self.run_script("install-busybox-cli.sh")
        self.assert_staged("sbin/init", "real init")

    def test_tar_replaces_the_applet_link(self):
        self.file(self.disk / "bin/busybox", BUSYBOX)
        for name in ("etc/apk/keys/k", "usr/bin/curl", "usr/bin/jq", "bin/tar"):
            self.file(self.tls / name, name)
        for case, target in self.each_target():
            with self.subTest(target=case):
                self.plant_link("bin/tar", target)
                self.plant_link("usr/bin/tar", target)
                self.run_script("install-pivot-e.sh")
                self.assert_staged("bin/tar", "bin/tar")
                self.assert_staged("usr/bin/tar", "bin/tar")

    def test_ssl_client_replaces_the_applet_link(self):
        self.file(self.tls / "usr/bin/ssl_client", "ssl_client")
        for case, target in self.each_target():
            with self.subTest(target=case):
                self.plant_link("usr/bin/ssl_client", target)
                self.run_script("install-tls-stack.sh")
                self.assert_staged("usr/bin/ssl_client", "ssl_client")

    def test_busybox_build_replaces_the_applet_links(self):
        source = self.root / "BusyBox/busybox-1.36.1"
        source.mkdir(parents=True)
        # `make defconfig` and the build proper.
        self.file("busybox.built", BUSYBOX)
        self.file("stubs/make", "#!/bin/sh\ntouch .config\ncp ../../busybox.built busybox\n")
        self.file("stubs/x86_64-linux-musl-gcc", "")
        self.file("stubs/strip", "#!/bin/sh\n")
        for case, target in self.each_target():
            with self.subTest(target=case):
                self.plant_link("bin/ls", target)
                self.file(self.disk / "bin/sh", "an older wrapper script")
                self.run_script("build-busybox.sh", "--force")
                for name in ("bin/ls", "bin/sh"):
                    self.assertEqual(os.readlink(self.disk / name), "/bin/busybox")


if __name__ == "__main__":
    unittest.main()
