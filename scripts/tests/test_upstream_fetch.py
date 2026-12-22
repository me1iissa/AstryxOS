#!/usr/bin/env python3
"""
Host-side tests for scripts/upstream-fetch.py, the lock file and the
raw-download ratchet.  Standard library only; the only network used is a
loopback HTTP server started here.

    python3 -m unittest discover -s scripts/tests -v
"""
import contextlib
import fcntl
import functools
import gzip
import hashlib
import http.server
import importlib.util
import io
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import types
import unittest
import urllib.error
from pathlib import Path
from unittest import mock

REPO = Path(__file__).resolve().parents[2]
HELPER = REPO / "scripts" / "upstream-fetch.py"
GOOD, EVIL = b"upstream bytes " * 5000, b"tampered bytes " * 5000
SHA = hashlib.sha256(GOOD).hexdigest()
# Assembled so that the ratchet does not match this file.
RAW_LINE = "cu" "rl -L -o out https://example.org/x\n"


# Stands in for apk.static: "add" unpacks every package of the local repository
# into the rootfs and lists it as installed; STUB_BREAK makes it do that badly,
# STUB_FAIL=index|verify makes that operation fail, and with STUB_HOLD=F an "add"
# creates F.in and then waits for F.go before it touches the rootfs.
STUB_APK = b"""#!/bin/sh
for a; do case "$a" in
    --root=*) root=${a#--root=} ;;
    --repository=/*) repo=${a#--repository=}/x86_64 ;;
    add) add=1 ;;
    index|verify) [ "$STUB_FAIL" != "$a" ] || { echo "stub: cannot $a" >&2; exit 1; } ;;
esac; done
[ "$add" ] || exit 0
echo add >> "$STUB_LOG"
if [ "$STUB_HOLD" ]; then
    : > "$STUB_HOLD.in"
    while [ ! -e "$STUB_HOLD.go" ]; do sleep 0.05; done
fi
mkdir -p "$root/lib/apk/db"
if [ "$STUB_DB" ]; then printf "$STUB_DB" > "$root/lib/apk/db/installed"; exit; fi
for f in "$repo"/*.apk; do
    n=${f##*/}; n=${n%.apk}; v=${n#*-}
    # Like the real one: a package that is listed already is left alone.
    grep -qx "P:${n%%-*}" "$root/lib/apk/db/installed" 2>/dev/null && continue
    tar -xzf "$f" -C "$root" --exclude=.PKGINFO
    [ "$STUB_BREAK" = version ] && v=9-r9
    [ "$STUB_BREAK" = content ] && echo evil > "$root/lib/${n%%-*}.so"
    printf 'P:%s\\nV:%s\\n\\n' "${n%%-*}" "$v" >> "$root/lib/apk/db/installed"
done
exit 1      # as the real one does for an ordinary user
"""


def targz(path, files):
    with tarfile.open(path, "w:gz") as t:
        for name, data in files.items():
            info = tarfile.TarInfo(name)
            info.size, info.mode = len(data), 0o755
            t.addfile(info, io.BytesIO(data))


class Handler(http.server.SimpleHTTPRequestHandler):
    hits = []

    def log_message(self, *_):
        pass

    def do_GET(self):
        Handler.hits.append(self.path)
        rng = self.headers.get("Range")
        if rng and self.path == "/zip":
            first, last = map(int, rng[len("bytes="):].split("-"))
            body = Path(self.directory, "zip").read_bytes()[first:last + 1]
            self.send_response(206)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        else:
            super().do_GET()


class FetchTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="upstream-fetch-test-"))
        self.addCleanup(shutil.rmtree, self.tmp)
        self.www, self.cache = self.tmp / "www", self.tmp / "cache"
        self.www.mkdir()
        self.cache.mkdir()
        (self.www / "good").write_bytes(GOOD)
        (self.www / "evil").write_bytes(EVIL)
        srv = http.server.ThreadingHTTPServer(
            ("127.0.0.1", 0), functools.partial(Handler, directory=str(self.www)))
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        self.base = f"http://127.0.0.1:{srv.server_address[1]}"
        self.lock = self.tmp / "test.lock"
        self.write(f"art {SHA} {len(GOOD)} {self.base}/good origin=held "
                   f"used_by=x.sh cache={self.cache}")
        self.dest = self.cache / "good"
        Handler.hits = []

    def write(self, *lines):
        self.lock.write_text("# a comment that must survive\n" + "\n".join(lines) + "\n")

    def run_(self, *args, env=None):
        e = {k: v for k, v in os.environ.items() if k != "ASTRYXOS_FETCH_ALLOW_UNPINNED"}
        return subprocess.run([sys.executable, str(HELPER), "--lock", str(self.lock), *args],
                              capture_output=True, text=True, env={**e, **(env or {})})

    def get(self, what="art", *args, **kw):
        return self.run_("get", what, "--dest", str(self.dest), *args, **kw)

    def test_download_then_verified_cache_hit(self):
        for state, by in (("downloaded", "art"), ("cached", f"{self.base}/good")):
            r = self.get(by)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(json.loads(r.stdout)["state"], state)
        self.assertEqual(Handler.hits, ["/good"])

    def test_tampered_cache_refused_then_replaced_on_refresh(self):
        self.dest.write_bytes(EVIL)         # same size, different content
        r = self.get()
        self.assertEqual(r.returncode, 3)
        for want in ("art", SHA, hashlib.sha256(EVIL).hexdigest()):
            self.assertIn(want, r.stderr)
        self.assertEqual(self.dest.read_bytes(), EVIL)      # evidence kept
        # The escape flag never waives a recorded digest.
        self.assertEqual(self.get("art", "--allow-unpinned").returncode, 3)
        self.assertEqual(Handler.hits, [])
        self.assertEqual(self.get("art", "--refresh").returncode, 0)
        self.assertEqual(self.dest.read_bytes(), GOOD)

    def test_changed_upstream_refused(self):
        (self.www / "good").write_bytes(EVIL)
        r = self.get()
        self.assertEqual(r.returncode, 3)
        self.assertEqual(list(self.cache.iterdir()), [])    # nothing left behind

    def test_truncated_download_refused(self):
        # (one that declares it: SourcesTest.test_truncated_download_is_a_network_failure)
        # A server that does not declare the length: the size check catches it.
        (self.www / "good").write_bytes(GOOD[:1000])
        self.write(f"art {SHA} {len(GOOD)} {self.base}/good origin=held")
        self.assertEqual(self.get().returncode, 3)
        self.assertEqual(list(self.cache.iterdir()), [])

    def test_not_in_lock_needs_escape(self):
        url = f"{self.base}/evil"
        r = self.get(url)
        self.assertEqual((r.returncode, Handler.hits), (3, []))
        self.assertIn("not in test.lock", r.stderr)
        for args, env in ((["--allow-unpinned"], None),
                          ([], {"ASTRYXOS_FETCH_ALLOW_UNPINNED": "1"})):
            r = self.get(url, *args, env=env)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn("WARNING: UNVERIFIED", r.stderr)
            self.assertFalse(json.loads(r.stdout)["verified"])

    def test_unpinned_entry_needs_escape(self):
        self.write(f"art - - {self.base}/good origin=unpinned reason=too big to hold")
        r = self.get()
        self.assertEqual(r.returncode, 3)
        self.assertIn("too big to hold", r.stderr)
        self.assertEqual(self.get("art", "--allow-unpinned").returncode, 0)

    def test_unlocked_compressed_url_is_decoded(self):
        # What a --latest browser's symbol file is: gzipped and not in the lock.
        (self.www / "sym").write_bytes(gzip.compress(GOOD))
        (self.www / "cut").write_bytes(gzip.compress(GOOD)[:-20])
        args = ("--allow-unpinned", "--unpack", "gzip")
        self.assertEqual(self.get(f"{self.base}/sym", *args).returncode, 0)
        self.assertEqual(self.dest.read_bytes(), GOOD)
        self.dest.unlink()
        for bad in ("cut", "evil"):
            r = self.get(f"{self.base}/{bad}", *args)
            self.assertEqual(r.returncode, 3)
            self.assertIn("not a gzip stream", r.stderr)
        self.assertFalse(self.dest.exists())

    def test_gone_names_package_and_current_version(self):
        targz(self.www / "APKINDEX.tar.gz", {"APKINDEX": b"P:foo\nV:2.0-r0\n\n"})
        self.write(f"apk:foo {SHA} {len(GOOD)} {self.base}/foo-1.0-r0.apk origin=held sets=s")
        r = self.get("apk:foo")
        self.assertEqual(r.returncode, 3)
        for want in ("apk:foo", "locked version 1.0-r0", "now has: 2.0-r0", "update-set"):
            self.assertIn(want, r.stderr)

    def test_range_and_unpack_pin_the_member(self):
        member = gzip.compress(GOOD)
        (self.www / "zip").write_bytes(b"x" * 100 + member + b"y" * 100)
        line = (f"art {SHA} {len(GOOD)} {self.base}/%s origin=held "
                f"range=100+{len(member)} unpack=gzip")
        self.write(line % "zip")
        self.assertEqual(self.get().returncode, 0)
        self.assertEqual(self.dest.read_bytes(), GOOD)
        self.dest.unlink()
        self.write(line % "good")           # answers 200 with the whole file
        r = self.get()
        self.assertEqual(r.returncode, 3)
        self.assertIn("ignored the byte range", r.stderr)

    # ── Alpine sets ──

    def apk_lines(self, *packages):
        """Publish packages (name, version, kv) and the stub tool; lock lines."""
        targz(self.www / "apk-tools-static.apk", {"sbin/apk.static": STUB_APK})
        files, lines = [("apk-tools-static", "apk-tools-static.apk", "")], []
        for name, version, kv in packages:
            f = f"{name}-{version}.apk"
            targz(self.www / f, {".PKGINFO": b"x", f"lib/{name}.so": f.encode()})
            files.append((f"apk:{name}", f, kv))
        for id_, f, kv in files:
            data = (self.www / f).read_bytes()
            lines.append(f"{id_} {hashlib.sha256(data).hexdigest()} {len(data)} "
                         f"{self.base}/{f} origin=held {kv}".strip())
        return lines

    def apk_add(self, *args, **env):
        self.root, self.log = self.tmp / "root", self.tmp / "stub.log"
        self.db, self.so = self.root / "lib/apk/db/installed", self.root / "lib/foo.so"
        r = self.run_("apk-add", "--set", "s", "--root", str(self.root), "--cache",
                      str(self.cache), *args, "foo", env={"STUB_LOG": str(self.log), **env})
        self.adds = self.log.read_text().count("add") if self.log.exists() else 0
        return r

    def assertAdded(self, r, adds, state="added"):
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual((json.loads(r.stdout)["state"], self.adds), (state, adds))
        self.assertEqual(self.so.read_text(), "foo-1.0-r0.apk")
        self.assertIn("V:1.0-r0\n", self.db.read_text())

    def test_apk_add_reuses_only_a_rootfs_that_matches_the_packages(self):
        self.write(*self.apk_lines(("foo", "1.0-r0", "sets=s root_of=s"),
                                   ("bar", "3-r0", "sets=s")))
        self.assertAdded(self.apk_add(), 1)
        self.assertAdded(self.apk_add(), 1, "installed")
        (self.root / "etc/apk/keys").mkdir(parents=True)
        (self.root / "etc/apk/keys/k").touch()
        # An altered file is found also when the packages have to be fetched again.
        self.so.write_text("TAMPERED")
        shutil.rmtree(self.cache)
        r = self.apk_add()
        self.assertIn("foo: /lib/foo.so is not the packaged file", r.stderr)
        self.assertAdded(r, 2)
        self.so.unlink()
        self.assertAdded(self.apk_add(), 3)
        for other in ("0.9-r0", "2.0-r0"):      # left over from another lock
            self.db.write_text(self.db.read_text().replace("V:1.0-r0", f"V:{other}"))
            r = self.apk_add()
            self.assertIn(f"locked 1.0-r0, installed {other}", r.stderr)
            self.assertAdded(r, self.adds)
        self.assertEqual(self.adds, 5)
        self.assertTrue((self.root / "etc/apk/keys/k").exists())

    def test_apk_add_refuses_a_bad_package_before_installing(self):
        self.write(*self.apk_lines(("foo", "1.0-r0", "sets=s root_of=s")))
        (self.cache / "foo-1.0-r0.apk").write_bytes(EVIL)
        r = self.apk_add()
        self.assertEqual((r.returncode, self.adds), (3, 0))
        self.assertIn(hashlib.sha256(EVIL).hexdigest(), r.stderr)
        self.assertAdded(self.apk_add("--refresh"), 1)
        self.assertEqual(self.run_("get-set", "t", "--cache", str(self.cache)).returncode, 3)

    def test_apk_add_checks_what_was_installed(self):
        self.write(*self.apk_lines(("foo", "1.0-r0", "sets=s root_of=s")))
        for how, want in (("version", "locked 1.0-r0, installed 9-r9"),
                          ("content", "is not the packaged file")):
            r = self.apk_add(STUB_BREAK=how)
            self.assertEqual(r.returncode, 3, how)
            self.assertIn(want, r.stderr)

    def update_set(self, *packages, **env):
        return self.run_("update-set", "a", "--used-by", "x.sh", "--cache", str(self.cache),
                         "--repo", self.base, *packages, env={
            "STUB_DB": "P:lib\\nV:2-r0\\n\\nP:libnew\\nV:2-r0\\n\\n",
            "STUB_LOG": "/dev/null", **env})

    def publish_set_a(self):
        """What test_update_set_* start from: the mirror moved set a to version 2."""
        self.write(f"alpine-signing-key {SHA} {len(GOOD)} {self.base}/good origin=held",
                   *self.apk_lines(("lib", "1-r0", "sets=a,b root_of=a,b"),
                                   ("tool", "1-r0", "src=lib sets=c root_of=c"),
                                   ("solo", "1-r0", "sets=a,d root_of=a,d")))
        for repo, index in (("main", b"P:lib\nV:2-r0\no:lib\n\nP:libnew\nV:2-r0\no:lib\n\n"),
                            ("community", b"")):
            (self.www / repo / "x86_64").mkdir(parents=True)
            targz(self.www / repo / "x86_64/APKINDEX.tar.gz", {"APKINDEX": index})
        for name in ("lib", "libnew"):
            targz(self.www / f"main/x86_64/{name}-2-r0.apk", {"x": b"new"})

    def test_update_set_reports_the_other_sets_it_breaks(self):
        self.publish_set_a()
        r = self.update_set("lib")
        self.assertEqual(r.returncode, 0, r.stderr)
        # b shares lib; c holds a package built from the same source; d neither.
        self.assertEqual(json.loads(r.stdout)["also_update"], ["b", "c"])
        self.assertIn("run update-set for these sets too", r.stderr)
        self.assertIn(f"{self.base}/main/x86_64/libnew-2-r0.apk origin=held src=lib",
                      self.lock.read_text())
        self.assertIn("/solo-1-r0.apk origin=held sets=d root_of=d\n", self.lock.read_text())
        # Without a list the recorded root packages are resolved; a list replaces them.
        for names, roots in (((), "lib"), (("libnew",), "libnew"), ((), "libnew")):
            r = self.update_set(*names)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(json.loads(r.stdout)["roots"], [roots])
        self.assertRegex(self.lock.read_text(), r"/lib-2-r0.apk .* sets=a,b root_of=b ")

    def test_update_set_drops_the_alternates_of_a_replaced_package(self):
        self.publish_set_a()
        text = self.lock.read_text()
        self.lock.write_text(text.replace("sets=a,b", "mirror=https://a.example.org/lib sets=a,b")
                             .replace("src=lib sets=c", "mirror=https://a.example.org/t src=lib sets=c"))
        r = self.update_set("lib")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("apk:lib: alternates dropped", r.stderr)
        self.assertNotIn("mirror=https://a.example.org/lib", self.lock.read_text())
        self.assertIn("mirror=https://a.example.org/t src=lib", self.lock.read_text())

    def assertRefusal(self, r, status, *wants):
        self.assertEqual(r.returncode, status, r.stderr)
        self.assertNotIn("Traceback", r.stderr)
        self.assertEqual(r.stderr.count("ERROR:"), 1, r.stderr)
        for want in wants:
            self.assertIn(want, r.stderr)

    def test_update_set_refuses_a_package_apk_does_not_verify(self):
        self.publish_set_a()
        before = self.lock.read_text()
        self.assertRefusal(self.update_set("lib", STUB_FAIL="verify"), 3,
                           "update-set a", "apk:lib", "apk verify", f"{self.cache}/lib-2-r0.apk")
        self.assertEqual(self.lock.read_text(), before)

    def test_update_set_names_a_package_it_cannot_fetch(self):
        self.publish_set_a()
        before = self.lock.read_text()
        (self.www / "main/x86_64/lib-2-r0.apk").unlink()
        self.assertRefusal(self.update_set("lib"), 4,
                           "update-set a", "apk:lib", "/main/x86_64/lib-2-r0.apk", "HTTP 404")
        self.assertEqual(self.lock.read_text(), before)

    def test_update_set_names_an_index_it_cannot_fetch(self):
        self.publish_set_a()
        (self.www / "community/x86_64/APKINDEX.tar.gz").unlink()
        self.assertRefusal(self.update_set("lib"), 4,
                           "package index", "/community/x86_64/APKINDEX.tar.gz", "HTTP 404")

    def test_apk_add_names_the_step_that_failed(self):
        self.write(*self.apk_lines(("foo", "1.0-r0", "sets=s root_of=s")))
        self.assertRefusal(self.apk_add(STUB_FAIL="index"), 3,
                           "set s", "apk index", "stub: cannot index")
        self.assertEqual(self.adds, 0)

    @unittest.skipIf(os.geteuid() == 0, "root can read every file")
    def test_apk_add_refuses_a_rootfs_it_cannot_read(self):
        self.write(*self.apk_lines(("foo", "1.0-r0", "sets=s root_of=s")))
        self.assertAdded(self.apk_add(), 1)
        self.so.chmod(0)
        self.assertRefusal(self.apk_add(), 3, "foo: ", "lib/foo.so", "Permission denied")
        self.assertEqual(self.adds, 1)
        self.so.chmod(0o644)                # not emptied, not replaced
        self.assertAdded(self.apk_add(), 1, "installed")

    def test_apk_add_wants_exactly_the_recorded_roots(self):
        self.write(*self.apk_lines(("foo", "1.0-r0", "sets=s,t root_of=s"),
                                   ("bar", "3-r0", "sets=s,t root_of=t"), ("dep", "1-r0", "sets=s"),
                                   ("old", "1-r0", "sets=u")))
        for more in (("bar",), ("dep",), ("--set", "t"), ("--latest", "bar")):
            r = self.apk_add(*more)         # always asks for foo as well
            want = "bar foo" if "t" in more else "foo"
            self.assertRefusal(r, 3, f"expected: {want}\n")
            self.assertEqual((self.adds, self.root.exists()), (0, False))
        self.assertRefusal(self.apk_add("--set", "u"), 3, "no root packages recorded for set 'u'")
        self.assertAdded(self.apk_add("--set", "t", "bar"), 1)

    def test_apk_add_holds_the_rootfs_lock(self):
        # The first caller finds an altered file, so it empties and refills the
        # rootfs; the second must neither see that nor install as well.  Killing
        # the first does not let the second in while its apk is still writing.
        self.write(*self.apk_lines(("foo", "1.0-r0", "sets=s root_of=s")))
        self.assertAdded(self.apk_add(), 1)
        cmd = [sys.executable, str(HELPER), "--lock", str(self.lock), "apk-add", "--set", "s",
               "--root", str(self.root), "--cache", str(self.cache), "foo"]
        for adds, kill in ((2, False), (3, True)):
            self.so.write_text("TAMPERED")
            hold = self.tmp / f"hold{adds}"
            env = {**os.environ, "STUB_LOG": str(self.log), "TMPDIR": str(self.tmp)}
            with subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                  env={**env, "STUB_HOLD": str(hold)}) as first:
                self.addCleanup(Path(f"{hold}.go").touch)       # lets a stub left behind end
                while not Path(f"{hold}.in").exists():
                    self.assertIsNone(first.poll())
                    time.sleep(0.02)
                with subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                      text=True, env=env) as second:
                    said = second.stderr.readline()
                    if kill:
                        first.kill()
                        first.wait()
                        time.sleep(0.5)
                    held = second.poll() is None and self.log.read_text().count("add") == adds
                    Path(f"{hold}.go").touch()
                    out, rest = second.communicate(timeout=60)
            self.assertIn(f"waiting for {self.root}.lock", said)
            self.assertTrue(held)
            self.assertEqual((second.returncode, rest), (0, ""))
            self.assertEqual(json.loads(out)["state"], "installed")
            self.assertEqual(self.log.read_text().count("add"), adds)
            self.assertEqual(self.so.read_text(), "foo-1.0-r0.apk")

    def test_verify_states_without_network(self):
        entry = f"{SHA} {len(GOOD)} {self.base}/%s origin=held cache={self.cache}"
        self.write("ok " + entry % "a", "bad " + entry % "b", "none " + entry % "c",
                   f"free - - {self.base}/d origin=unpinned cache={self.cache} reason=r")
        for name, data in (("a", GOOD), ("b", EVIL), ("d", GOOD)):
            (self.cache / name).write_bytes(data)
        r = self.run_("verify")
        self.assertEqual(r.returncode, 3)
        self.assertEqual({e["id"]: e["state"] for e in json.loads(r.stdout)["entries"]},
                         {"ok": "cached-correct", "bad": "cached-wrong",
                          "none": "not-cached", "free": "unpinned"})
        self.assertEqual(Handler.hits, [])

    def test_update_records_new_digest(self):
        r = self.run_("update", "art", "--url", f"{self.base}/evil")
        self.assertEqual(r.returncode, 0, r.stderr)
        out, new = json.loads(r.stdout), hashlib.sha256(EVIL).hexdigest()
        self.assertEqual((out["old"]["sha256"], out["new"]["sha256"]), (SHA, new))
        text = self.lock.read_text()
        self.assertIn(f"art {new} {len(EVIL)} {self.base}/evil origin=held used_by=x.sh", text)
        self.assertIn("# a comment that must survive", text)
        self.assertEqual(self.run_("update", "other").returncode, 3)


class SourcesTest(unittest.TestCase):
    """The order in which the sources of an entry are tried, and what each answer
    means.  Runs in this process with a stand-in for urllib and a clock that
    only moves when the code sleeps or a request takes time."""
    LOCKED, ONE, TWO = "https://locked.test/f", "https://one.test/f", "https://two.test/f"
    DOWN = urllib.error.URLError(OSError(101, "Network is unreachable"))

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="upstream-sources-test-"))
        self.addCleanup(shutil.rmtree, self.tmp)
        self.lock, self.dest = self.tmp / "test.lock", self.tmp / "cache/f"
        self.write(f"mirror={self.ONE},{self.TWO}")
        spec = importlib.util.spec_from_file_location("upstream_fetch", HELPER)
        self.mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.mod)
        self.now, self.took, self.answers, self.asked = 0, 0, {}, []

        def sleep(seconds):
            self.now += seconds
        self.mod.time = types.SimpleNamespace(sleep=sleep, monotonic=lambda: self.now)
        patch = mock.patch("urllib.request.urlopen", self.answer)
        patch.start()
        self.addCleanup(patch.stop)

    def write(self, kv="", url=LOCKED, sha=SHA, size=len(GOOD), id_="art"):
        self.lock.write_text(f"# header\n{id_} {sha} {size} {url} origin=held {kv}".strip() + "\n")

    def answer(self, req, timeout=None):
        """answers[url] is one answer, or a list whose last one repeats: bytes, an
        HTTP status, an exception, or (bytes, declared length)."""
        url = req.full_url
        self.asked.append(url)
        self.timeouts.add(timeout)
        self.now += self.took
        got = self.answers.get(url, self.DOWN)
        if isinstance(got, list):
            got = got.pop(0) if len(got) > 1 else got[0]
        if isinstance(got, int):
            raise urllib.error.HTTPError(url, got, "status", {}, io.BytesIO())
        if isinstance(got, Exception):
            raise got
        body, length = got if isinstance(got, tuple) else (got, len(got))
        r = io.BytesIO(body)
        r.status, r.headers = 200, {"Content-Length": str(length)}
        return r

    def run_(self, *args):
        self.asked.clear()
        self.timeouts = set()
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = self.mod.main(["--lock", str(self.lock), *args])
        self.err = err.getvalue()
        return rc, json.loads(out.getvalue() or "null")

    def get(self):
        return self.run_("get", "art", "--dest", str(self.dest))

    def assertServed(self, url, asked):
        rc, out = self.get()
        self.assertEqual(rc, 0, self.err)
        self.assertEqual((out["state"], out["verified"], out["source"]), ("downloaded", True, url))
        self.assertEqual(self.dest.read_bytes(), GOOD)
        self.assertEqual(list(dict.fromkeys(self.asked)), asked)
        self.assertIn(f"downloading {url}", self.err)
        return out

    def assertFailed(self, status, *wants):
        rc, out = self.get()
        self.assertEqual((rc, out), (status, None), self.err)
        self.assertEqual(self.err.count("ERROR:"), 1, self.err)
        for want in wants:
            self.assertIn(want, self.err)
        self.assertEqual([p for p in self.tmp.rglob("*") if p.is_file()], [self.lock])

    def test_unreachable_locked_url_uses_the_first_alternate_that_works(self):
        for down in (self.DOWN, TimeoutError("timed out"), 500, 503, 504, 429):
            with self.subTest(down=down):
                self.answers = {self.LOCKED: down, self.TWO: GOOD}
                out = self.assertServed(self.TWO, [self.LOCKED, self.ONE, self.TWO])
                self.assertEqual([(f["url"], f["state"]) for f in out["failed_sources"]],
                                 [(self.LOCKED, "unreachable"), (self.ONE, "unreachable")])
                self.dest.unlink()
                self.mod.GIVEN_UP.clear()
        self.assertServed(self.TWO, [self.LOCKED, self.ONE, self.TWO])
        rc, out = self.get()                # a cached file came from no source now
        self.assertEqual((rc, out["state"], out["source"]), (0, "cached", None))

    def test_locked_url_that_recovers_is_used(self):
        self.answers = {self.LOCKED: [self.DOWN, 503, GOOD], self.ONE: GOOD}
        out = self.assertServed(self.LOCKED, [self.LOCKED])
        self.assertEqual((len(self.asked), out["failed_sources"]), (3, []))

    def test_retired_locked_url_is_served_by_an_alternate_with_a_warning(self):
        for status in (404, 410):
            self.answers = {self.LOCKED: status, self.ONE: GOOD}
            out = self.assertServed(self.ONE, [self.LOCKED, self.ONE])
            self.assertEqual(out["failed_sources"][0]["state"], "gone")
            for want in ("WARNING", f"no longer served (HTTP {status})", "update art --url"):
                self.assertIn(want, self.err)
            self.dest.unlink()

    def test_every_source_failing_names_each_with_its_reason(self):
        self.answers = {self.LOCKED: 503, self.ONE: 404}
        self.assertFailed(4, f"{self.LOCKED}: download failed after", "HTTP Error 503",
                          f"{self.ONE}: HTTP 404", f"{self.TWO}: download failed", "unreachable")
        # The locked file is gone and nothing replaces it: refused, as without alternates.
        self.answers = {self.LOCKED: 404}
        self.assertFailed(3, "no longer served (HTTP 404)", "update art --url", self.ONE, self.TWO)

    def test_alternate_with_other_bytes_is_reported_and_never_accepted(self):
        evil = hashlib.sha256(EVIL).hexdigest()
        self.answers = {self.LOCKED: 503, self.ONE: EVIL, self.TWO: GOOD}
        out = self.assertServed(self.TWO, [self.LOCKED, self.ONE, self.TWO])
        self.assertEqual(out["failed_sources"][1]["state"], "mismatch")
        self.assertIn(evil, self.err)
        self.dest.unlink()

    def test_other_bytes_at_an_alternate_do_not_make_an_outage_a_refusal(self):
        # They say that the alternate is bad, not that the locked file changed.
        for down in (503, 429, self.DOWN, TimeoutError("timed out")):
            for other in (GOOD + b"x", GOOD[:-1], EVIL):
                with self.subTest(down=down, size=len(other)):
                    self.answers = {self.LOCKED: down, self.ONE: other}
                    self.assertFailed(4, f"mismatch: art: what {self.ONE} serves does not match",
                                      SHA, hashlib.sha256(other).hexdigest(), self.TWO)
        # Every alternate bad, and a locked URL that is retired rather than down.
        self.answers = {self.LOCKED: 503, self.ONE: EVIL, self.TWO: EVIL}
        self.assertFailed(4, f"what {self.ONE} serves", f"what {self.TWO} serves")
        for status in (404, 410):
            self.answers[self.LOCKED] = status
            self.assertFailed(3, f"no longer served (HTTP {status})", f"what {self.ONE} serves")

    def test_locked_url_with_other_bytes_is_refused_outright(self):
        self.answers = {self.LOCKED: EVIL, self.ONE: GOOD, self.TWO: GOOD}
        self.assertFailed(3, "does not match", hashlib.sha256(EVIL).hexdigest())
        self.assertEqual(self.asked, [self.LOCKED])

    def test_truncated_download_is_a_network_failure(self):
        self.write()
        self.answers = {self.LOCKED: (GOOD[:1000], len(GOOD))}
        self.assertFailed(4, "1000 of")

    def test_patience_per_source_is_bounded(self):
        # Little when there is an alternate.  An only source keeps 60 s a request:
        # a slow host is better than none.
        for kv, n, cases in ((f"mirror={self.ONE}", 2, ((0, 5, 15), (10, 3, 33), (20, 2, 41))),
                             ("", 1, ((0, 5, 15), (60, 3, 183), (120, 2, 241)))):
            self.write(kv)
            for took, attempts, total in cases:
                self.now, self.took = 0, took
                self.assertFailed(4, f"after {attempts} attempts", "Network is unreachable")
                self.assertEqual((len(self.asked), self.now), (n * attempts, n * total))
                self.assertEqual(self.timeouts, {10 if kv else 60})
                self.mod.GIVEN_UP.clear()

    def test_a_request_that_does_not_answer_is_abandoned(self):
        # Name resolution, or one address after another: no socket timeout covers it.
        never = threading.Event()
        self.addCleanup(never.set)
        self.mod.ALONE = 0.01
        with mock.patch("urllib.request.urlopen", lambda *a, **k: never.wait(3)):
            self.write()
            self.assertFailed(4, "no answer within")

    def test_a_host_given_up_on_is_asked_once_for_later_files(self):
        line = f"%s {SHA} {len(GOOD)} https://locked.test/%s origin=held sets=s mirror=%s"
        self.lock.write_text("\n".join(line % (n, n, f"https://one.test/{n}") for n in "ab") + "\n")
        self.answers = {f"https://one.test/{n}": GOOD for n in "ab"}
        rc, out = self.run_("get-set", "s", "--cache", str(self.tmp / "cache"))
        self.assertEqual((rc, len(out["files"])), (0, 2), self.err)
        self.assertEqual(self.asked, ["https://locked.test/a"] * 5 + ["https://one.test/a"]
                         + ["https://locked.test/b", "https://one.test/b"])

    def test_the_last_source_gets_all_the_patience_on_a_host_given_up_on(self):
        self.lock.write_text("".join(
            f"{n} {SHA} {len(GOOD)} https://locked.test/{n} origin=held sets=s {kv}\n"
            for n, kv in (("a", f"mirror={self.ONE}"), ("b", ""))))
        self.answers = {self.ONE: GOOD, "https://locked.test/b": [503] * 4 + [GOOD]}
        rc, out = self.run_("get-set", "s", "--cache", str(self.tmp / "cache"))
        self.assertEqual(self.asked, ["https://locked.test/a"] * 5 + [self.ONE]
                         + ["https://locked.test/b"] * 5, self.err)
        self.assertEqual((rc, out["files"][1]["source"]), (0, "https://locked.test/b"), self.err)

    def test_snapshot_deb_has_a_derived_alternate(self):
        name = "libstdc++6_14.2.0-4ubuntu2~24.04.2_amd64.deb"
        url = f"https://snapshot.ubuntu.com/ubuntu/20261221T230000Z/pool/main/g/gcc-14/{name}"
        derived = f"https://launchpad.net/ubuntu/+archive/primary/+files/{name}"
        self.write(url=url)
        self.answers = {derived: GOOD}
        self.assertServed(derived, [url, derived])
        self.write(url=url.replace("snapshot.ubuntu.com", "elsewhere.test"))
        self.dest.unlink()
        self.assertFailed(4, "elsewhere.test")
        # Offsets and encoding describe the locked URL's own file, as for mirror=.
        for kv in ("range=0+5", "unpack=gzip"):
            self.write(kv, url=url)
            self.assertFailed(4, url)
            self.assertEqual(set(self.asked), {url}, kv)

    def test_unpinned_entry_never_uses_an_alternate(self):
        self.write(f"mirror={self.ONE} reason=r", sha="-", size="-")
        self.answers = {self.ONE: GOOD}
        rc, _ = self.run_("get", "art", "--dest", str(self.dest), "--allow-unpinned")
        self.assertEqual((rc, set(self.asked)), (4, {self.LOCKED}))

    def test_verify_sources_reports_every_source(self):
        self.answers = {self.LOCKED: GOOD, self.ONE: GOOD, self.TWO: GOOD}
        rc, out = self.run_("verify-sources", "art")
        self.assertEqual((rc, out["ok"]), (0, True), self.err)
        self.assertEqual([(s["url"], s["state"]) for s in out["entries"][0]["sources"]],
                         [(u, "ok") for u in (self.LOCKED, self.ONE, self.TWO)])
        for one, state, status in ((EVIL, "mismatch", 3), (404, "gone", 3),
                                   (self.DOWN, "unreachable", 4)):
            self.answers = {self.LOCKED: GOOD, self.ONE: one, self.TWO: GOOD}
            rc, out = self.run_("verify-sources", "art")
            self.assertEqual((rc, out["ok"]), (status, False))
            self.assertEqual([s["state"] for s in out["entries"][0]["sources"]],
                             ["ok", state, "ok"])
            self.assertTrue(out["entries"][0]["sources"][1]["reason"])
        self.answers = {self.LOCKED: EVIL, self.ONE: GOOD, self.TWO: GOOD}  # the rest still run
        self.assertEqual([s["state"] for s in self.run_("verify-sources", "art")[1]
                          ["entries"][0]["sources"]], ["mismatch", "ok", "ok"])
        self.assertEqual(self.run_("verify-sources", "nope")[0], 3)
        self.write("reason=r", sha="-", size="-")
        self.assertEqual(self.run_("verify-sources", "art")[0], 3)
        self.assertEqual([p for p in self.tmp.rglob("*") if p.is_file()], [self.lock])

    def test_update_drops_the_alternates_of_the_old_file(self):
        before = self.lock.read_text()
        self.answers = {self.LOCKED: GOOD, self.ONE: GOOD}
        rc, out = self.run_("update", "art")            # nothing changed: they stay
        self.assertEqual((rc, out["dropped_mirrors"]), (0, []))
        self.assertEqual(self.lock.read_text(), before)
        for data, args in ((EVIL, ()), (GOOD, ("--url", "https://new.test/f"))):
            self.lock.write_text(before)
            self.answers = {self.LOCKED: data, "https://new.test/f": data}
            rc, out = self.run_("update", "art", *args)
            self.assertEqual((rc, out["dropped_mirrors"]), (0, [self.ONE, self.TWO]))
            self.assertNotIn("mirror=", self.lock.read_text())
            self.assertIn("WARNING", self.err)

    def test_mirror_round_trips(self):
        kv = f"mirror={self.ONE},{self.TWO} sets=s"
        self.write(kv)
        before = self.lock.read_text()
        lock = self.mod.Lock(self.lock)
        self.assertEqual(lock.entries[0].sources, [self.LOCKED, self.ONE, self.TWO])
        lock.save()
        self.assertEqual(self.lock.read_text(), before)


class LintTest(unittest.TestCase):
    """The committed tree is clean, and each kind of damage is reported."""

    def setUp(self):
        self.root = Path(tempfile.mkdtemp(prefix="upstream-lint-test-"))
        self.addCleanup(shutil.rmtree, self.root)
        (self.root / "scripts").mkdir()
        (self.root / "ci").mkdir()
        (self.root / "scripts/a.sh").write_text("python3 scripts/upstream-fetch.py get x\n")
        self.lock = self.root / "scripts/upstream.lock"
        self.line = (f"x {SHA} 5 https://example.org/x origin=held used_by=a.sh cache=build")
        self.lock.write_text(self.line + "\n")
        self.allow({})

    def allow(self, rules):
        (self.root / "ci/raw-download-allow.json").write_text(json.dumps({"allow": rules}))

    def problems(self):
        r = subprocess.run([sys.executable, str(HELPER), "--lock", str(self.lock),
                            "lint", "--root", str(self.root)], capture_output=True, text=True)
        self.sources = json.loads(r.stdout).get("alternates")
        out = json.loads(r.stdout)["problems"]
        self.assertEqual(r.returncode, 1 if out else 0, r.stderr)
        return " ".join(out)

    def test_committed_tree_is_clean(self):
        r = subprocess.run([sys.executable, str(HELPER), "lint"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_lock_schema(self):
        self.assertEqual(self.problems(), "")
        for old, new, want in (
                (SHA, "-", "origin=unpinned go together"), (SHA, SHA[:-1], "sha256"),
                (" 5 ", " - ", "positive size"), ("https:", "http:", "https"),
                ("=held", "=guess", "origin must"), ("a.sh", "b.sh", "missing script"),
                (" cache=build", "", "missing cache"), ("cache=", "colour=red cache=", "unknown"),
                ("origin=held", "origin=unpinned", "go together")):
            self.lock.write_text(self.line.replace(old, new) + "\n")
            self.assertIn(want, self.problems(), new)
        self.lock.write_text(f"{self.line}\n{self.line}\n")
        self.assertIn("duplicate id", self.problems())
        # Subpackages of one source depend on each other's exact version.
        apk = (f"apk:%s {SHA} 5 https://example.org/%s.apk origin=held used_by=a.sh cache=b "
               "root_of=%s sets=%s")
        ssl = apk % ("ssl", "ssl-2-r0", "s,t", "s,t")
        self.lock.write_text(f"{ssl}\n{apk % ('libssl', 'libssl-2-r0', '', 's')} src=ssl\n")
        self.assertEqual(self.problems(), "")
        self.lock.write_text(f"{ssl}\n{apk % ('libssl', 'libssl-1-r0', 'u', 'u')} src=ssl\n")
        self.assertIn("run update-set for each of ['s', 't', 'u']", self.problems())
        for roots, want in (("s", "no root packages recorded for set 't'"),
                            ("s,t,x", "root_of names sets it is not in: ['x']")):
            self.lock.write_text(apk % ("ssl", "ssl-2-r0", roots, "s,t") + "\n")
            self.assertIn(want, self.problems())

    def test_mirrors(self):
        def lint(mirror, line=self.line):
            self.lock.write_text(f"{line} mirror={mirror}\n")
            return self.problems()
        a, b = "https://a.example.org/x", "https://b.example.org/x"
        self.assertEqual(lint(f"{a},{b}"), "")
        for mirror, want in ((a.replace("https", "http"), "mirror must be https"),
                             (f"{a},{b},{a}", "repeats a source"), ("", "mirror is empty"),
                             ("https://example.org/x", "repeats a source")):
            self.assertIn(want, lint(mirror), mirror)
        for key in ("range=0+5", "unpack=gzip"):
            self.assertIn("mirror cannot be combined with", lint(a, f"{self.line} {key}"))
        unpinned = f"x - - {b} origin=unpinned used_by=a.sh cache=b"
        self.lock.write_text(f"{unpinned} mirror={a} reason=r\n")
        self.assertIn("mirror needs a recorded digest", self.problems())
        # The derived alternate counts as a source; listing it too is a repeat.
        deb = self.line.replace("example.org/x", "snapshot.ubuntu.com/ubuntu/1Z/pool/m/x_1_all.deb")
        launchpad = "https://launchpad.net/ubuntu/+archive/primary/+files/x_1_all.deb"
        self.assertIn("repeats a source", lint(launchpad, deb))
        self.assertEqual(lint(a, deb), "")
        self.assertEqual(self.sources, {"recorded": 1, "derived": 1, "entries_without": 0})
        for key in ("range=0+5", "unpack=gzip"):
            self.lock.write_text(f"{deb} {key}\n")
            self.assertEqual(self.problems(), "")
            self.assertEqual(self.sources, {"recorded": 0, "derived": 0, "entries_without": 1})

    def test_committed_guest_libraries_have_an_alternate(self):
        # Without them no image is built, so one unreachable host must not be enough.
        spec = importlib.util.spec_from_file_location("upstream_fetch", HELPER)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        lock = mod.Lock(mod.LOCK)
        for e in lock.in_set("guest-musl") + lock.in_set("guest-glibc"):
            self.assertGreater(len({mod.host(u) for u in e.sources}), 1, e.id)

    def test_ratchet(self):
        bad = self.root / "scripts/new.sh"
        for text in (RAW_LINE, "if true; then wg" "et -O x \\\n  \"$URL\"; fi\n",
                     "/usr/bin/" + RAW_LINE, "( apt" "-get -o a=b down" "load foo )\n",
                     '"${APK_' 'BIN}" --root r \\\n  add foo\n', "git" " clone https://x\n",
                     "git" " -C d clone https://x\n", "gh rel" "ease download v1\n",
                     '"${CURL:-cu' 'rl}" -L x\n', "cu" "rl https://a # localhost mirror\n",
                     "cu" "rl -o /srv/127.0.0.1/x https://a/x\n",
                     "cu" "rl http://localhost.example.org/x\n",
                     "http.client.HTTPS" "Connection('a')\n", "requests" ".post(u)\n",
                     "requests" ".Session().get(u)\n", "opener" ".open(url)\n"):
            bad.write_text(text)
            self.assertIn("scripts/new.sh: raw download", self.problems(), text)
        bad.write_text("# " + RAW_LINE + 'command -v cu' 'rl >/dev/null\necho "cu' 'rl missing"\n'
                       "cu" "rl -s http://127.0.0.1:80/x\ncu" "rl localhost:80/x\n")
        self.assertEqual(self.problems(), "")
        tool = self.root / "scripts/tool"       # no suffix: a script if it has a #! line
        tool.write_text(RAW_LINE)
        self.assertEqual(self.problems(), "")
        tool.write_text("#!/bin/sh\n" + RAW_LINE)
        self.assertIn("scripts/tool: raw download", self.problems())

    def test_ratchet_allow_list(self):
        script, rule = self.root / "scripts/old.sh", {"count": 1, "reason": "private URL"}
        script.write_text(RAW_LINE)
        self.allow({"scripts/old.sh": rule})
        self.assertEqual(self.problems(), "")
        script.write_text(RAW_LINE * 2)     # a listed script may not grow
        self.assertIn("2 raw download commands", self.problems())
        script.unlink()                     # a stale line must go
        self.assertIn("no such script", self.problems())


class CallerTest(unittest.TestCase):
    """What the scripts do with the helper's verdict."""

    def setUp(self):
        self.root = Path(tempfile.mkdtemp(prefix="upstream-caller-test-"))
        self.addCleanup(shutil.rmtree, self.root)
        (self.root / "scripts").mkdir()
        self.env = {k: v for k, v in os.environ.items() if not k.startswith("ASTRYXOS_")}
        self.env["HOME"] = str(self.root)

    def fake_caches(self):
        # What the install scripts want to find before they call the helper.
        for name in ("firefox-musl", "tls"):
            cache = self.root / f".cache/astryxos-{name}"
            (cache / "apk-tools/sbin").mkdir(parents=True)
            (cache / "apk-tools/sbin/apk.static").write_text("#!/bin/sh\n")
            (cache / "apk-tools/sbin/apk.static").chmod(0o755)
            for d in ("etc/apk/keys", "lib/apk/db"):
                (cache / "rootfs" / d).mkdir(parents=True)
        return self.root / ".cache/astryxos-firefox-musl/rootfs"

    def test_data_disk_reports_a_refused_artefact(self):
        script = self.root / "scripts/create-data-disk.sh"
        shutil.copy(REPO / "scripts/create-data-disk.sh", script)
        steps = {"install-firefox-musl": "", "install-xeyes": "XEYES",
                 "install-busybox-cli": "BUSYBOX", "install-tls-stack": "TLS",
                 "install-sshd": "SSHD", "install-pivot-e": "PIVOT_E",
                 "install-pivot-e-tui": "PIVOT_E_TUI", "install-pivot-e-git": "PIVOT_E_GIT"}
        for step, flag in steps.items():
            stub = self.root / f"scripts/{step}.sh"
            for rc, want in ((3, 5), (4, 1)):
                stub.write_text(f"exit {rc}\n")
                r = subprocess.run(["bash", str(script), "--force"], text=True,
                                   capture_output=True, env={
                    **self.env, "ASTRYXOS_FIREFOX_VARIANT": "musl",
                    **({f"ASTRYXOS_{flag}": "1"} if flag else {})})
                self.assertEqual(r.returncode, want, f"{step} {rc}: {r.stdout}{r.stderr}")
                self.assertEqual("REFUSED:" in r.stderr, rc == 3)
                self.assertFalse((self.root / "build/data.img").exists())
            stub.unlink()

    def test_latest_reaches_every_user_of_the_firefox_rootfs(self):
        # Real scripts, with a stand-in for the helper that logs and refuses.  A
        # locked set in a --latest rootfs would empty it and stage files (debug
        # files above all) for other library versions than the unlocked ones.
        shutil.copy(REPO / "scripts/create-data-disk.sh", self.root / "scripts")
        (self.root / "scripts/install-firefox-musl.sh").write_text("exit 0\n")
        (self.root / "scripts/upstream-fetch.py").write_text(
            "import os, sys\nopen(os.environ['LOG'], 'a').write(' '.join(sys.argv[1:]) + '\\n')\n"
            "sys.exit(3)\n")
        self.fake_caches()
        log, allow = self.root / "log", "ASTRYXOS_FIREFOX_ALLOW_LATEST"
        for step, name, script, shares_rootfs in (
                ("FIREFOX_DEBUG", "dbg-musl", "firefox-musl-debug", True),
                ("XEYES", "xeyes", "xeyes", True), ("SSHD", "sshd", "sshd", True),
                ("BUSYBOX", "busybox-cli", "busybox-cli", True),
                ("TLS", "tls", "tls-stack", False)):
            script = shutil.copy(REPO / f"scripts/install-{script}.sh", self.root / "scripts")
            for args, env, latest in (([], {}, False), (["--latest"], {}, True),
                                      ([], {allow: "1"}, True), ([], {allow: "true"}, True)):
                with self.subTest(set=name, args=args, env=env):
                    log.write_text("")
                    r = subprocess.run(
                        ["bash", str(self.root / "scripts/create-data-disk.sh"), "--force", *args],
                        capture_output=True, text=True, env={
                            **self.env, **env, "LOG": str(log), f"ASTRYXOS_{step}": "1",
                            "ASTRYXOS_FIREFOX_VARIANT": "musl"})
                    self.assertEqual(r.returncode, 5, r.stdout + r.stderr)
                    calls = [c for c in log.read_text().splitlines() if c.startswith("apk-add ")]
                    self.assertEqual(len(calls), 1, r.stdout + r.stderr)
                    self.assertIn(f"--set {name} ", calls[0])
                    self.assertEqual("--latest" in calls[0].split(), latest and shares_rootfs)
            os.unlink(script)

    def fake_helper(self):
        # Logs its arguments; refuses to install, so that the caller stops there.
        (self.root / "scripts/upstream-fetch.py").write_text(
            "import json, os, sys\nopen(os.environ['LOG'], 'a').write("
            "json.dumps(sys.argv[1:]) + '\\n')\nsys.exit(3 * (sys.argv[1] == 'apk-add'))\n")
        return self.root / "log"

    def test_every_script_passes_the_recorded_roots(self):
        self.fake_caches()
        log = self.fake_helper()
        for tool in ("bin/busybox", "usr/bin/curl"):
            tool = self.root / "build/disk" / tool
            tool.parent.mkdir(parents=True)
            tool.write_text("")
            tool.chmod(0o755)
        entries = [ln.split() for ln in (REPO / "scripts/upstream.lock").read_text().splitlines()
                   if ln.startswith("apk:")]
        def named(key, which):
            return {(s, e[0][4:]) for e in entries for kv in e if kv.startswith(key + "=")
                    for s in kv[len(key) + 1:].split(",") if s in which}
        called = set()
        for script, *args in (
                ("firefox-musl",), ("firefox-musl", "--package=firefox"), ("firefox-musl-debug",),
                ("firefox-musl-debug", "--musl-only"), ("firefox-musl-debug", "--package=firefox"),
                ("xeyes",), ("busybox-cli",), ("sshd",), ("tls-stack",), ("pivot-e",),
                ("pivot-e-tui",), ("pivot-e-git",), ("program-set", "terminal"),
                ("program-set", "x-apps")):
            with self.subTest(script=script, args=args):
                log.write_text("")
                path = shutil.copy(REPO / f"scripts/install-{script}.sh", self.root / "scripts")
                r = subprocess.run(["bash", path, *args], capture_output=True, text=True,
                                   env={**self.env, "LOG": str(log)})
                calls = [c for c in map(json.loads, log.read_text().splitlines())
                         if c[0] == "apk-add"]
                self.assertEqual(len(calls), 1, r.stdout + r.stderr)
                words, sets, packages = iter(calls[0][1:]), set(), set()
                for w in words:
                    if w in ("--set", "--root", "--cache"):
                        value = next(words)
                        sets |= {value} if w == "--set" else set()
                    elif not w.startswith("-"):
                        packages.add(w)
                self.assertEqual(packages, {p for _, p in named("root_of", sets)})
                called |= sets
        every = {s for e in entries for kv in e if kv.startswith("sets=")
                 for s in kv[5:].split(",")}
        self.assertEqual(called, every)     # no set is left unchecked

    def test_forced_browser_install_empties_the_rootfs_under_its_lock(self):
        root, log = self.fake_caches(), self.fake_helper()
        script = shutil.copy(REPO / "scripts/install-firefox-musl.sh", self.root / "scripts")
        with open(f"{root}.lock", "w") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            with subprocess.Popen(["bash", script, "--force"], stdout=subprocess.PIPE,
                                  stderr=subprocess.STDOUT, text=True,
                                  env={**self.env, "LOG": str(log)}) as p:
                said = next((ln for ln in p.stdout if f"{root}.lock" in ln), None)
                time.sleep(0.3)
                kept = (root / "lib/apk/db").exists()
                fcntl.flock(lock, fcntl.LOCK_UN)
                p.communicate(timeout=60)
        self.assertTrue(said and kept)
        self.assertFalse((root / "lib/apk/db").exists())

    def test_the_symbol_escape_does_not_reach_later_steps(self):
        shutil.copy(REPO / "scripts/create-data-disk.sh", self.root / "scripts")
        lib = self.root / "build/disk/usr/lib/firefox-esr/libxul.so"
        log, allow = self.root / "log", "ASTRYXOS_FETCH_ALLOW_UNPINNED"
        steps = ("install-firefox-musl", "install-firefox-musl-debug", "inject-libxul-symbols",
                 "install-xeyes", "install-busybox-cli", "install-sshd", "install-tls-stack")
        for step in steps:
            (self.root / f"scripts/{step}.sh").write_text(
                f'mkdir -p "{lib.parent}"; : > "{lib}"\n'
                f'echo "{step} ${{{allow}:-unset}}" >> "$LOG"\n'
                f"exit {3 * (step == steps[-1])}\n")
        for args, env, inject, others in (([], {}, "unset", "unset"),
                                          (["--latest"], {}, "1", "unset"),
                                          (["--latest"], {allow: "1"}, "1", "1")):
            log.write_text("")
            r = subprocess.run(
                ["bash", str(self.root / "scripts/create-data-disk.sh"), "--force", *args],
                capture_output=True, text=True, env={
                    **self.env, **env, "LOG": str(log), "ASTRYXOS_FIREFOX_VARIANT": "musl",
                    **{f"ASTRYXOS_{s}": "1" for s in ("FIREFOX_DEBUG", "XEYES", "BUSYBOX",
                                                      "SSHD", "TLS")}})
            self.assertEqual(r.returncode, 5, r.stdout + r.stderr)
            self.assertEqual(log.read_text().splitlines(), [
                f"{s} {inject if s.startswith('inject') else others}" for s in steps])

    def test_symbols_without_a_build_id_are_not_injected(self):
        # Any ELF file with a Build ID will do as the browser library.
        lib = self.root / "build/disk/usr/lib/firefox-esr/libxul.so"
        lib.parent.mkdir(parents=True)
        shutil.copy(shutil.which("true"), lib)
        notes = subprocess.run(["readelf", "-n", str(lib)], capture_output=True, text=True).stdout
        b = bytes.fromhex(notes.split("Build ID:")[1].split()[0][:32])
        guid = (b[3::-1] + b[5:3:-1] + b[7:5:-1] + b[8:]).hex().upper() + "0"
        sym = self.root / f".cache/astryxos-firefox-musl/dbg-symbols/libxul-{guid}.sym"
        sym.parent.mkdir(parents=True)
        sym.write_bytes(gzip.compress(b"INFO CODE_ID x\n"))      # never decoded
        before = lib.read_bytes()
        r = subprocess.run(["bash", str(REPO / "scripts/inject-libxul-symbols.sh"), "--musl"],
                           capture_output=True, text=True, env={
            **self.env, "ASTRYXOS_BUILD_DIR": str(self.root / "build"),
            "ASTRYXOS_FETCH_ALLOW_UNPINNED": "1"})
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("does not match libxul BuildID", r.stderr)
        self.assertEqual(lib.read_bytes(), before)


if __name__ == "__main__":
    unittest.main()
