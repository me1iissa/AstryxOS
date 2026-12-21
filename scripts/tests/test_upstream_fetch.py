#!/usr/bin/env python3
"""
Host-side tests for scripts/upstream-fetch.py, the lock file and the
raw-download ratchet.  Standard library only; the only network used is a
loopback HTTP server started here.

    python3 -m unittest discover -s scripts/tests -v
"""
import functools
import gzip
import hashlib
import http.server
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
HELPER = REPO / "scripts" / "upstream-fetch.py"
GOOD, EVIL = b"upstream bytes " * 5000, b"tampered bytes " * 5000
SHA = hashlib.sha256(GOOD).hexdigest()
# Assembled so that the ratchet does not match this file.
RAW_LINE = "cu" "rl -L -o out https://example.org/x\n"


class Handler(http.server.SimpleHTTPRequestHandler):
    hits = []

    def log_message(self, *_):
        pass

    def do_GET(self):
        Handler.hits.append(self.path)
        rng = self.headers.get("Range")
        if self.path == "/short":           # declares more than it sends
            self.send_response(200)
            self.send_header("Content-Length", str(len(GOOD)))
            self.end_headers()
            self.wfile.write(GOOD[:1000])
        elif rng and self.path == "/zip":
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
        self.write(f"art {SHA} {len(GOOD)} {self.base}/short origin=held")
        r = self.get()
        self.assertEqual(r.returncode, 4)
        self.assertIn("1000 of", r.stderr)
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

    def test_gone_names_package_and_current_version(self):
        import io
        import tarfile
        index = b"P:foo\nV:2.0-r0\n\n"
        with tarfile.open(self.www / "APKINDEX.tar.gz", "w:gz") as t:
            info = tarfile.TarInfo("APKINDEX")
            info.size = len(index)
            t.addfile(info, io.BytesIO(index))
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

    def test_apk_add_trusts_only_the_locked_versions(self):
        root, db = self.tmp / "root", self.tmp / "root/lib/apk/db/installed"
        db.parent.mkdir(parents=True)
        self.write(f"apk:foo {SHA} {len(GOOD)} {self.base}/foo-1.0-r0.apk origin=held sets=s")
        cmd = ("apk-add", "--set", "s", "--root", str(root), "--cache", str(self.cache), "foo")
        db.write_text("P:foo\nV:1.0-r0\n\n")
        r = self.run_(*cmd)
        self.assertEqual(json.loads(r.stdout)["state"], "installed", r.stderr)
        db.write_text("P:foo\nV:0.9-r0\n\n")      # left over from an older build
        self.assertEqual(self.run_(*cmd).returncode, 3)     # no locked apk tool here
        self.assertEqual(self.run_("get-set", "t", "--cache", str(self.cache)).returncode, 3)
        self.assertEqual(Handler.hits, [])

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

    def test_ratchet(self):
        bad = self.root / "scripts/new.sh"
        for text in (RAW_LINE, "if true; then wg" "et -O x \\\n  \"$URL\"; fi\n",
                     "/usr/bin/" + RAW_LINE, "( apt" "-get -o a=b down" "load foo )\n",
                     '"${APK_' 'BIN}" --root r \\\n  add foo\n', "git" " clone https://x\n"):
            bad.write_text(text)
            self.assertIn("scripts/new.sh: raw download", self.problems(), text)
        bad.write_text("# " + RAW_LINE + 'command -v cu' 'rl >/dev/null\necho "cu' 'rl missing"\n')
        self.assertEqual(self.problems(), "")

    def test_ratchet_allow_list(self):
        script, rule = self.root / "scripts/old.sh", {"count": 1, "reason": "private URL"}
        script.write_text(RAW_LINE)
        self.allow({"scripts/old.sh": rule})
        self.assertEqual(self.problems(), "")
        script.write_text(RAW_LINE * 2)     # a listed script may not grow
        self.assertIn("2 raw download commands", self.problems())
        script.unlink()                     # a stale line must go
        self.assertIn("no such script", self.problems())


if __name__ == "__main__":
    unittest.main()
