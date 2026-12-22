#!/usr/bin/env python3
"""
upstream-fetch.py - the only way a script here downloads an upstream artefact.

Every artefact has one line in scripts/upstream.lock (URL, SHA-256, size); the
format is described at the top of that file.  A file is handed to the caller
only after its size and SHA-256 match the lock, whether it was just downloaded
or was already in a cache, and whichever source it came from: when the locked
URL cannot be reached or has been retired, the entry's alternates are tried in
order.  Python standard library only; every operation is one non-interactive
invocation that prints JSON on stdout and messages on stderr.

  get ID|URL --dest FILE [--refresh]     verified file at FILE
                                         (--unpack gzip|deflate: how to decode a
                                         URL that is not in the lock)
  get-set SET --cache DIR [--paths]      every artefact of a set
  apk-add --set S --root R --cache D PKG...
                                         install a locked Alpine package set
                                         into rootfs R, without the network.
                                         PKG... are the set's root packages; any
                                         other list than the lock's is refused
                                         (--latest: whatever the mirror has).
                                         A cached R is reused only if versions
                                         and file contents match the locked
                                         packages; otherwise it is rebuilt
  verify                                 state of every cache entry, no network
  verify-sources ID...                   download the entries from every source
                                         they have and report on each; keeps no
                                         file.  State ok, mismatch, unreachable or
                                         gone (HTTP 404/410).  Every source gets the
                                         long timeout and there is no overall time
                                         limit, so a run with a silent host can take
                                         minutes
  lint                                   lock schema + raw-download ratchet
  update ID [--url U]                    record a new digest on purpose
  update-set SET --used-by F --cache D [PKG...]
                                         re-resolve and record an Alpine set;
                                         PKG... replaces its root packages

A cached file that does not match is refused, not deleted: remove it, or pass
--refresh (what the scripts' own --force does) to download it again.  In a
cached rootfs, files that belong to no locked package are not checked.

Escape: --allow-unpinned or ASTRYXOS_FETCH_ALLOW_UNPINNED=1 accepts an artefact
that has no digest or is not in the lock, with a warning on stderr.  It never
waives a digest that IS recorded.

Exit status: 0 ok; 2 usage; 3 refused (digest, size or signature, not what the
lock says, the locked artefact is no longer served, or a set that could not be
installed or checked); 4 network failure.  If no source delivers: 3 if the
locked URL is retired or served other bytes, else 4, even if an alternate served
other bytes (reported, never accepted).  Callers may tolerate 4; they must never
tolerate 3.
"""
import argparse
import contextlib
import fcntl
import hashlib
import http.client
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import zlib
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
LOCK = REPO / "scripts" / "upstream.lock"
RATCHET_ALLOW = "ci/raw-download-allow.json"
KEYS = ("origin", "mirror", "range", "unpack", "src", "file", "sets", "root_of", "used_by", "cache",
        "reason")
ORIGINS = ("held", "publisher", "unpinned")
REFUSED, NETWORK = 3, 4
ALPINE = "https://dl-cdn.alpinelinux.org/alpine/v3.20"
UNPACK = {"gzip": 31, "deflate": -15}        # zlib wbits
# Ubuntu's snapshot service and Launchpad both keep every published package.
SNAPSHOT_DEB = re.compile(r"https://snapshot\.ubuntu\.com/ubuntu/\w+/pool/\S+/([^/\s]+\.deb)")
LAUNCHPAD = "https://launchpad.net/ubuntu/+archive/primary/+files/"
# Seconds one address of a host, or one read, may take: with somewhere else to
# go, and without.  A source gets up to five attempts, PAUSES apart; an attempt has
# twice the timeout to be answered, and none starts after 2.5 times the timeout
# without data.  So a host that cannot be reached costs less than 45 s (33 s if it
# has one address) when there is an alternate.
HURRIED, ALONE, PAUSES = 10, 60, (1, 2, 4, 8)
GIVEN_UP = set()        # hosts that used all that: this process asks them once per file


class Fail(Exception):
    def __init__(self, code, msg):
        super().__init__(msg)
        self.code = code


def say(msg):
    print(f"[upstream-fetch] {msg}", file=sys.stderr, flush=True)


def emit(obj):
    print(json.dumps(obj, sort_keys=True), flush=True)


# ── Lock file ───────────────────────────────────────────────────────────────

class Entry:
    def __init__(self, line):
        head, _, reason = line.partition(" reason=")
        parts = head.split()
        if len(parts) < 4:
            raise ValueError("need: id sha256 size url key=value...")
        self.id, sha, size, self.url = parts[:4]
        self.sha = None if sha == "-" else sha
        self.size = None if size == "-" else int(size)
        self.kv = dict(p.partition("=")[::2] for p in parts[4:])
        if reason:
            self.kv["reason"] = reason.strip()

    def many(self, key):
        return [v for v in self.kv.get(key, "").split(",") if v]

    @property
    def partial(self):
        """The artefact is not the remote file as it is.  The offsets and the encoding
        belong to the locked URL's own file, so there can be no alternate."""
        return bool(self.kv.get("range") or self.kv.get("unpack"))

    @property
    def derived(self):
        """The alternate that follows from the locked URL and needs no mirror=."""
        m = None if self.partial else SNAPSHOT_DEB.fullmatch(self.url)
        return [LAUNCHPAD + m[1]] if m else []

    @property
    def sources(self):
        """URLs to try, in order.  Only a digest makes an alternate acceptable."""
        return [self.url] + (self.many("mirror") + self.derived if self.sha else [])

    @property
    def file(self):
        return self.kv.get("file") or self.url.rsplit("/", 1)[1]

    @property
    def version(self):
        """Version of an Alpine package: '<name>-<version>.apk'."""
        return self.file[len(self.id) - len("apk:") + 1:-len(".apk")]

    @property
    def src(self):
        """Source package an Alpine package was built from."""
        return self.kv.get("src") or self.id[len("apk:"):]

    def __str__(self):
        kv = [f"{k}={self.kv[k]}" for k in KEYS if self.kv.get(k)]
        return " ".join([self.id, self.sha or "-",
                         "-" if self.size is None else str(self.size), self.url] + kv)


class Lock:
    def __init__(self, path):
        self.path, self.items = Path(path), []
        for n, line in enumerate(self.path.read_text().splitlines(), 1):
            if not line.strip() or line.startswith("#"):
                self.items.append(line)
                continue
            try:
                self.items.append(Entry(line))
            except ValueError as e:
                raise Fail(REFUSED, f"{self.path.name}:{n}: {e}") from None

    @property
    def entries(self):
        return [i for i in self.items if isinstance(i, Entry)]

    def find(self, key):
        return next((e for e in self.entries if key in (e.id, e.url)), None)

    def need(self, key):
        e = self.find(key)
        if not e:
            raise Fail(REFUSED, f"{key}: not in {self.path.name}")
        return e

    def in_set(self, name):
        got = [e for e in self.entries if name in e.many("sets")]
        if not got:
            raise Fail(REFUSED, f"set '{name}': not in {self.path.name}")
        return got

    def roots(self, name):
        """The packages of an Alpine set that are asked for by name."""
        got = [e.id[len("apk:"):] for e in self.in_set(name) if name in e.many("root_of")]
        if not got:
            raise Fail(REFUSED, f"no root packages recorded for set '{name}' in {self.path.name}: "
                                f"run update-set {name} with its package list")
        return got

    def save(self):
        tmp = self.path.with_name(self.path.name + ".tmp")
        tmp.write_text("\n".join(map(str, self.items)) + "\n")
        os.replace(tmp, self.path)


# ── Download and verify ─────────────────────────────────────────────────────

def digest(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(1 << 20):
            h.update(chunk)
    return h.hexdigest(), os.path.getsize(path)


def host(url):
    return urllib.parse.urlsplit(url).hostname


def urlopen(req, timeout):
    """The response, if it begins within twice the timeout.  A socket timeout covers
    neither name resolution nor the sum over a host's addresses, so the request
    runs in a thread that is left behind when it takes longer."""
    got = []

    def run():
        try:
            got.append(urllib.request.urlopen(req, timeout=timeout))
        except Exception as e:          # for the caller, in its own thread
            got.append(e)
    t = threading.Thread(target=run, daemon=True)
    t.start()
    t.join(2 * timeout)
    if not got:
        raise TimeoutError(f"no answer within {2 * timeout} s")
    if isinstance(got[0], Exception):
        raise got[0]
    return got[0]


def download(url, tmp, limit=None, rng=None, timeout=None):
    """Write url to tmp.  Raises Fail(NETWORK), or HTTPError for 404/410."""
    timeout = timeout or ALONE
    pauses, idle = () if host(url) in GIVEN_UP else PAUSES, 0
    for attempt in range(1, len(pauses) + 2):
        heard = time.monotonic()
        try:
            req = urllib.request.Request(url)
            if rng:
                first, length = map(int, rng.split("+"))
                req.add_header("Range", f"bytes={first}-{first + length - 1}")
            with urlopen(req, timeout) as r, open(tmp, "wb") as f:
                if rng and r.status != 206:
                    raise Fail(REFUSED, f"{url}: server ignored the byte range")
                want, got = r.headers.get("Content-Length"), 0
                while chunk := r.read(1 << 20):
                    f.write(chunk)
                    got += len(chunk)
                    heard = time.monotonic()
                    if limit is not None and got > limit:
                        return          # already too big: the size check refuses it
                if want and got < int(want):
                    raise OSError(f"connection closed after {got} of {want} bytes")
            return
        except urllib.error.HTTPError as e:
            if e.code in (404, 410):
                raise
            err = e
        except (OSError, http.client.HTTPException) as e:
            err = e
        if attempt > len(pauses):
            break
        idle += time.monotonic() - heard + pauses[attempt - 1]
        if idle > 2.5 * timeout:
            break
        time.sleep(pauses[attempt - 1])
    raise Fail(NETWORK, f"{url}: download failed after {attempt} attempts: {err}")


def retrieve(e, url, tmp, timeout=None):
    """Download entry e from url to tmp and undo its unpack= encoding."""
    unpack = e.kv.get("unpack")
    if not unpack:
        return download(url, tmp, e.size, e.kv.get("range"), timeout)
    with tempfile.NamedTemporaryFile(dir=os.path.dirname(tmp)) as packed:
        download(url, packed.name, None, e.kv.get("range"), timeout)
        z = zlib.decompressobj(wbits=UNPACK[unpack])
        with open(packed.name, "rb") as f, open(tmp, "wb") as out:
            try:
                while chunk := f.read(1 << 20):
                    out.write(z.decompress(chunk))
                out.write(z.flush())
                if not z.eof:
                    raise zlib.error("incomplete")
            except zlib.error as err:
                raise Fail(REFUSED, f"{url}: not a {unpack} stream: {err}") from None


def check(e, path, what):
    """Refuse unless the file at path is exactly the locked artefact."""
    sha, size = digest(path)
    if size != e.size or sha != e.sha:
        raise Fail(REFUSED, f"{e.id}: {what} does not match {LOCK.name}\n"
                            f"    expected sha256 {e.sha} size {e.size}\n"
                            f"    actual   sha256 {sha} size {size}\n"
                            f"    file     {path}")


def apk_index(repo_url):
    """Text of the index an Alpine repository directory serves now."""
    with tempfile.NamedTemporaryFile() as t:
        try:
            download(f"{repo_url}/APKINDEX.tar.gz", t.name)
        except urllib.error.HTTPError as h:
            raise Fail(NETWORK, f"cannot fetch the package index {h.url}: HTTP {h.code}") from None
        with tarfile.open(t.name) as tar:
            return tar.extractfile("APKINDEX").read().decode()


def gone(e, status):
    """The locked URL is no longer served: say what moved and how to bump."""
    msg = f"{e.id}: the locked file is no longer served ({status})\n    {e.url}"
    if e.id.startswith("apk:"):
        repo, name = e.url.rsplit("/", 1)[0], e.id[4:]
        try:
            now = apk_db(apk_index(repo)).get(name, "no such package")
        except (Fail, OSError, KeyError, tarfile.TarError):
            now = "unknown (index not readable)"
        msg += (f"\n    locked version {e.version}; the repository now has: {now}"
                f"\n    bump on purpose: upstream-fetch.py update-set"
                f" {'|'.join(e.many('sets'))} ... (see the header of {LOCK.name})")
    else:
        msg += f"\n    bump on purpose: upstream-fetch.py update {e.id} --url NEW_URL"
    return Fail(REFUSED, msg)


def try_source(e, url, tmp, timeout=None):
    """Download e from url to tmp: (state, reason), "ok" only if it is verified
    (or, for an entry without a digest, if it arrived)."""
    try:
        retrieve(e, url, tmp, timeout)
        if e.sha:
            check(e, tmp, f"what {url} serves")
        return "ok", None
    except urllib.error.HTTPError as h:
        return "gone", f"HTTP {h.code}"
    except Fail as f:
        return "unreachable" if f.code == NETWORK else "mismatch", str(f)


def obtain(e, tmp):
    """Put e at tmp from its first source that delivers it.  Returns the URL and
    the sources that failed before it.  Other bytes at the locked URL end the
    search: a release that was replaced in place is what the lock is there to
    catch, and an alternate would hide it.  A retired URL (404/410) does not, but
    the warning says how to bump it.  If every source fails, only the locked URL's
    answer can make that a refusal: other bytes at an alternate (an error page, a
    cut-off body) say that the alternate is bad, not that the locked file changed."""
    failed, urls = [], e.sources
    for n, url in enumerate(urls):
        say(f"downloading {url}" + (f" (alternate {n} of {len(urls) - 1} for {e.id})" if n else ""))
        if n == len(urls) - 1:
            GIVEN_UP.discard(host(url))         # nowhere else to go: all the patience
        state, why = try_source(e, url, tmp, HURRIED if len(urls) > 1 else None)
        if state == "ok":
            for f in failed:
                say(f"WARNING: {f['state']}: {f['reason']}")
            return url, failed
        if state == "unreachable":
            GIVEN_UP.add(host(url))
        elif state == "gone":
            why = str(gone(e, why)) if e.sha and not n else f"{url}: {why}"
        failed.append({"url": url, "state": state, "reason": why})
        if state == "mismatch" and not n:
            break
    locked = failed[0]["state"]
    refuse = locked == "mismatch" or locked == "gone" and e.sha
    why = failed[0]["reason"] if len(failed) == 1 else "\n    ".join(
        [f"{e.id}: none of its {len(urls)} sources delivered the locked file"]
        + [f"{f['state']}: {f['reason']}" for f in failed])
    raise Fail(REFUSED if refuse else NETWORK, why)


def fetch(lock, key, dest, refresh, allow, unpack=None):
    """Put the artefact at dest, verified; return a result record.  unpack is for
    an unlocked URL only: a lock line says itself how it is encoded."""
    e, dest = lock.find(key), Path(dest)
    pinned = bool(e and e.sha)
    url = e.url if e else key
    if not pinned:
        why = (f"has no recorded digest ({e.kv.get('reason', '')})" if e
               else f"is not in {lock.path.name}")
        if not allow or "://" not in url:
            raise Fail(REFUSED, f"{key}: {why}; refusing to use it.\n    Record it with "
                                "'upstream-fetch.py update', or pass --allow-unpinned / "
                                "ASTRYXOS_FETCH_ALLOW_UNPINNED=1 to accept it unverified")
        say(f"WARNING: UNVERIFIED: {key} {why}; accepted because of the escape flag")
    state, source, failed = "cached", None, []
    if dest.exists():
        try:
            if pinned:
                check(e, dest, "cached file")
            elif refresh:
                raise Fail(REFUSED, "refresh requested")
        except Fail as f:
            if not refresh:
                raise Fail(REFUSED, f"{f}\n    remove it, or pass --refresh/--force "
                                    "to download it again") from None
            say(f"replacing cached file: {f}")
            state = "downloaded"
    else:
        state = "downloaded"
    if state == "downloaded":
        dest.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=dest.parent, prefix=f".{dest.name}.")
        os.close(fd)
        try:
            source, failed = obtain(e or Entry(f"- - - {url} unpack={unpack or ''}"), tmp)
            os.chmod(tmp, 0o644)
            os.replace(tmp, dest)
        finally:
            if os.path.exists(tmp):
                os.unlink(tmp)
    sha, size = (e.sha, e.size) if pinned else digest(dest)
    if not pinned:
        say(f"WARNING: UNVERIFIED: {dest} sha256 {sha} size {size}")
    return {"id": e.id if e else None, "path": str(dest), "sha256": sha,
            "size": size, "state": state, "verified": pinned,
            "source": source, "failed_sources": failed}


# ── Alpine package sets ─────────────────────────────────────────────────────

def apk_db(text, field="V:"):
    """{package: version} from an APKINDEX or an installed-package database."""
    out, name = {}, None
    for line in text.splitlines():
        if line.startswith("P:"):
            name = line[2:]
        elif line.startswith(field):
            out[name] = line[2:]
        elif not line:
            name = None
    return out


def installed(root):
    db = Path(root, "lib/apk/db/installed")
    return apk_db(db.read_text(errors="replace")) if db.exists() else {}


def drift(entries, root):
    have = installed(root)
    return [f"{e.id[4:]}: locked {e.version}, installed {have.get(e.id[4:], 'nothing')}"
            for e in entries if have.get(e.id[4:]) != e.version]


def altered(entries, cache, root):
    """Files under root that differ from the (already verified) packages.  One
    that cannot be read is neither: refuse, and leave the rootfs alone."""
    bad = []
    for e in entries:
        with tarfile.open(Path(cache, e.file)) as tar:
            for m in tar:
                f = Path(root, m.name)
                if m.name.startswith(".") or m.isdir():     # .PKGINFO, .SIGN.*
                    continue
                try:
                    if m.issym():
                        same = f.is_symlink() and os.readlink(f) == m.linkname
                    else:
                        same = (f.is_file() and not f.is_symlink() and digest(f)[0] ==
                                hashlib.sha256(tar.extractfile(m).read()).hexdigest())
                except OSError as err:
                    raise Fail(REFUSED, f"{e.id[4:]}: cannot compare {f} with the packaged "
                                        f"file: {err.strerror or err}") from None
                if not same:
                    bad.append(f"{e.id[4:]}: /{m.name} is not the packaged file")
    return bad


@contextlib.contextmanager
def rootfs_lock(root):
    """Hold a cached rootfs, which every worktree on the machine shares, for one
    process at a time.  The lock file is next to the rootfs, which may be emptied
    or replaced under the lock, and is never deleted: a waiter would be left with
    the lock of a file that the next caller does not open.  It cannot go stale:
    the kernel releases an flock(2) lock when the last descriptor of that open
    file is closed, however its holders ended."""
    path = root.with_name(root.name + ".lock")
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "a") as f:
        try:
            fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            say(f"waiting for {path}: another process is using this rootfs")
            fcntl.flock(f, fcntl.LOCK_EX)
        yield f.fileno()


def reset_rootfs(root):
    """Empty a cached rootfs, keeping the repository keys and list."""
    old = root.with_name(root.name + ".stale")
    shutil.rmtree(old, ignore_errors=True)
    root.rename(old)
    Path(root, "etc/apk").mkdir(parents=True)
    for keep in ("etc/apk/keys", "etc/apk/repositories"):
        if Path(old, keep).exists():
            Path(old, keep).rename(Path(root, keep))
    shutil.rmtree(old)


def apk_add(lock, a):
    want = sorted({p for s in a.set for p in lock.roots(s)})
    if sorted(set(a.packages)) != want:
        raise Fail(REFUSED, f"set {'+'.join(a.set)}: these are not the root packages that "
                            f"{lock.path.name} records (root_of=)\n"
                            f"    expected: {' '.join(want)}\n"
                            f"    got:      {' '.join(sorted(set(a.packages)))}")
    root = Path(a.root).resolve()
    with rootfs_lock(root) as held:
        return install_set(lock, a, root, held)


def install_set(lock, a, root, held):
    """Install a locked set from verified files; the network is only used to
    fill the cache.  Nothing happens if the rootfs already holds the set, down to
    the contents of its files.  A rootfs with another version of a package (apk
    itself would not downgrade it) or an altered file is rebuilt; other sets that
    were in it are put back when their own script asks for them."""
    entries = [e for e in lock.entries if set(a.set) & set(e.many("sets"))]
    cache, tag = Path(a.cache).resolve(), "+".join(a.set)
    root.mkdir(exist_ok=True)       # apk needs it; the last holder may have removed it
    have = installed(root)
    if a.latest:
        done = set(a.packages) <= set(have)
    else:
        for e in entries:
            fetch(lock, e.id, cache / e.file, a.refresh, False)
        there = [e for e in entries if e.id[4:] in have]
        bad = drift(there, root) or altered(there, cache, root)
        if bad:
            say(f"rebuilding {root}: it does not match {lock.path.name}:\n    "
                + "\n    ".join(bad[:10] + [f"... {len(bad)} in all"] * (len(bad) > 10)))
            reset_rootfs(root)
        done = not bad and len(there) == len(entries)
    if done and not a.force:
        return {"set": tag, "root": str(root), "state": "installed"}
    with tempfile.TemporaryDirectory(prefix="astryx-apk-") as t:
        tool = Path(t, "apk-tools-static.apk")
        cached = cache / lock.need("apk-tools-static").file
        fetch(lock, "apk-tools-static", cached, a.refresh, False)
        with tarfile.open(cached) as tar, open(tool, "wb") as f:
            f.write(tar.extractfile("sbin/apk.static").read())
        tool.chmod(0o755)
        cmd = [str(tool), f"--root={root}", "--arch=x86_64", "--no-cache", "--no-progress"]
        # Package scripts need chroot, so they never ran for an ordinary user;
        # for a locked set they are off for everyone, and files stay as packaged.
        cmd += ["--no-scripts"] if a.no_scripts or not a.latest else []
        cmd += [] if Path(root, "lib/apk/db").exists() else ["--initdb"]
        if a.latest:
            say(f"WARNING: UNVERIFIED: --latest: installing whatever the mirror serves "
                f"today for {tag}; this image is not reproducible")
            for repo in sorted({e.url.rsplit("/", 2)[0] for e in entries}):
                cmd += ["--repository", repo]
            cmd += [f"--keys-dir={root}/etc/apk/keys", "add"]
        else:
            # A throw-away repository holding exactly the verified files.  Its
            # index is ours and unsigned, hence --allow-untrusted: the SHA-256
            # check above it is what authenticates the packages.
            repo = Path(t, "repo", "x86_64")
            repo.mkdir(parents=True)
            for e in entries:
                (repo / e.file).symlink_to(cache / e.file)
            r = subprocess.run([str(tool), "index", "--quiet", "--allow-untrusted",
                                "--rewrite-arch", "x86_64", "-o",
                                str(repo / "APKINDEX.tar.gz"), *map(str, repo.glob("*.apk"))],
                               stdout=sys.stderr, stderr=subprocess.PIPE, text=True,
                               errors="replace")
            if r.returncode:
                raise Fail(REFUSED, f"set {tag}: 'apk index' of its verified packages failed "
                                    f"(exit {r.returncode}); nothing was installed\n"
                                    f"    {r.stderr.strip()[-500:]}")
            cmd += ["--no-network", "--allow-untrusted", "--repositories-file=/dev/null",
                    f"--repository={repo.parent}", "add", "--upgrade"]
        # apk exits non-zero when it cannot chown or chroot (we are not root), so
        # what is installed decides, not the exit status.
        # It shares the lock, so that it is not left writing without one if we die.
        rc = subprocess.run(cmd + a.packages, stdout=sys.stderr, pass_fds=[held]).returncode
    have = installed(root)
    bad = ([p for p in a.packages if p not in have] if a.latest
           else drift(entries, root) or altered(entries, cache, root))
    if bad:
        raise Fail(REFUSED, f"set {tag} is not what {root} contains after the install "
                            f"(apk exit {rc}):\n    " + "\n    ".join(bad))
    return {"set": tag, "root": str(root), "state": "added", "verified": not a.latest,
            "versions": {p: have[p] for p in a.packages}}


def cmd_update_set(lock, a):
    """Resolve PKG..., or else the recorded root packages, against the live
    repositories in an empty rootfs, then hold and record every package of the
    closure.  Other sets are not resolved again; those that a version change may
    have broken are reported."""
    roots = sorted(set(a.packages or lock.roots(a.set)))
    with tempfile.TemporaryDirectory(prefix="astryx-apkset-") as t:
        key = lock.need("alpine-signing-key")
        fetch(lock, key.id, Path(t, "etc/apk/keys", key.file), False, False)
        tool = Path(t, "apk.static")
        cached = Path(a.cache, lock.need("apk-tools-static").file)
        fetch(lock, "apk-tools-static", cached, False, False)
        with tarfile.open(cached) as tar:
            tool.write_bytes(tar.extractfile("sbin/apk.static").read())
        tool.chmod(0o755)
        subprocess.run([str(tool), f"--root={t}", "--arch=x86_64", "--no-cache",
                        "--no-scripts", "--no-progress", "--initdb",
                        f"--keys-dir={t}/etc/apk/keys",
                        f"--repository={a.repo}/main", f"--repository={a.repo}/community",
                        "add", *roots], stdout=sys.stderr)
        closure = installed(t)
        missing = [p for p in roots if p not in closure]
        if missing:
            raise Fail(REFUSED, f"not resolvable: {missing}")
        repos = [(f"{a.repo}/{r}/x86_64", apk_index(f"{a.repo}/{r}/x86_64"))
                 for r in ("main", "community")]
        changed, fresh, bumped = [], {}, {}
        for name, version in sorted(closure.items()):
            repo, index = next((u, i) for u, i in repos if apk_db(i).get(name) == version)
            old = lock.find(f"apk:{name}")
            new = Entry(str(old)) if old else Entry(f"apk:{name} - - x://x/x")
            new.url = f"{repo}/{name}-{version}.apk"
            dest = Path(a.cache, new.file)
            if not dest.exists():
                dest.parent.mkdir(parents=True, exist_ok=True)
                try:
                    download(new.url, f"{dest}.part")
                except urllib.error.HTTPError as h:
                    raise Fail(NETWORK, f"update-set {a.set}: cannot fetch {new.id}: "
                                        f"{new.url}: HTTP {h.code}") from None
                os.replace(f"{dest}.part", dest)
            rc = subprocess.run([str(tool), f"--keys-dir={t}/etc/apk/keys", "verify", str(dest)],
                                stdout=subprocess.DEVNULL).returncode
            if rc:
                raise Fail(REFUSED, f"update-set {a.set}: {new.id}: 'apk verify' does not accept "
                                    f"the package (exit {rc})\n    file     {dest}\n"
                                    "    remove it to download it again")
            new.sha, new.size = digest(dest)
            if old:
                drop_mirrors(new, (old.url, old.sha, old.size))
            new.kv["origin"] = "held"
            new.kv["src"] = apk_db(index, "o:").get(name, name)
            if new.kv["src"] == name:
                del new.kv["src"]
            for k, v in (("sets", a.set), ("used_by", a.used_by), ("cache", a.record_cache)):
                new.kv[k] = ",".join(sorted(set(new.many(k)) | {v}))
            new.kv["root_of"] = ",".join(sorted(set(new.many("root_of")) - {a.set}
                                                | ({a.set} if name in roots else set())))
            if not old or old.sha != new.sha:
                changed.append({"id": new.id, "old": old and old.sha, "new": new.sha})
                bumped[new.src] = new.version
            fresh[new.id] = new
    others = []
    for e in lock.entries:
        if e.id.startswith("apk:") and e.id not in fresh:
            sets = [s for s in e.many("sets") if s != a.set]
            e.kv["sets"] = ",".join(sets)
            e.kv["root_of"] = ",".join(s for s in e.many("root_of") if s != a.set)
            others += [e] if sets else []
    lock.items = [i for i in lock.items
                  if not (isinstance(i, Entry) and i.id.startswith("apk:"))]
    lock.items += sorted(others + list(fresh.values()), key=lambda e: e.id)
    lock.save()
    # Sets that share a changed package, or hold another package built from the
    # same source at a different version (openssl wants exactly its own libssl3).
    ids = {c["id"] for c in changed if c["old"]}
    also = sorted({s for e in lock.entries if e.id.startswith("apk:")
                   and (e.id in ids or bumped.get(e.src, e.version) != e.version)
                   for s in e.many("sets")} - {a.set})
    if also:
        say(f"WARNING: run update-set for these sets too, they share what changed: {also}"
            "\n    (without a package list: their root packages are recorded)")
    emit({"set": a.set, "roots": roots, "packages": len(fresh), "changed": changed,
          "also_update": also})


# ── verify / update / lint ──────────────────────────────────────────────────

def cache_paths(e):
    for d in e.many("cache"):
        yield (Path(d).expanduser() if d.startswith("~") else REPO / d) / e.file


def cmd_verify(lock, a):
    rows = []
    for e in lock.entries:
        found = [(p, digest(p)) for p in cache_paths(e) if p.exists()]
        bad = [p for p, d in found if e.sha and d != (e.sha, e.size)]
        state = ("not-cached" if not found else "unpinned" if not e.sha
                 else "cached-wrong" if bad else "cached-correct")
        rows.append({"id": e.id, "state": state, "pinned": bool(e.sha),
                     "cached": [{"path": str(p), "sha256": d[0], "size": d[1]}
                                for p, d in found],
                     "expected": {"sha256": e.sha, "size": e.size}})
    counts = {}
    for r in rows:
        counts[r["state"]] = counts.get(r["state"], 0) + 1
    print(json.dumps({"counts": counts, "entries": rows}, indent=1))
    return REFUSED if counts.get("cached-wrong") else 0


def cmd_verify_sources(lock, a):
    """Does each source hold the file?  A slow one does, so every source gets the long
    timeout, and with no overall limit a run with a silent host can take minutes."""
    rows = []
    with tempfile.TemporaryDirectory(prefix="astryx-sources-") as t:
        for e in map(lock.need, a.ids):
            if not e.sha:
                raise Fail(REFUSED, f"{e.id}: no recorded digest to compare its source with")
            got = []
            for n, url in enumerate(e.sources):
                say(f"checking {url}")
                state, why = try_source(e, url, str(Path(t, "file")))
                kind = "locked" if not n else "derived" if url in e.derived else "mirror"
                got.append({"url": url, "kind": kind, "state": state, "reason": why})
            rows.append({"id": e.id, "sha256": e.sha, "size": e.size, "sources": got})
    states = {s["state"] for r in rows for s in r["sources"]}
    print(json.dumps({"ok": states == {"ok"}, "entries": rows}, indent=1))
    return REFUSED if states & {"mismatch", "gone"} else NETWORK if "unreachable" in states else 0


def drop_mirrors(e, old):
    """Forget the alternates of an entry whose URL or digest is no longer old's:
    they serve the old file.  Returns them."""
    had = e.many("mirror") if (e.url, e.sha, e.size) != old else []
    if had:
        del e.kv["mirror"]
        say(f"WARNING: {e.id}: alternates dropped, they are for the old file: {' '.join(had)}"
            f"\n    add mirror= for the new one and run verify-sources {e.id}")
    return had


def cmd_update(lock, a):
    e = lock.need(a.id)
    old = {"sha256": e.sha, "size": e.size, "url": e.url}
    url = a.url or e.url
    with tempfile.NamedTemporaryFile() as t:
        try:
            e.size = None
            retrieve(e, url, t.name)
        except urllib.error.HTTPError as h:
            raise Fail(REFUSED, f"{url}: HTTP {h.code}") from None
        e.sha, e.size = digest(t.name)
    e.url, e.kv["origin"] = url, "held"
    e.kv.pop("reason", None)
    dropped = drop_mirrors(e, (old["url"], old["sha256"], old["size"]))
    lock.save()
    emit({"id": e.id, "old": old, "new": {"sha256": e.sha, "size": e.size, "url": url},
          "dropped_mirrors": dropped})


def lint_lock(lock, root):
    bad, ids, urls, built, rooted = [], set(), set(), {}, {}
    for e in lock.entries:
        def err(msg, e=e):
            bad.append(f"{lock.path.name}: {e.id}: {msg}")
        if not re.fullmatch(r"[a-z0-9][\w.+:-]*", e.id):
            err("malformed id")
        if e.id in ids:
            err("duplicate id")
        # Two ranges of one remote file are two artefacts.
        if (e.url, e.kv.get("range")) in urls:
            err("duplicate url")
        ids.add(e.id)
        urls.add((e.url, e.kv.get("range")))
        if not re.fullmatch(r"https://[\w.-]+/\S+", e.url):
            err("url must be https")
        if set(e.kv) - set(KEYS):
            err(f"unknown keys {sorted(set(e.kv) - set(KEYS))}")
        if e.kv.get("origin") not in ORIGINS:
            err(f"origin must be one of {ORIGINS}")
        if (e.kv.get("origin") == "unpinned") != (e.sha is None):
            err("a missing digest and origin=unpinned go together")
        if e.sha is None and not e.kv.get("reason"):
            err("an unpinned entry needs reason=")
        if e.sha and not (re.fullmatch(r"[0-9a-f]{64}", e.sha) and (e.size or 0) > 0):
            err("need a lower-case hex sha256 and a positive size")
        if e.kv.get("unpack", "gzip") not in UNPACK:
            err(f"unpack must be one of {tuple(UNPACK)}")
        if "mirror" in e.kv:
            if not e.many("mirror"):
                err("mirror is empty")
            if not e.sha:
                err("mirror needs a recorded digest")
            if any(not re.fullmatch(r"https://[\w.-]+/\S+", u) for u in e.many("mirror")):
                err("mirror must be https")
            every = [e.url, *e.many("mirror"), *e.derived]
            if len(set(every)) < len(every):
                err("mirror repeats a source of this entry")
            if e.partial:
                err("mirror cannot be combined with range or unpack")
        if e.id.startswith("apk:") and not e.file.startswith(e.id[4:] + "-"):
            err("file name does not match the package")
        elif e.id.startswith("apk:"):
            other = built.setdefault(e.src, e)
            if other.version != e.version:
                sets = sorted(set(e.many("sets")) | set(other.many("sets")))
                err(f"version {e.version}, but {other.id} from the same source package "
                    f"is {other.version}: run update-set for each of {sets}")
        extra = sorted(set(e.many("root_of")) - set(e.many("sets")))
        if extra:
            err(f"root_of names sets it is not in: {extra}")
        if e.id.startswith("apk:"):
            for s in e.many("sets"):
                rooted[s] = rooted.get(s, False) or s in e.many("root_of")
        for need in ("used_by", "cache"):
            if not e.many(need):
                err(f"missing {need}=")
        for s in e.many("used_by"):
            p = Path(root, "scripts", s)
            if not p.is_file():
                err(f"used_by names a missing script: {s}")
            elif "upstream-fetch.py" not in p.read_text():
                err(f"used_by names a script that does not call the helper: {s}")
    return bad + [f"{lock.path.name}: no root packages recorded for set '{s}'"
                  for s, ok in sorted(rooted.items()) if not ok]


# Heuristics for "this line downloads something", applied to logical lines
# (backslash continuations joined, comment lines dropped).  This is a ratchet
# against accidents, not a security boundary.
RAW = [re.compile(p) for p in (
    r"""(?:^|[\s;&|(`"'!])(?:curl|wget|aria2c)(?:\s+(?:[-"'$]|\S*[./:])|["']\s+-)""",
    r"""/(?:curl|wget|aria2c)["']?\s+["']?(?:-\w|--\w|https?:)""",
    r"""["'](?:curl|wget|aria2c)["']\s*,""",
    r"\$\{\w+:-(?:curl|wget|aria2c)\}",
    r"\bapt(?:-get)?\b.*\s(?:download|source)\b",
    r"(?i:\bapk\b|\bapk[._]static\b|\bAPK_\w+).*\s(?:add|fetch)\s",
    r"\bgit(?:\s+-\S+(?:\s+[^-\s]\S*)?)*\s+clone\b",
    r"\bgh\s+(?:release|run)\s+download\b",
    r"\b(?:urlopen|urlretrieve|HTTPS?Connection|build_opener|opener\.open)\(",
    r"\brequests\.(?:get|post|put|request|Session)\(",
    r"\bpip3?\s+(?:install|download)\b",
)]


# A line that talks to this machine only: loopback as the host, no other URL.
LOOPBACK = r"(?:localhost|127\.0\.0\.1)(?=[:/])"
LOCAL = re.compile(rf"""(?:://|[\s"']){LOOPBACK}""")
REMOTE = re.compile(rf"://(?!{LOOPBACK})")


def raw_downloads(path):
    text = re.sub(r"\\\n", " ", path.read_text(errors="replace"))
    text = re.sub(r"command -v \S+", "", text)
    lines = [re.sub(r"\s#\s.*", "", ln).strip() for ln in text.splitlines()]
    return [ln for ln in lines if not ln.startswith("#")
            and not (LOCAL.search(ln) and not REMOTE.search(ln))
            and any(p.search(ln) for p in RAW)]


def is_script(p):
    if p.suffix in (".sh", ".py"):
        return True
    with open(p, "rb") as f:
        return f.read(2) == b"#!"


def lint_ratchet(root):
    root = Path(root)
    allow = json.loads((root / RATCHET_ALLOW).read_text())["allow"]
    files = [p for d in ("scripts", "tools") for p in sorted((root / d).rglob("*"))
             if p.is_file() and is_script(p)]
    files += [root / "build.sh", *sorted((root / ".github/workflows").glob("*.yml"))]
    bad, seen = [], set()
    for p in files:
        rel = p.relative_to(root).as_posix()
        if not p.is_file() or rel == "scripts/upstream-fetch.py":
            continue
        hits, rule = raw_downloads(p), allow.get(rel)
        if rule:
            seen.add(rel)
            if rule["count"] is not None and rule["count"] != len(hits):
                bad.append(f"{rel}: {len(hits)} raw download commands, "
                           f"{RATCHET_ALLOW} says {rule['count']}: " + " | ".join(hits))
        elif hits:
            bad += [f"{rel}: raw download, use scripts/upstream-fetch.py: {h[:160]}"
                    for h in hits]
    bad += [f"{RATCHET_ALLOW}: {f}: no such script" for f in allow if f not in seen]
    bad += [f"{RATCHET_ALLOW}: {f}: needs a reason" for f, r in allow.items()
            if not r.get("reason")]
    return bad


def cmd_lint(lock, a):
    bad = lint_lock(lock, a.root) + lint_ratchet(a.root)
    unpinned = [e.id for e in lock.entries if not e.sha]
    print(json.dumps({"ok": not bad, "entries": len(lock.entries),
                      "unpinned": unpinned, "problems": bad, "alternates": {
                          "recorded": sum(len(e.many("mirror")) for e in lock.entries),
                          "derived": sum(len(e.derived) for e in lock.entries),
                          "entries_without": sum(len(e.sources) == 1 for e in lock.entries)}},
                     indent=1))
    return 1 if bad else 0


# ── Command line ────────────────────────────────────────────────────────────

def cmd_get(lock, a):
    emit(fetch(lock, a.what, a.dest, a.refresh, a.allow_unpinned, a.unpack))


def cmd_get_set(lock, a):
    got = [fetch(lock, e.id, Path(a.cache, e.file), a.refresh, a.allow_unpinned)
           for e in lock.in_set(a.set)]
    if a.paths:
        print("\n".join(g["path"] for g in got))
    else:
        emit({"set": a.set, "files": got})


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--lock", default=LOCK, help="lock file (for tests)")
    sub = ap.add_subparsers(dest="cmd", required=True)

    def cmd(name, fn, *pos):
        p = sub.add_parser(name)
        p.set_defaults(fn=fn)
        for x in pos:
            p.add_argument(x)
        return p

    get, gset = cmd("get", cmd_get, "what"), cmd("get-set", cmd_get_set, "set")
    get.add_argument("--dest", required=True)
    get.add_argument("--unpack", choices=UNPACK, help="encoding of a URL not in the lock")
    gset.add_argument("--cache", required=True)
    gset.add_argument("--paths", action="store_true", help="print paths, one per line")
    add = cmd("apk-add", lambda lock, a: emit(apk_add(lock, a)))
    add.add_argument("--set", action="append", required=True)
    for opt in ("--root", "--cache"):
        add.add_argument(opt, required=True)
    for opt in ("--latest", "--force", "--no-scripts"):
        add.add_argument(opt, action="store_true")
    for p in (get, gset, add):
        p.add_argument("--refresh", action="store_true",
                       help="replace a cached file that does not match")
    for p in (get, gset):
        p.add_argument("--allow-unpinned", action="store_true", default=os.environ.get(
            "ASTRYXOS_FETCH_ALLOW_UNPINNED", "0") in ("1", "true"))
    cmd("verify", cmd_verify)
    cmd("verify-sources", cmd_verify_sources).add_argument("ids", nargs="+", metavar="ID")
    cmd("lint", cmd_lint).add_argument("--root", default=REPO)
    cmd("update", cmd_update, "id").add_argument("--url")
    uset = cmd("update-set", cmd_update_set, "set")
    for opt in ("--used-by", "--cache"):
        uset.add_argument(opt, required=True)
    uset.add_argument("--repo", default=ALPINE, help="Alpine release directory")
    add.add_argument("packages", nargs="+")
    uset.add_argument("packages", nargs="*")
    a = ap.parse_args(argv)
    if a.cmd == "update-set":
        home = str(Path.home())
        a.record_cache = a.cache.replace(home, "~", 1) if a.cache.startswith(home) else a.cache
    try:
        return a.fn(Lock(a.lock), a) or 0
    except Fail as f:
        say(f"ERROR: {f}")
        return f.code


if __name__ == "__main__":
    sys.exit(main())
