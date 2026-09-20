"""Transports: run commands on a host (local or over ssh) and move bytes between hosts.

Design rules, each learned the hard way:
  * stdin is NEVER inherited. A command that does not need input gets /dev/null.
    (An ssh that inherits stdin will silently swallow a piped script.)
  * There is exactly one byte-moving primitive (`pipe_to`), so every transfer goes
    through the same timeout handling and the same verification in copy.py.
  * All hashing is sha256 via `sha256sum` on the host that holds the file.
"""
import shlex
import subprocess
import tempfile
from dataclasses import dataclass

SSH_OPTS = ["-o", "BatchMode=yes", "-o", "ConnectTimeout=15",
            "-o", "ServerAliveInterval=15", "-o", "ServerAliveCountMax=8"]


@dataclass
class Result:
    rc: int
    out: bytes = b""
    err: bytes = b""
    timed_out: bool = False

    @property
    def ok(self):
        return self.rc == 0 and not self.timed_out

    def text(self):
        return self.out.decode("utf-8", "surrogateescape")

    def errtext(self):
        return self.err.decode("utf-8", "replace").strip()


class TransferError(Exception):
    pass


class ItemTimeout(TransferError):
    pass


def _dec(b):
    return b.decode("utf-8", "surrogateescape")


class Transport:
    kind = "abstract"

    def __init__(self, host):
        self.host = host

    def identity(self):
        return f"{self.kind}:{self.host}"

    def _argv(self, argv):
        raise NotImplementedError

    # ---- low level -------------------------------------------------
    def run(self, argv, timeout=120, input_bytes=None):
        full = self._argv(argv)
        kw = {"stdout": subprocess.PIPE, "stderr": subprocess.PIPE, "timeout": timeout}
        if input_bytes is None:
            kw["stdin"] = subprocess.DEVNULL          # never inherit stdin
        else:
            kw["input"] = input_bytes
        try:
            p = subprocess.run(full, **kw)
            return Result(p.returncode, p.stdout, p.stderr)
        except subprocess.TimeoutExpired as e:
            return Result(124, e.stdout or b"", e.stderr or b"", True)
        except OSError as e:
            return Result(127, b"", str(e).encode())

    def sh(self, script, *args, timeout=120, input_bytes=None):
        return self.run(["sh", "-c", script, "_", *args], timeout=timeout, input_bytes=input_bytes)

    def popen(self, argv, **kw):
        return subprocess.Popen(self._argv(argv), **kw)

    # ---- high level ------------------------------------------------
    def which(self, cmd):
        return self.sh('command -v "$1" >/dev/null 2>&1', cmd, timeout=30).ok

    def stat(self, path):
        r = self.run(["stat", "-c", "%s|%Y|%a|%F", "--", path], timeout=60)
        if not r.ok:
            return None
        s, m, mode, typ = r.text().strip().split("|", 3)
        return {"size": int(s), "mtime": int(m), "mode": mode, "type": typ}

    def exists(self, path):
        return self.sh('test -e "$1" || test -L "$1"', path, timeout=60).ok

    def readlink(self, path):
        r = self.run(["readlink", "--", path], timeout=60)
        return r.text().rstrip("\n") if r.ok else None

    def sha256(self, path, timeout=3600):
        r = self.run(["sha256sum", "--", path], timeout=timeout)
        if r.timed_out:
            raise ItemTimeout(f"hashing {path} exceeded {timeout}s")
        if not r.ok or not r.out:
            return None
        return _dec(r.out.split(b" ", 1)[0]).lstrip("\\")

    def sha256_many(self, paths, timeout=3600, batch=400):
        """{path: sha256} for every readable path. Unreadable paths are simply absent."""
        out = {}
        paths = list(paths)
        for i in range(0, len(paths), batch):
            chunk = paths[i:i + batch]
            data = b"\0".join(p.encode("utf-8", "surrogateescape") for p in chunk) + b"\0"
            r = self.run(["xargs", "-0", "sha256sum", "-z", "--"], timeout=timeout, input_bytes=data)
            if r.timed_out:
                raise ItemTimeout(f"hashing a batch of {len(chunk)} files exceeded {timeout}s")
            for rec in r.out.split(b"\0"):
                if not rec:
                    continue
                h, _, p = rec.partition(b"  ")
                out[_dec(p)] = _dec(h)
        return out

    def list_tree(self, root, exclude=(), timeout=1800):
        """Entries under root without crossing mounts: dicts {t,s,m,o,p,l}."""
        argv = ["find", root, "-xdev"]
        if exclude:
            argv += ["("]
            for i, e in enumerate(exclude):
                if i:
                    argv += ["-o"]
                argv += ["-path", e]
            argv += [")", "-prune", "-o"]
        argv += ["-printf", "%y\\0%s\\0%T@\\0%m\\0%p\\0%l\\0"]
        r = self.run(argv, timeout=timeout)
        if r.timed_out:
            raise ItemTimeout(f"listing {root} exceeded {timeout}s")
        parts = r.out.split(b"\0")
        entries = []
        for i in range(0, len(parts) - 5, 6):
            t, s, m, o, p, l = parts[i:i + 6]
            entries.append({"t": _dec(t), "s": int(s or 0), "m": int(float(m or 0)),
                            "o": _dec(o), "p": _dec(p), "l": _dec(l)})
        return entries, r

    def mkdir_p(self, path, mode=None):
        r = self.run(["mkdir", "-p", "--", path], timeout=60)
        if r.ok and mode:
            self.run(["chmod", mode, "--", path], timeout=60)
        return r.ok

    def rename_noclobber(self, src, dst):
        r = self.sh('if [ -e "$2" ] || [ -L "$2" ]; then exit 3; fi; mv -- "$1" "$2"', src, dst, timeout=120)
        return r.ok

    def remove(self, path):
        return self.run(["rm", "-f", "--", path], timeout=120).ok

    def set_mtime(self, path, epoch):
        return self.run(["touch", "-d", f"@{int(epoch)}", "--", path], timeout=60).ok

    def chmod(self, path, mode):
        return self.run(["chmod", str(mode), "--", path], timeout=60).ok

    def symlink(self, target, path):
        return self.run(["ln", "-s", "--", target, path], timeout=60).ok

    def write_bytes(self, path, data):
        return self.sh('cat > "$1"', path, input_bytes=data, timeout=300).ok

    def read_bytes(self, path, timeout=300):
        r = self.run(["cat", "--", path], timeout=timeout)
        return r.out if r.ok else None

    def temp_dir(self):
        r = self.sh('mktemp -d "${TMPDIR:-/tmp}/stagex.XXXXXX"', timeout=60)
        return r.text().strip() if r.ok else None

    # ---- the one byte-moving primitive -----------------------------
    def pipe_to(self, src_argv, dst, dst_path, timeout):
        """Run src_argv on this host and stream its stdout into dst_path on `dst`."""
        with tempfile.TemporaryFile() as e1, tempfile.TemporaryFile() as e2:
            p1 = self.popen(src_argv, stdout=subprocess.PIPE, stderr=e1, stdin=subprocess.DEVNULL)
            p2 = dst.popen(["sh", "-c", 'cat > "$1"', "_", dst_path],
                           stdin=p1.stdout, stdout=subprocess.DEVNULL, stderr=e2)
            p1.stdout.close()
            try:
                p2.wait(timeout=timeout)
                p1.wait(timeout=60)
            except subprocess.TimeoutExpired:
                for p in (p1, p2):
                    try:
                        p.kill()
                        p.wait(timeout=10)
                    except Exception:
                        pass
                raise ItemTimeout(f"transfer to {dst_path} exceeded {timeout}s")
            e1.seek(0)
            e2.seek(0)
            if p1.returncode != 0 or p2.returncode != 0:
                raise TransferError(
                    f"source rc={p1.returncode} [{e1.read().decode('utf-8','replace').strip()[:300]}] "
                    f"dest rc={p2.returncode} [{e2.read().decode('utf-8','replace').strip()[:300]}]")

    def transfer_to(self, src_path, dst, dst_path, timeout):
        """Copy src_path (on this host) to dst_path (on dst). Caller verifies by hash."""
        if self.identity() == dst.identity():
            r = self.run(["cp", "-p", "--", src_path, dst_path], timeout=timeout)
            if r.timed_out:
                raise ItemTimeout(f"copy to {dst_path} exceeded {timeout}s")
            if not r.ok:
                raise TransferError(f"cp failed: {r.errtext()[:300]}")
            return
        self.pipe_to(["cat", "--", src_path], dst, dst_path, timeout)


class LocalTransport(Transport):
    kind = "local"

    def __init__(self):
        super().__init__("local")

    def _argv(self, argv):
        return list(argv)


class SshTransport(Transport):
    kind = "ssh"

    def __init__(self, host):
        if host.startswith("-"):
            raise ValueError(f"refusing suspicious ssh host {host!r}")
        super().__init__(host)

    def _argv(self, argv):
        return ["ssh", *SSH_OPTS, self.host, shlex.join(argv)]


def make_transport(host):
    return LocalTransport() if host in ("local", "localhost", "", None) else SshTransport(host)
