"""Lazy MCP server lifecycle for ORBITAL (T3 Code 0.1.18 lazy-start borrow).

Registering a server spawns nothing. The child process starts on first
``ensure_started()`` only, concurrent first use is single-flight, idle
servers are reaped, and spawn failures back off exponentially with honest
state. This module never enables the executor and has no autostart path:
import and registration are side-effect free, so idle memory stays at zero
child processes until real use.

Tray/background persistence: ORBITAL runs headless under systemd on Oracle,
so there is no tray. Background persistence is the systemd unit itself; on
restart every MCP server returns to ``stopped`` and lazy-starts again on
first use, which is the desired idle state.
"""
import os
import signal
import subprocess
import threading
import time


class LazyMcpError(Exception):
    def __init__(self, msg, retry_after=None):
        super().__init__(msg)
        self.retry_after = retry_after


def _rss_bytes(pid):
    try:
        with open(f"/proc/{int(pid)}/status") as fh:
            for line in fh:
                if line.startswith("VmRSS:"):
                    return int(line.split()[1]) * 1024
    except (OSError, ValueError, IndexError):
        pass
    return None


class _Server:
    __slots__ = ("name", "argv", "idle_timeout", "lock", "proc", "state",
                 "started_at", "last_used", "spawn_count", "failures",
                 "backoff_until", "last_error", "active")

    def __init__(self, name, argv, idle_timeout):
        self.name = name
        self.argv = argv
        self.idle_timeout = idle_timeout
        self.lock = threading.Lock()
        self.proc = None
        self.state = "stopped"  # stopped|running|failed
        self.started_at = None
        self.last_used = None
        self.spawn_count = 0
        self.failures = 0
        self.backoff_until = 0.0
        self.last_error = None
        self.active = 0


class LazyMcpManager:
    def __init__(self, clock=time.monotonic, popen=subprocess.Popen,
                 backoff_base=1.0, backoff_cap=60.0, term_grace=3.0,
                 killpg=os.killpg):
        self._clock = clock
        self._popen = popen
        self._backoff_base = backoff_base
        self._backoff_cap = backoff_cap
        self._term_grace = term_grace
        self._killpg = killpg
        self._servers = {}
        self._mu = threading.Lock()

    def register(self, name, argv, idle_timeout=300.0):
        if not isinstance(name, str) or not name.strip():
            raise ValueError("name required")
        if (not isinstance(argv, (list, tuple)) or not argv
                or not all(isinstance(a, str) and a for a in argv)):
            raise ValueError("argv must be a non-empty list of strings")
        if idle_timeout is not None and idle_timeout <= 0:
            raise ValueError("idle_timeout must be positive or None")
        with self._mu:
            if name in self._servers:
                raise ValueError(f"duplicate MCP server: {name}")
            self._servers[name] = _Server(name, list(argv), idle_timeout)
        return name

    def _get(self, name):
        with self._mu:
            srv = self._servers.get(name)
        if srv is None:
            raise LazyMcpError(f"unknown MCP server: {name}")
        return srv

    def _alive(self, srv):
        return srv.proc is not None and srv.proc.poll() is None

    def ensure_started(self, name):
        """First use spawns; later use reuses. Returns the child process."""
        srv = self._get(name)
        with srv.lock:  # single-flight: concurrent first use spawns once
            return self._ensure_started_locked(srv, name)

    def _ensure_started_locked(self, srv, name):
            now = self._clock()
            if self._alive(srv):
                srv.last_used = now
                return srv.proc
            if srv.proc is not None:  # leader died; group may live on
                if not self._terminate(srv):
                    raise LazyMcpError(
                        f"MCP server {name} cleanup unproven",
                        retry_after=self._backoff_base)
                srv.last_error = "process exited"
            if now < srv.backoff_until:
                raise LazyMcpError(
                    f"MCP server {name} in spawn backoff",
                    retry_after=srv.backoff_until - now)
            try:
                proc = self._popen(
                    srv.argv, stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                    start_new_session=True)
            except OSError as exc:
                srv.failures += 1
                srv.state = "failed"
                srv.last_error = f"spawn failed: {exc.__class__.__name__}"
                delay = min(self._backoff_cap,
                            self._backoff_base * (2 ** (srv.failures - 1)))
                srv.backoff_until = now + delay
                raise LazyMcpError(srv.last_error, retry_after=delay)
            srv.proc = proc
            srv.state = "running"
            srv.started_at = now
            srv.last_used = now
            srv.spawn_count += 1
            srv.failures = 0
            srv.backoff_until = 0.0
            srv.last_error = None
            return proc

    def touch(self, name):
        srv = self._get(name)
        with srv.lock:
            if self._alive(srv):
                srv.last_used = self._clock()

    def acquire(self, name):
        """Active-use lease: reap never kills a server in use, however
        long the operation runs. Release refreshes the idle clock."""
        import contextlib
        srv = self._get(name)

        @contextlib.contextmanager
        def lease():
            # Spawn/reuse + active reservation in ONE lock transaction:
            # no tick can reap between start and reservation.
            with srv.lock:
                srv.active += 1
                try:
                    proc = self._ensure_started_locked(srv, name)
                except BaseException:
                    srv.active -= 1  # rollback reservation on failure
                    raise
            try:
                yield proc
            finally:
                with srv.lock:
                    srv.active -= 1
                    if self._alive(srv):
                        srv.last_used = self._clock()
        return lease()

    def tick(self):
        """Explicit lifecycle housekeeping (owned worker calls this;
        read paths never reap)."""
        return self.reap_idle()

    def _group_alive(self, pid):
        try:
            self._killpg(pid, 0)
            return True
        except ProcessLookupError:
            return False
        except PermissionError:
            return True
        except OSError:
            return False

    def _terminate(self, srv):
        """Kill whole process group; ownership kept until cleanup proven.
        Returns True only when leader and group are gone."""
        proc = srv.proc
        if proc is None:
            srv.state = "stopped"
            return True
        for pipe in (getattr(proc, "stdin", None),
                     getattr(proc, "stdout", None)):
            try:
                if pipe:
                    pipe.close()
            except OSError:
                pass
        for sig in (signal.SIGTERM, signal.SIGKILL):
            if proc.poll() is None or self._group_alive(proc.pid):
                try:
                    self._killpg(proc.pid, sig)
                except (OSError, ProcessLookupError):
                    if proc.poll() is None:
                        try:
                            proc.terminate() if sig == signal.SIGTERM \
                                else proc.kill()
                        except OSError:
                            pass
            try:
                proc.wait(timeout=self._term_grace)
            except subprocess.TimeoutExpired:
                continue
            if not self._group_alive(proc.pid):
                srv.proc = None
                srv.state = "stopped"
                srv.started_at = None
                return True
            # Leader gone but helpers remain: brief settle, then escalate.
            deadline = time.monotonic() + self._term_grace
            while time.monotonic() < deadline:
                if not self._group_alive(proc.pid):
                    srv.proc = None
                    srv.state = "stopped"
                    srv.started_at = None
                    return True
                time.sleep(0.02)
        srv.state = "failed"
        srv.last_error = "cleanup unproven: process group still alive"
        return False

    def stop(self, name):
        srv = self._get(name)
        with srv.lock:
            self._terminate(srv)

    def reap_idle(self):
        """Stop servers idle past their timeout. Returns reaped names."""
        now = self._clock()
        reaped = []
        with self._mu:
            servers = list(self._servers.values())
        for srv in servers:
            if srv.idle_timeout is None:
                continue
            with srv.lock:
                if (srv.active == 0 and srv.proc is not None
                        and srv.last_used is not None
                        and now - srv.last_used >= srv.idle_timeout):
                    if self._terminate(srv):
                        reaped.append(srv.name)
        return reaped

    def stop_all(self):
        with self._mu:
            servers = list(self._servers.values())
        for srv in servers:
            with srv.lock:
                self._terminate(srv)

    def status(self):
        """Names/state only — argv and env are never projected."""
        now = self._clock()
        out = []
        with self._mu:
            servers = list(self._servers.values())
        for srv in servers:
            with srv.lock:
                alive = self._alive(srv)
                state = srv.state
                if srv.proc is not None and not alive:
                    state = ("stopping" if self._group_alive(srv.proc.pid)
                             else "stopped")
                out.append({
                    "name": srv.name,
                    "state": state,
                    "pid": srv.proc.pid if alive else None,
                    "spawn_count": srv.spawn_count,
                    "failures": srv.failures,
                    "idle_seconds": (round(now - srv.last_used, 1)
                                     if alive and srv.last_used is not None
                                     else None),
                    "idle_timeout": srv.idle_timeout,
                    "rss_bytes": _rss_bytes(srv.proc.pid) if alive else None,
                    "backoff_seconds": (round(srv.backoff_until - now, 1)
                                        if now < srv.backoff_until else 0),
                    "last_error": srv.last_error, "active": srv.active,
                })
        return {"servers": out,
                "running": sum(1 for s in out if s["state"] == "running")}
