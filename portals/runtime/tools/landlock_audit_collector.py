#!/usr/bin/env python3
"""Read Linux audit multicast and publish worker-bound Landlock denials over a Unix socket."""
from __future__ import annotations

import base64
from collections import OrderedDict
import ctypes
from dataclasses import dataclass, field
import os
from pathlib import Path
import queue
import re
import socket
import socketserver
import struct
import subprocess
import sys
import tempfile
import time
import threading
from typing import Final

AUDIT_SECCOMP: Final = 1326
AUDIT_ACCESS: Final = 1423
AUDIT_DOMAIN: Final = 1424
NETLINK_AUDIT: Final = 9
HEADER: Final = struct.Struct("=IHHII")
PEER: Final = struct.Struct("=iii")
EVENT: Final = re.compile(rb"^audit\((\d{1,14})\.(\d{3}):(\d{1,20})\): ")
DOMAIN: Final = re.compile(rb"^domain=([a-f0-9]{1,16})(?: |$)")
OPERATION: Final = re.compile(rb"\bblockers=((?:fs|net|scope|namespace|capability)\.[a-z_]{1,35})(?:[, ]|$)")
PATH: Final = re.compile(rb'\bpath="([^"\x00]+)"(?: |$)')
PID: Final = re.compile(rb"\bpid=(\d+)(?: |$)")
SECCOMP_SYSCALL: Final = re.compile(rb"\bsyscall=(\d+)(?: |$)")
SECCOMP_ARCH: Final = re.compile(rb"\barch=((?:0x)?[0-9a-fA-F]{1,16})(?: |$)")
SECCOMP_CODE: Final = re.compile(rb"\bcode=((?:0x)?[0-9a-fA-F]{1,16})(?: |$)")
SECCOMP_IP: Final = re.compile(rb"\bip=((?:0x)?[0-9a-fA-F]{1,16})(?: |$)")
LIMIT: Final = 256
STARTUP_SECONDS: Final = 35


@dataclass(frozen=True, slots=True)
class ProcessIdentity:
    pid: int
    start: int
    parent: int
    uid: int

    @classmethod
    def capture(cls, pid: int) -> ProcessIdentity:
        proc = Path("/proc") / str(pid)
        first = cls.stat(proc)
        uid = proc.stat().st_uid
        second = cls.stat(proc)
        if first != second:
            raise OSError("process changed during audit registration")
        parent, start = second
        return cls(pid, start, parent, uid)

    @staticmethod
    def stat(proc: Path) -> tuple[int, int]:
        fields = (proc / "stat").read_text().rsplit(")", 1)[1].split()
        return int(fields[1]), int(fields[19])


@dataclass(slots=True)
class Watch:
    identity: ProcessIdentity
    canary: bytes
    domain: bytes | None = None
    subscriber: queue.Queue[bytes] | None = None


@dataclass(slots=True)
class Collector:
    watches: OrderedDict[bytes, Watch] = field(default_factory=OrderedDict)
    allocated: OrderedDict[bytes, int] = field(default_factory=OrderedDict)
    probes: OrderedDict[bytes, bytes] = field(default_factory=OrderedDict)
    lock: threading.Lock = field(default_factory=threading.Lock)
    sequence: int = 0
    failed: bool = False
    health_path: bytes | None = None
    health_event: threading.Event = field(default_factory=threading.Event)
    health_until: float = 0.0
    recent: OrderedDict[tuple[bytes, bytes], None] = field(default_factory=OrderedDict)

    def audit(self, source: socket.socket) -> None:
        try:
            while True:
                data, _, flags, peer = source.recvmsg(65536)
                if flags & socket.MSG_TRUNC:
                    raise OSError("audit record truncated")
                if peer[0] != 0:
                    continue
                length, kind, _, _, _ = HEADER.unpack_from(data)
                if not HEADER.size <= length <= len(data):
                    raise OSError("invalid audit datagram")
                line = data[HEADER.size:length].rstrip(b"\x00")
                with self.lock:
                    self.receive(kind, line)
        except (OSError, struct.error):
            with self.lock:
                self.failed = True

    def receive(self, kind: int, line: bytes) -> None:
        if kind == AUDIT_SECCOMP:
            self.receive_seccomp(line)
            return
        if kind not in (AUDIT_ACCESS, AUDIT_DOMAIN):
            return
        event = EVENT.match(line)
        if event is None:
            return
        line = line[event.end():]
        domain_field = DOMAIN.match(line)
        if domain_field is None:
            return
        domain = domain_field[1]
        if kind == AUDIT_DOMAIN:
            owner = PID.search(line)
            if b" status=allocated " in line and owner:
                self.remember(self.allocated, domain, int(owner[1]))
                if domain in self.probes:
                    self.bind(domain, self.probes.pop(domain))
            return
        path = PATH.search(line)
        if path:
            if path[1] == self.health_path:
                self.health_event.set()
                return
            if self.bind(domain, path[1]):
                return
        operation = OPERATION.search(line)
        if operation is None:
            return
        seconds, fraction, serial = event.groups()
        key = (domain, event[0])
        if key in self.recent:
            return
        self.remember(self.recent, key, None)
        self.sequence += 1
        millis = int(seconds) * 1000 + int(fraction)
        record = b"DENIED %d %d %s.%s:%s %s\n" % (self.sequence, millis, seconds, fraction, serial, operation[1])
        for watch in self.watches.values():
            if watch.domain == domain and watch.subscriber is not None:
                self.emit(watch, record)

    def receive_seccomp(self, line: bytes) -> None:
        event = EVENT.match(line)
        if event is None:
            return
        body = line[event.end():]
        pid_match = PID.search(body)
        syscall_match = SECCOMP_SYSCALL.search(body)
        arch_match = SECCOMP_ARCH.search(body)
        code_match = SECCOMP_CODE.search(body)
        ip_match = SECCOMP_IP.search(body)
        if None in (pid_match, syscall_match, arch_match, code_match, ip_match):
            return
        assert pid_match and syscall_match and arch_match and code_match and ip_match
        pid = int(pid_match[1])
        seconds, fraction, serial = event.groups()
        key = (b"seccomp:%d" % pid, event[0])
        if key in self.recent:
            return
        self.remember(self.recent, key, None)
        self.sequence += 1
        millis = int(seconds) * 1000 + int(fraction)
        record = b"DENIED_SECCOMP %d %d %s.%s:%s syscall=%s arch=%s code=%s ip=%s\n" % (
            self.sequence,
            millis,
            seconds,
            fraction,
            serial,
            syscall_match[1],
            arch_match[1],
            code_match[1],
            ip_match[1],
        )
        for watch in self.watches.values():
            if (
                watch.domain is not None
                and watch.identity.pid == pid
                and watch.subscriber is not None
                and self.alive(watch.identity)
            ):
                self.emit(watch, record)

    def bind(self, domain: bytes, path: bytes) -> bool:
        for watch in self.watches.values():
            if path != watch.canary or watch.domain is not None:
                continue
            if domain not in self.allocated:
                self.remember(self.probes, domain, path)
                return True
            if self.allocated[domain] == watch.identity.pid and self.alive(watch.identity):
                watch.domain = domain
                self.emit(watch, b"BOUND\n")
            return True
        return False

    @staticmethod
    def emit(watch: Watch, message: bytes) -> None:
        subscriber = watch.subscriber
        if subscriber is not None:
            try:
                subscriber.put_nowait(message)
            except queue.Full:
                watch.subscriber = None

    @staticmethod
    def alive(identity: ProcessIdentity) -> bool:
        try:
            return ProcessIdentity.capture(identity.pid) == identity
        except (OSError, ValueError, IndexError):
            return False

    @staticmethod
    def remember[K, V](cache: OrderedDict[K, V], key: K, value: V) -> None:
        cache[key] = value
        cache.move_to_end(key)
        if len(cache) > LIMIT:
            cache.popitem(last=False)

    def register(self, worker: bytes, mode: bytes, identity: ProcessIdentity, path: bytes, subscriber: queue.Queue[bytes]) -> Watch:
        with self.lock:
            if self.failed or time.monotonic() >= self.health_until:
                raise OSError("audit multicast unavailable")
            prior = self.watches.get(worker)
            if prior is not None or mode == b"RESUME":
                if prior is None or prior.identity != identity or prior.canary != path:
                    raise OSError("worker audit binding unavailable")
                prior.subscriber = subscriber
                if prior.domain is not None:
                    subscriber.put_nowait(b"BOUND\n")
                return prior
            if prior is not None or len(self.watches) >= LIMIT:
                for key in list(self.watches):
                    if not self.alive(self.watches[key].identity):
                        del self.watches[key]
                if worker in self.watches or len(self.watches) >= LIMIT:
                    raise OSError("audit registration already exists or reached capacity")
            watch = Watch(identity, path, subscriber=subscriber)
            self.watches[worker] = watch
            return watch


class Client(socketserver.StreamRequestHandler):
    def handle(self) -> None:
        self.request.settimeout(2)
        server = self.server
        if not isinstance(server, AuditServer):
            raise TypeError("expected AuditServer")
        try:
            parent, uid, _ = PEER.unpack(self.request.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, PEER.size))
            if uid != server.client_uid:
                return
            frame = self.rfile.readline(512)
            if not frame.endswith(b"\n"):
                return
            version, mode, worker, raw_pid, raw_path = frame.split()
            if version != b"PORTAL-LANDLOCK-1" or mode not in (b"WATCH", b"RESUME"):
                return
            if not re.fullmatch(rb"[0-9a-f-]{36}", worker):
                return
            path = base64.b64decode(raw_path + b"=" * (-len(raw_path) % 4), altchars=b"-_", validate=True)
            if not re.fullmatch(rb"/[a-zA-Z0-9/_.-]+/audit-" + worker, path):
                return
            identity = ProcessIdentity.capture(int(raw_pid))
            if identity.parent != parent or identity.uid != uid:
                return
            self.serve_watch(server.collector, worker, mode, identity, path)
        except (OSError, ValueError, IndexError):
            return

    def serve_watch(self, collector: Collector, worker: bytes, mode: bytes, identity: ProcessIdentity, path: bytes) -> None:
        subscriber: queue.Queue[bytes] = queue.Queue(maxsize=LIMIT)
        watch = collector.register(worker, mode, identity, path, subscriber)
        try:
            self.request.sendall(b"WATCHING\n")
            self.request.sendall(subscriber.get(timeout=STARTUP_SECONDS))
            while Collector.alive(identity):
                with collector.lock:
                    if collector.failed or time.monotonic() >= collector.health_until or watch.subscriber is not subscriber:
                        break
                try:
                    record = subscriber.get(timeout=0.5)
                except queue.Empty:
                    record = b"LIVE\n"
                self.request.sendall(record)
        except queue.Empty:
            return
        finally:
            with collector.lock:
                if watch.subscriber is subscriber:
                    watch.subscriber = None


class AuditServer(socketserver.ThreadingUnixStreamServer):
    daemon_threads = True

    def __init__(self, path: str, collector: Collector, client_uid: int) -> None:
        self.collector = collector
        self.client_uid = client_uid
        self.connection_limit = threading.BoundedSemaphore(LIMIT)
        super().__init__(path, Client)

    def process_request(self, request: socket.socket, client_address: str) -> None:
        if self.connection_limit.acquire(blocking=False):
            super().process_request(request, client_address)
        else:
            self.shutdown_request(request)

    def process_request_thread(self, request: socket.socket, client_address: str) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.connection_limit.release()


def trigger_health_denial(path: str) -> None:
    if os.uname().machine not in ("x86_64", "aarch64"):
        sys.exit("Unsupported Landlock audit collector architecture")
    libc = ctypes.CDLL(None, use_errno=True)
    read_file = ctypes.c_uint64(1 << 2)
    ruleset = libc.syscall(444, ctypes.byref(read_file), ctypes.sizeof(read_file), 0)
    if ruleset < 0:
        sys.exit(1)
    try:
        if libc.prctl(38, 1, 0, 0, 0) != 0 or libc.syscall(446, ruleset, 0) != 0:
            sys.exit(1)
    finally:
        os.close(ruleset)
    try:
        with open(path, "rb"):
            sys.exit(1)
    except PermissionError:
        pass


def verify_audit_health(collector: Collector, directory: Path) -> None:
    while not collector.failed:
        with tempfile.NamedTemporaryFile(dir=directory, prefix="probe-") as probe:
            with collector.lock:
                collector.health_event.clear()
                collector.health_path = os.fsencode(probe.name)
            try:
                result = subprocess.run([sys.executable, __file__, "--health-probe", probe.name],
                                        check=False, timeout=1, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                healthy = result.returncode == 0 and collector.health_event.wait(timeout=1)
            except (OSError, subprocess.TimeoutExpired):
                healthy = False
            with collector.lock:
                collector.health_path = None
                collector.health_until = time.monotonic() + 4 if healthy else 0
        time.sleep(1)


def main() -> None:
    if len(sys.argv) == 3 and sys.argv[1] == "--health-probe":
        trigger_health_denial(sys.argv[2])
        return
    if len(sys.argv) != 4:
        sys.exit("Usage: landlock_audit_collector.py SOCKET CLIENT_UID SOCKET_GID")
    path = Path(sys.argv[1])
    if not path.is_absolute():
        sys.exit("The collector socket path must be absolute")
    client_uid, socket_gid = map(int, sys.argv[2:])
    with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, NETLINK_AUDIT) as source:
        source.bind((0, 1))
        collector = Collector()
        threading.Thread(target=collector.audit, args=(source,), daemon=True).start()
        os.umask(0o077)
        with tempfile.TemporaryDirectory(prefix="portal-audit-") as health_dir, AuditServer(str(path), collector, client_uid) as server:
            threading.Thread(target=verify_audit_health, args=(collector, Path(health_dir)), daemon=True).start()
            try:
                os.chown(path, -1, socket_gid)
                path.chmod(0o660)
                server.serve_forever()
            finally:
                path.unlink()


if __name__ == "__main__":
    main()
