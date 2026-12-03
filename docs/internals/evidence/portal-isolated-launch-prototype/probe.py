import os
import signal
import socket
import struct
import subprocess
import sys
import time
from pathlib import Path

WORKER_UID = 61297
REQUEST = bytes.fromhex("4d575031010000000000000100000001000000040100000070696e67")
RESPONSE = bytes.fromhex("4d575031020000000000000100000001000000040000000070696e67")


def serve(directory: Path, expected_uid: int) -> None:
    with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as listener:
        listener.bind(str(directory / "launch.sock"))
        (directory / "launch.sock").chmod(0o666)
        listener.listen(2)
        listener.settimeout(20)
        peer, _ = listener.accept()
        with peer:
            _, uid, _ = struct.unpack("3i", peer.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
            if uid == expected_uid:
                raise RuntimeError("negative control used the allowed identity")
            peer.sendall(b"denied")
        peer, _ = listener.accept()
        with peer:
            peer.settimeout(15)
            broker_pid, uid, _ = struct.unpack("3i", peer.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
            if uid != expected_uid or peer.recv(64) != b"fixed-fixture":
                raise RuntimeError("unauthorized launch request")
            broker_end, worker_end = socket.socketpair()
            with broker_end, worker_end:
                worker = subprocess.Popen(
                    ["/usr/bin/unshare", "--fork", "--pid", "--mount-proc", "--propagation", "private",
                     "--kill-child", "--", "/usr/bin/setpriv", "--reuid", str(WORKER_UID),
                     "--regid", str(WORKER_UID), "--clear-groups", "--bounding-set=-all", "--no-new-privs",
                     "/usr/bin/java", "--enable-native-access=ALL-UNNAMED", "-cp", str(directory),
                     "Fixture", str(directory / "fixture.so"), str(broker_pid)],
                    stdin=worker_end, stdout=worker_end, cwd=directory,
                    env={"PATH": "/usr/bin:/bin", "LANG": "C"},
                )
                worker_end.close()
                with worker:
                    pidfd = None
                    try:
                        peer.sendmsg([b"accepted"], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, struct.pack("i", broker_end.fileno()))])
                        broker_end.close()
                        if peer.recv(32) != b"fixture-passed":
                            raise RuntimeError("worker did not pass the protocol control")
                        children = Path(f"/proc/{worker.pid}/task/{worker.pid}/children").read_text().split()
                        if len(children) != 1:
                            raise RuntimeError("cannot attribute a unique namespace child")
                        proc = Path("/proc", children[0])
                        pidfd = os.pidfd_open(int(proc.name))
                        status = dict(line.split(":", 1) for line in (proc / "status").read_text().splitlines() if ":" in line)
                        if (proc / "exe").resolve().name != "java" or status["NSpid"].split() != [proc.name, "1"]:
                            raise RuntimeError("wrong JVM PID identity")
                        if any(status[key].split() != [str(WORKER_UID)] * 4 for key in ("Uid", "Gid")):
                            raise RuntimeError("worker credentials differ from the lease")
                        if status["Groups"].split() or int(status["CapEff"].strip(), 16) != 0:
                            raise RuntimeError("worker retained groups or effective capabilities")
                        if os.readlink(proc / "ns/pid") == os.readlink(f"/proc/{broker_pid}/ns/pid"):
                            raise RuntimeError("broker and worker share a PID namespace")
                        print(f"broker PID {broker_pid}, worker PID {proc.name}/1, worker UID/GID {WORKER_UID}", flush=True)
                        peer.sendall(b"observed")
                        if peer.recv(16):
                            raise RuntimeError("expected broker disconnect")
                    finally:
                        if pidfd is not None:
                            try:
                                signal.pidfd_send_signal(pidfd, signal.SIGKILL)
                            finally:
                                os.close(pidfd)
                        else:
                            worker.kill()
                        worker.wait(timeout=5)
                    for _ in range(50):
                        if not proc.exists():
                            break
                        time.sleep(0.1)
                    if proc.exists():
                        raise RuntimeError("worker remained after service cleanup")
                    print("WORKER_RETIRED_AFTER_DISCONNECT", flush=True)


def client(directory: Path, negative: bool) -> None:
    with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as control:
        control.settimeout(12)
        control.connect(str(directory / "launch.sock"))
        _, server_uid, _ = struct.unpack("3i", control.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
        if server_uid != 0:
            raise RuntimeError("broker connected to an unexpected service identity")
        if negative:
            if control.recv(64) != b"denied":
                raise RuntimeError("unauthorized broker was not denied")
            print("UNAUTHORIZED_BROKER_DENIED")
            return
        control.sendall(b"fixed-fixture")
        data, fds, flags, _ = socket.recv_fds(control, 32, 1, socket.MSG_CMSG_CLOEXEC)
        if data != b"accepted" or len(fds) != 1 or flags & socket.MSG_CTRUNC:
            raise RuntimeError("missing exclusive worker endpoint")
        with socket.socket(fileno=fds[0]) as channel:
            channel.settimeout(10)
            with channel.makefile("rb", buffering=0) as frames:
                if frames.read(1) != b"\x01":
                    raise RuntimeError("worker did not report its private procfs")
                channel.sendall(REQUEST)
                if frames.read(1) != b"\x02":
                    raise RuntimeError("worker did not accept the Portal header")
                read_fd, write_fd = os.pipe()
                with os.fdopen(read_fd, "rb") as reader, os.fdopen(write_fd, "wb", buffering=0) as writer:
                    writer.write(b"X")
                    socket.send_fds(channel, [b"\x00"], [reader.fileno()])
                response = b""
                while len(response) < len(RESPONSE):
                    fragment = frames.read(len(RESPONSE) - len(response))
                    if not fragment:
                        raise RuntimeError("truncated Portal response")
                    response += fragment
                if response != RESPONSE:
                    raise RuntimeError("wrong Portal response")
            control.sendall(b"fixture-passed")
            if control.recv(32) != b"observed":
                raise RuntimeError("service failed external process observation")
            print("FRAME_AND_DESCRIPTOR_ROUND_TRIP_OK", flush=True)
            control.shutdown(socket.SHUT_RDWR)
            if channel.recv(1):
                raise RuntimeError("worker kept channel open after broker disconnected")


if __name__ == "__main__":
    mode, location, uid = sys.argv[1:]
    if mode == "serve":
        serve(Path(location), int(uid))
    else:
        client(Path(location), mode == "negative")
