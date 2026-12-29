import os
import queue
import time
import unittest

from landlock_audit_collector import AUDIT_ACCESS, AUDIT_DOMAIN, AUDIT_SECCOMP, Collector, ProcessIdentity


WORKER = b"32000782-1b01-4481-affa-1c8b7b71de21"
CANARY = b"/tmp/portal/audit-" + WORKER


class CollectorTest(unittest.TestCase):
    def setUp(self):
        self.collector = Collector(health_until=time.monotonic() + 10)
        self.identity = ProcessIdentity.capture(os.getpid())
        self.subscriber = queue.Queue()
        self.watch = self.collector.register(WORKER, b"WATCH", self.identity, CANARY, self.subscriber)

    def allocation(self, domain, pid):
        self.collector.receive(AUDIT_DOMAIN, b"audit(12.000:1): domain=%s status=allocated pid=%d" % (domain, pid))

    def denied(self, domain, serial, path):
        self.collector.receive(
            AUDIT_ACCESS,
            b'audit(12.010:%d): domain=%s blockers=fs.read_file path="%s"' % (serial, domain, path),
        )

    def test_requires_matching_domain_and_worker_identity_in_either_event_order(self):
        self.allocation(b"aaa", self.identity.pid + 1)
        self.denied(b"aaa", 2, CANARY)
        self.assertIsNone(self.watch.domain)

        self.denied(b"bbb", 3, CANARY)
        self.allocation(b"bbb", self.identity.pid)
        self.assertEqual(self.subscriber.get_nowait(), b"BOUND\n")
        self.assertTrue(self.subscriber.empty())

        self.denied(b"aaa", 4, b"/tmp/fixture")
        self.denied(b"bbb", 5, b"/tmp/fixture")
        self.denied(b"bbb", 5, b"/tmp/fixture")
        self.assertRegex(self.subscriber.get_nowait(), rb"^DENIED \d+ 12010 12\.010:5 fs\.read_file\n$")
        self.assertTrue(self.subscriber.empty())

    def test_resume_requires_healthy_collector_and_an_existing_identity(self):
        self.allocation(b"bbb", self.identity.pid)
        self.denied(b"bbb", 2, CANARY)
        new_subscriber = queue.Queue()
        self.collector.failed = True
        with self.assertRaises(OSError):
            self.collector.register(WORKER, b"RESUME", self.identity, CANARY, new_subscriber)
        with self.assertRaises(OSError):
            Collector(health_until=time.monotonic() + 10).register(WORKER, b"RESUME", self.identity, CANARY, new_subscriber)

        self.collector.failed = False
        self.collector.register(WORKER, b"RESUME", self.identity, CANARY, new_subscriber)
        self.assertEqual(new_subscriber.get_nowait(), b"BOUND\n")

    def test_ignores_seccomp_denial_before_bound_and_emits_after_bound(self):
        # Before domain binding (BOUND), AUDIT_SECCOMP must never precede BOUND in the subscriber queue.
        self.collector.receive(
            AUDIT_SECCOMP,
            b"audit(15.200:98): auid=1000 uid=1000 pid=%d syscall=59 arch=c000003e code=0x50001 ip=0x7f123400"
            % self.identity.pid,
        )
        self.assertIsNone(self.watch.domain)
        self.assertTrue(self.subscriber.empty())

        self.allocation(b"ccc", self.identity.pid)
        self.denied(b"ccc", 10, CANARY)
        self.assertEqual(self.subscriber.get_nowait(), b"BOUND\n")
        self.assertTrue(self.subscriber.empty())

        self.collector.receive(
            AUDIT_SECCOMP,
            b"audit(15.250:99): auid=1000 uid=1000 pid=%d syscall=59 arch=c000003e code=0x50001 ip=0x7f123456"
            % self.identity.pid,
        )
        # Duplicate serial for the same PID is deduplicated.
        self.collector.receive(
            AUDIT_SECCOMP,
            b"audit(15.250:99): auid=1000 uid=1000 pid=%d syscall=59 arch=c000003e code=0x50001 ip=0x7f123456"
            % self.identity.pid,
        )
        self.assertRegex(
            self.subscriber.get_nowait(),
            rb"^DENIED_SECCOMP \d+ 15250 15\.250:99 syscall=59 arch=c000003e code=0x50001 ip=0x7f123456\n$",
        )
        self.assertTrue(self.subscriber.empty())


if __name__ == "__main__":
    unittest.main()
