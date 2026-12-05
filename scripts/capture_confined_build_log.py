#!/usr/bin/env python3
"""Retain bounded output and exit receipts for the confined build command."""

import subprocess
import sys
from pathlib import Path

MAX_LOG_BYTES = 16 * 1024 * 1024


def capture(receipt: Path, command: list[str], limit: int = MAX_LOG_BYTES) -> int:
    used = 0
    overflow = False
    with (receipt / "build.log").open("wb") as output:
        with subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT) as process:
            while chunk := process.stdout.read1(65536):
                remaining = limit - used
                if remaining > 0:
                    output.write(chunk[:remaining])
                    output.flush()
                used += min(len(chunk), remaining)
                overflow |= len(chunk) > remaining
            result = process.wait()
    (receipt / "docker-start-exit.txt").write_text(f"{result}\n")
    (receipt / "log-overflow.txt").write_text(f"{str(overflow).lower()}\n")
    return 97 if overflow else result


if __name__ == "__main__":
    sys.exit(capture(Path(sys.argv[1]), sys.argv[2:]))
