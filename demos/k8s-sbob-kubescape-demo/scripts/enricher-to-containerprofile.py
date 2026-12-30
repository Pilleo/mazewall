#!/usr/bin/env python3
"""Convert mw-jvm-enricher single-shot DeltaDocument JSON to a native Kubescape ContainerProfile JSON."""

import hashlib
import json
import sys


def sym_key(sym: dict) -> str:
    payload = "\0".join(
        [
            sym.get("frameType", ""),
            sym.get("functionName", ""),
            sym.get("className", ""),
            sym.get("methodName", ""),
            sym.get("sourceFile", ""),
            str(sym.get("line", 0)),
        ]
    ).encode("utf-8")
    return "sym:" + hashlib.sha256(payload).hexdigest()[:32]


def decode_open_flags(raw_flags, syscall: str):
    if isinstance(raw_flags, list) and raw_flags:
        return [str(flag) for flag in raw_flags]
    if isinstance(raw_flags, int) and syscall in ("openat", "openat2", "open"):
        accmode = raw_flags & 3
        decoded = [{0: "O_RDONLY", 1: "O_WRONLY", 2: "O_RDWR"}.get(accmode, "O_RDONLY")]
        if raw_flags & 0o100:
            decoded.append("O_CREAT")
        if raw_flags & 0o1000:
            decoded.append("O_TRUNC")
        if raw_flags & 0o2000:
            decoded.append("O_APPEND")
        return decoded
    return None


def main() -> int:
    if len(sys.argv) != 5:
        print(
            f"Usage: {sys.argv[0]} <single-json> <namespace> <profile-name> <out-json>",
            file=sys.stderr,
        )
        return 2
    single_json_path, namespace, profile_name, out_json_path = sys.argv[1:5]
    doc = json.load(open(single_json_path))
    observations = list(doc.get("observations") or [])
    for ctr in doc.get("containers") or []:
        if isinstance(ctr, dict):
            observations.extend(ctr.get("observations") or [])

    symbols = {}
    stacks = []
    seen = set()
    for ev in observations:
        syscall = (ev.get("syscall") or "").lower()
        frames = ev.get("frames") or []
        if not syscall or not frames:
            continue
        nodes = []
        # Reverse Mazewall leaf-first frames into Kubescape root-to-leaf CallStackNode chain.
        for frame in reversed(frames):
            if isinstance(frame, str):
                sym = {"frameType": "", "functionName": frame, "sourceFile": "", "line": 0}
            else:
                if frame.get("error_frame") or (frame.get("scope_lookup") or "").lower() == "stub":
                    continue
                sym = {
                    "frameType": (frame.get("frame_type") or ""),
                    "functionName": (frame.get("function_name") or ""),
                    "sourceFile": (frame.get("source_file") or ""),
                    "line": int(frame.get("source_line") or 0),
                }
            if not sym["functionName"]:
                continue
            key = sym_key(sym)
            symbols[key] = sym
            nodes.append({"frame": {"fileID": key, "lineno": str(sym["line"]) if sym["line"] > 0 else ""}})
        if not nodes:
            continue
        for i in range(len(nodes) - 2, -1, -1):
            nodes[i]["children"] = [nodes[i + 1]]

        ctx = {"syscall": syscall}
        if ev.get("path"):
            ctx["path"] = ev["path"]
        flags = decode_open_flags(ev.get("open_flags"), syscall)
        if flags:
            ctx["openFlags"] = flags
        net_proto = (ev.get("net_proto") or "").lower()
        if net_proto:
            ctx["netProto"] = net_proto
        addr = ev.get("net_addr") or ""
        port = ev.get("net_port")
        if addr:
            if port:
                ctx["endpoint"] = f"[{addr}]:{port}" if (":" in addr and not addr.startswith("[")) else f"{addr}:{port}"
            else:
                ctx["endpoint"] = addr

        dedup = json.dumps({"root": nodes[0], "ctx": ctx}, sort_keys=True)
        if dedup in seen:
            continue
        seen.add(dedup)
        cid = "cs:" + hashlib.sha256(dedup.encode("utf-8")).hexdigest()[:16]
        stacks.append({"callID": cid, "context": ctx, "callStack": {"root": nodes[0]}})

    crd = {
        "apiVersion": "spdx.softwarecomposition.kubescape.io/v1beta1",
        "kind": "ContainerProfile",
        "metadata": {
            "name": profile_name,
            "namespace": namespace,
            "labels": {"kubescape.io/workload-container-name": "app"},
        },
        "spec": {
            "callStackSymbols": symbols,
            "identifiedCallStacks": stacks,
        },
    }
    with open(out_json_path, "w") as out:
        json.dump(crd, out, indent=2)
    print(f"[demo] Projected {len(stacks)} call stacks and {len(symbols)} symbols into {out_json_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
