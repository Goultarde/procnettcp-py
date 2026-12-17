#!/usr/bin/env python3
"""Parse and pretty-print files in the /proc/net/tcp (or tcp6) format."""
import argparse
import socket
import struct
import sys
import os

STATES = {
    "01": "ESTABLISHED",
    "02": "SYN_SENT",
    "03": "SYN_RECV",
    "04": "FIN_WAIT1",
    "05": "FIN_WAIT2",
    "06": "TIME_WAIT",
    "07": "CLOSE",
    "08": "CLOSE_WAIT",
    "09": "LAST_ACK",
    "0A": "LISTEN",
    "0B": "CLOSING",
    "0C": "NEW_SYN_RECV",
}


def parse_args(argv=None):
    p = argparse.ArgumentParser(prog="procnettcp",
        description="Pretty-print /proc/net/tcp (v4/v6) style files.")
    p.add_argument("files", nargs="+", help="/proc/net/tcp files ('-' = stdin)")
    p.add_argument("-6", "--tcp6", action="store_true", help="force tcp6 decoding")
    p.add_argument("-n", "--numeric", action="store_true", help="keep uid numeric")
    p.add_argument("-s", "--short", action="store_true", help="hide zero ports for LISTEN")
    return p.parse_args(argv)


def ip4(hexaddr):
    """8 hex chars, little-endian u32 -> dotted quad."""
    n = int(hexaddr, 16)
    return socket.inet_ntoa(struct.pack("<I", n))


def ip6(hexaddr):
    """32 hex chars: 4 u32 little-endian (quirk /proc/net/tcp6) -> RFC 5952."""
    if len(hexaddr) != 32:
        return hexaddr
    b = b"".join(struct.pack("<I", int(hexaddr[i:i + 8], 16)) for i in range(0, 32, 8))
    groups = [b[i:i + 2] for i in range(0, 16, 2)]
    nums = [int.from_bytes(g, "big") for g in groups]
    best, best_len, i = None, 0, 0
    while i < 8:
        if nums[i] == 0:
            start = i
            while i < 8 and nums[i] == 0:
                i += 1
            if i - start > best_len:
                best, best_len = (start, i), i - start
        else:
            i += 1
    head = ":".join(format(n, "x") for n in nums[:best[0]])
    tail = ":".join(format(n, "x") for n in nums[best[1]:])
    if best_len > 1:
        return "[{}::{}]".format(head, tail)
    return "[{}]".format(":".join(format(n, "x") for n in nums))


def split_addr(field):
    ip_hex, _, port_hex = field.rpartition(":")
    return ip_hex, int(port_hex, 16)


def uid_name(uid, numeric):
    if numeric:
        return uid
    try:
        with open("/etc/passwd") as f:
            for line in f:
                cols = line.strip().split(":")
                if len(cols) > 2 and cols[2] == uid:
                    return "{} ({})".format(uid, cols[0])
    except OSError:
        pass
    return uid


def main(argv=None):
    args = parse_args(argv)
    print("{:<26} {:<26} {:<22} {:<16} inode".format("LOCAL", "REMOTE", "STATE", "UID"))
    print("-" * 105)
    for path in args.files:
        if path == "-":
            content = sys.stdin.read()
        else:
            try:
                with open(path) as f:
                    content = f.read()
            except OSError as e:
                print("cannot read {}: {}".format(path, e), file=sys.stderr)
                continue
        for line in content.splitlines()[1:]:
            cols = line.split()
            if len(cols) < 10:
                continue
            lip_hex, lport = split_addr(cols[1])
            rip_hex, rport = split_addr(cols[2])
            is_v6 = len(lip_hex) == 32 or args.tcp6
            loc = "{}:{}".format(ip6(lip_hex) if is_v6 else ip4(lip_hex), lport)
            rem = "{}:{}".format(ip6(rip_hex) if is_v6 else ip4(rip_hex), rport)
            state = "{} {}".format(cols[3].upper(), STATES.get(cols[3].upper(), "STATE_" + cols[3]))
            uid = uid_name(cols[7], args.numeric)
            print("{:<26} {:<26} {:<22} {:<16} {}".format(loc, rem, state, uid, cols[9]))


if __name__ == "__main__":
    main()
