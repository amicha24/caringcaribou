#!/usr/bin/env python3
"""
Checks the simulated engine ECU (0x7E0 -> 0x7E8) and its security profile.

Start the simulator first, then run with the same profile:
  ~/caringcaribou/.venv/bin/python ~/caringcaribou/sim/check_ecu.py            # weak
  ~/caringcaribou/.venv/bin/python ~/caringcaribou/sim/check_ecu.py --hardened
"""
import argparse
import logging
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from ecu_sim import BUS, LOCKOUT_SECONDS, S3_TIMEOUT, compute_key  # noqa: E402  (also loads scapy contribs)

from scapy.all import load_contrib  # noqa: E402
load_contrib("automotive.uds")
logging.getLogger("scapy.runtime").setLevel(logging.ERROR)
from scapy.contrib.cansocket import CANSocket  # noqa: E402
from scapy.contrib.isotp import ISOTPSocket  # noqa: E402
from scapy.packet import Raw  # noqa: E402

SECRET = b"engine-secret-k1"
results = []


def check(name, ok, detail=""):
    results.append(ok)
    print(f"  [{'PASS' if ok else 'FAIL'}] {name}" + (f"  ({detail})" if detail else ""), flush=True)


class Tester(object):
    def __init__(self):
        self.sock = ISOTPSocket(CANSocket(**BUS), tx_id=0x7E0, rx_id=0x7E8, basecls=Raw, padding=True)

    def req(self, data):
        r = self.sock.sr1(Raw(data), timeout=1.5, verbose=False)
        return bytes(r) if r is not None else b""

    def nrc(self, data):
        r = self.req(data)
        return r[2] if len(r) == 3 and r[0] == 0x7F else None

    def unlock(self, hardened):
        self.req(b"\x10\x03")
        r = self.req(b"\x27\x01")
        seed = r[2:]
        return self.req(b"\x27\x02" + compute_key(seed, SECRET, hardened)) == b"\x67\x02"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--hardened", action="store_true")
    hardened = ap.parse_args().hardened
    logging.getLogger("scapy.runtime").setLevel(logging.ERROR)
    t = Tester()
    t.req(b"\x11\x01")   # start from a clean state
    time.sleep(0.2)

    print("\n== Diagnostic trouble codes ==")
    r = t.req(b"\x19\x01\xff")
    check("count DTCs (0x19 01)", r[:4] == b"\x59\x01\xff\x01" and r[4:6] == b"\x00\x02", r.hex(" "))
    r = t.req(b"\x19\x02\xff")
    check("list DTCs (0x19 02) -> P0301, P0420", r == b"\x59\x02\xff\x03\x01\x00\x2f\x04\x20\x00\x08", r.hex(" "))
    r = t.req(b"\x19\x02\x01")
    check("filter by status mask 0x01 -> only active P0301", r == b"\x59\x02\xff\x03\x01\x00\x2f", r.hex(" "))

    print("\n== Write data (0x2E) protection ==")
    check("write in default session refused", t.nrc(b"\x2e\xf1\x99" + b"20991231") == 0x7F, "NRC 0x7F")
    t.req(b"\x10\x03")
    check("write in extended session while locked refused", t.nrc(b"\x2e\xf1\x99" + b"20991231") == 0x33, "NRC 0x33")
    check("unlock with correct key", t.unlock(hardened))
    check("write F199 when unlocked", t.req(b"\x2e\xf1\x99" + b"20261210") == b"\x6e\xf1\x99")
    check("read back F199", t.req(b"\x22\xf1\x99")[3:] == b"20261210")
    check("write to read-only DID refused", t.nrc(b"\x2e\xf1\x90" + b"X" * 17) == 0x31, "NRC 0x31")

    print("\n== Session timeout (S3) ==")
    for _ in range(3):           # TesterPresent keeps the session alive
        time.sleep(S3_TIMEOUT * 0.5)
        t.req(b"\x3e\x00")
    check(f"session kept alive by TesterPresent for {S3_TIMEOUT * 1.5:.1f}s",
          t.req(b"\x22\xf1\xa0")[:1] == b"\x62")
    time.sleep(S3_TIMEOUT + 1)
    check(f"after {S3_TIMEOUT + 1:.0f}s of silence, back to locked default session",
          t.nrc(b"\x22\xf1\xa0") == 0x33, "NRC 0x33")

    print(f"\n== Security access ({'HARDENED' if hardened else 'WEAK'} profile) ==")
    seeds = []
    for _ in range(3):
        t.req(b"\x11\x01")
        time.sleep(0.2)
        t.req(b"\x10\x03")
        seeds.append(t.req(b"\x27\x01")[2:].hex())
    if hardened:
        check("seeds after reset are all different", len(set(seeds)) == 3, ", ".join(seeds))
        check("seeds are 32-bit", all(len(s) == 8 for s in seeds))
    else:
        check("WEAKNESS: identical seed after every reset", len(set(seeds)) == 1, ", ".join(seeds))
        check("WEAKNESS: seeds are only 16-bit", all(len(s) == 4 for s in seeds))

    codes = []
    for _ in range(5):
        r = t.req(b"\x27\x01")
        if r[:2] != b"\x67\x01":
            codes.append(r[2] if len(r) == 3 else None)
            continue
        codes.append(t.nrc(b"\x27\x02" + b"\x00" * (len(r) - 2)))
    pretty = ", ".join(f"0x{c:02X}" if c is not None else "none" for c in codes)
    if hardened:
        check("3rd wrong key -> exceededNumberOfAttempts (0x36), then delay (0x37)",
              codes == [0x35, 0x35, 0x36, 0x37, 0x37], pretty)
        t.req(b"\x11\x01")
        time.sleep(0.2)
        t.req(b"\x10\x03")
        check("lockout survives ECU reset", t.nrc(b"\x27\x01") == 0x37, "NRC 0x37")
        check("sendKey without a fresh seed refused", t.nrc(b"\x27\x02\x00\x00\x00\x00") in (0x24, 0x37))
        print(f"  ... waiting {LOCKOUT_SECONDS:.0f}s for lockout to expire", flush=True)
        time.sleep(LOCKOUT_SECONDS + 0.5)
        check("correct key accepted after lockout expires", t.unlock(hardened))
    else:
        check("WEAKNESS: unlimited wrong keys, never locked out", codes == [0x35] * 5, pretty)
        check("correct key accepted", t.unlock(hardened))

    t.req(b"\x11\x01")
    print(f"\n{sum(results)}/{len(results)} checks passed")
    sys.exit(0 if all(results) else 1)


if __name__ == "__main__":
    main()
