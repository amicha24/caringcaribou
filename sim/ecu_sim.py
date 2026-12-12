#!/usr/bin/env python3
"""
Simulated car network for Caring Caribou, built with scapy.

Runs on python-can's `udp_multicast` bus, so other processes on this Mac
(Caring Caribou, scapy scripts) see the same traffic.

Nodes
  body          broadcasts 0x0C9 (RPM) and 0x3E9 (speed) every 100 ms
  engine        UDS 0x7E0 -> 0x7E8
  transmission  UDS 0x7E1 -> 0x7E9
  abs           UDS 0x760 -> 0x768

UDS services on every ECU
  0x10 DiagnosticSessionControl  (1 default, 2 programming, 3 extended)
  0x11 ECUReset
  0x14 ClearDiagnosticInformation
  0x19 ReadDTCInformation         (0x01 count by mask, 0x02 list by mask)
  0x22 ReadDataByIdentifier
  0x27 SecurityAccess             (extended session only)
  0x2E WriteDataByIdentifier      (extended session + unlocked)
  0x3E TesterPresent
Non-default sessions fall back to default after 5 s without a request (S3 timer).

Two security profiles (--hardened switches to the second):
  weak      16-bit seed from a PRNG re-seeded with a constant at every reset
            (same seeds after each reset), key = seed XOR constant,
            unlimited key attempts.
  hardened  32-bit seed from os.urandom, key = HMAC-SHA256(secret, seed)[:4],
            seed is single-use, 3 wrong keys -> NRC 0x36 and a 10 s lockout
            (NRC 0x37), attempt counter survives ECU resets.

Run:   ~/caringcaribou/.venv/bin/python ~/caringcaribou/sim/ecu_sim.py [--hardened]
Stop:  Ctrl+C
"""
import argparse
import hashlib
import hmac
import logging
import os
import random
import struct
import threading
import time

from scapy.all import conf, load_contrib, load_layer

conf.contribs["CANSocket"] = {"use-python-can": True}  # macOS: no SocketCAN
conf.contribs["ISOTP"] = {"use-can-isotp-kernel-module": False}
load_layer("can")
load_contrib("cansocket")
load_contrib("isotp")
logging.getLogger("scapy.runtime").setLevel(logging.ERROR)

from scapy.packet import Raw  # noqa: E402
from scapy.layers.can import CAN  # noqa: E402
from scapy.contrib.cansocket import CANSocket  # noqa: E402
from scapy.contrib.isotp import ISOTPSocket  # noqa: E402

BUS = dict(bustype="udp_multicast", channel="239.74.163.2")  # python-can default IPv4 group
S3_TIMEOUT = 5.0         # seconds before a non-default session falls back
MAX_ATTEMPTS = 3         # hardened: wrong keys before lockout
LOCKOUT_SECONDS = 10.0   # hardened: lockout duration
WEAK_PRNG_SEED = 1234    # weak: PRNG seed used after every reset

# Negative response codes
SNS, SFNS, IMLOIF, CNC, RSE, ROOR, SAD, IK, ENOA, RTDNE, SNSIAS = (
    0x11, 0x12, 0x13, 0x22, 0x24, 0x31, 0x33, 0x35, 0x36, 0x37, 0x7F)

stop = threading.Event()


def log(name, msg):
    print(f"{time.strftime('%H:%M:%S')} [{name:<12}] {msg}", flush=True)


def nrc(sid, code):
    return bytes([0x7F, sid, code])


def compute_key(seed: bytes, secret: bytes, hardened: bool) -> bytes:
    """Key the tester must send for a given seed (shared with check_ecu.py)."""
    if hardened:
        return hmac.new(secret, seed, hashlib.sha256).digest()[:4]
    return bytes(a ^ b for a, b in zip(seed, secret[:2]))


def body_ecu():
    sock = CANSocket(**BUS)
    rpm, speed = 800, 0
    while not stop.is_set():
        rpm = max(700, min(6500, rpm + random.randint(-50, 150)))
        speed = (speed + random.choice([0, 1, 1, 2])) % 200
        sock.send(CAN(identifier=0x0C9, data=struct.pack(">HBBxxxx", rpm * 4, 0, 0)))
        sock.send(CAN(identifier=0x3E9, data=struct.pack(">Hxxxxxx", speed * 100)))
        time.sleep(0.1)
    sock.close()


class UdsEcu(object):
    def __init__(self, name, rx_id, tx_id, dids, secure_dids, writable, dtcs, secret, hardened):
        self.name, self.rx_id, self.tx_id = name, rx_id, tx_id
        self.dids = dict(dids)                 # readable without unlock
        self.secure_dids = dict(secure_dids)   # readable only when unlocked
        self.writable = set(writable)          # DIDs accepted by 0x2E
        self.initial_dtcs = dict(dtcs)         # {dtc(int, 24 bit): status byte}
        self.dtcs = dict(dtcs)
        self.secret, self.hardened = secret, hardened
        self.failed_attempts, self.locked_until = 0, 0.0
        self.reset()

    # -- state ------------------------------------------------------------- #
    def reset(self):
        self.session, self.unlocked, self.seed = 1, False, None
        self.last_request = time.monotonic()
        if not self.hardened:
            self.prng = random.Random(WEAK_PRNG_SEED)   # flaw: same seeds after reset
            self.failed_attempts = 0
        # hardened: failed_attempts / locked_until deliberately survive resets

    def to_default_session(self):
        self.session, self.unlocked, self.seed = 1, False, None

    def check_s3(self):
        if self.session != 1 and time.monotonic() - self.last_request > S3_TIMEOUT:
            self.to_default_session()
            log(self.name, "S3 timeout -> default session (security locked)")

    # -- services ---------------------------------------------------------- #
    def handle(self, req):
        self.last_request = time.monotonic()
        sid = req[0]
        handler = {0x10: self.dsc, 0x11: self.ecu_reset, 0x14: self.clear_dtc,
                   0x19: self.read_dtc, 0x22: self.read_did, 0x27: self.security_access,
                   0x2E: self.write_did, 0x3E: self.tester_present}.get(sid)
        if handler is None:
            return nrc(sid, SNS)
        return handler(req)

    def dsc(self, req):
        if len(req) != 2:
            return nrc(0x10, IMLOIF)
        sub = req[1] & 0x7F
        if sub not in (1, 2, 3):
            return nrc(0x10, SFNS)
        self.to_default_session()
        self.session = sub
        return None if req[1] & 0x80 else bytes([0x50, sub]) + b"\x00\x32\x01\xf4"

    def ecu_reset(self, req):
        if len(req) != 2:
            return nrc(0x11, IMLOIF)
        if req[1] & 0x7F not in (1, 2, 3):
            return nrc(0x11, SFNS)
        self.reset()
        return None if req[1] & 0x80 else bytes([0x51, req[1] & 0x7F])

    def tester_present(self, req):
        if len(req) != 2:
            return nrc(0x3E, IMLOIF)
        if req[1] & 0x7F != 0:
            return nrc(0x3E, SFNS)
        return None if req[1] & 0x80 else b"\x7e\x00"

    def clear_dtc(self, req):
        if len(req) != 4:
            return nrc(0x14, IMLOIF)
        group = int.from_bytes(req[1:4], "big")
        if group == 0xFFFFFF:
            self.dtcs.clear()
        elif group in self.dtcs:
            del self.dtcs[group]
        else:
            return nrc(0x14, ROOR)
        return b"\x54"

    def read_dtc(self, req):
        if len(req) < 2:
            return nrc(0x19, IMLOIF)
        sub = req[1]
        if sub in (0x01, 0x02):
            if len(req) != 3:
                return nrc(0x19, IMLOIF)
            mask = req[2]
            hits = {d: s for d, s in self.dtcs.items() if s & mask}
            if sub == 0x01:   # number of DTCs by status mask
                return b"\x59\x01\xff\x01" + struct.pack(">H", len(hits))
            body = b"".join(d.to_bytes(3, "big") + bytes([s]) for d, s in sorted(hits.items()))
            return b"\x59\x02\xff" + body
        return nrc(0x19, SFNS)

    def read_did(self, req):
        if len(req) != 3:
            return nrc(0x22, IMLOIF)
        did = int.from_bytes(req[1:3], "big")
        if did in self.dids:
            return b"\x62" + req[1:3] + self.dids[did]
        if did in self.secure_dids:
            return b"\x62" + req[1:3] + self.secure_dids[did] if self.unlocked else nrc(0x22, SAD)
        return nrc(0x22, ROOR)

    def write_did(self, req):
        if len(req) < 4:
            return nrc(0x2E, IMLOIF)
        did = int.from_bytes(req[1:3], "big")
        if did not in self.writable:
            return nrc(0x2E, ROOR)
        if self.session != 3:
            return nrc(0x2E, SNSIAS)
        if not self.unlocked:
            return nrc(0x2E, SAD)
        target = self.secure_dids if did in self.secure_dids else self.dids
        target[did] = bytes(req[3:])
        return b"\x6e" + req[1:3]

    def security_access(self, req):
        if len(req) < 2:
            return nrc(0x27, IMLOIF)
        if self.session != 3:
            return nrc(0x27, SNSIAS)
        sub = req[1]
        if self.hardened and time.monotonic() < self.locked_until:
            return nrc(0x27, RTDNE)
        if sub == 0x01:                                   # requestSeed
            if len(req) != 2:
                return nrc(0x27, IMLOIF)
            if self.unlocked:
                return b"\x67\x01" + b"\x00" * (4 if self.hardened else 2)  # already unlocked
            if self.hardened:
                self.seed = os.urandom(4)
            else:
                self.seed = self.prng.randint(0, 0xFFFF).to_bytes(2, "big")
            return b"\x67\x01" + self.seed
        if sub == 0x02:                                   # sendKey
            if self.seed is None:
                return nrc(0x27, RSE)
            seed = self.seed
            if self.hardened:
                self.seed = None                          # single-use seed
            if hmac.compare_digest(bytes(req[2:]), compute_key(seed, self.secret, self.hardened)):
                self.unlocked, self.seed, self.failed_attempts = True, None, 0
                return b"\x67\x02"
            if not self.hardened:
                return nrc(0x27, IK)                      # unlimited attempts
            self.failed_attempts += 1
            log(self.name, f"wrong key, attempt {self.failed_attempts}/{MAX_ATTEMPTS}")
            if self.failed_attempts >= MAX_ATTEMPTS:
                self.locked_until = time.monotonic() + LOCKOUT_SECONDS
                self.failed_attempts = MAX_ATTEMPTS - 1   # one more miss re-locks
                log(self.name, f"LOCKED OUT for {LOCKOUT_SECONDS:.0f} s")
                return nrc(0x27, ENOA)
            return nrc(0x27, IK)
        return nrc(0x27, SFNS)

    # -- transport --------------------------------------------------------- #
    def run(self):
        sock = ISOTPSocket(CANSocket(**BUS), tx_id=self.tx_id, rx_id=self.rx_id,
                           basecls=Raw, padding=True)
        log(self.name, f"UDS on 0x{self.rx_id:03X} -> 0x{self.tx_id:03X}")
        while not stop.is_set():
            self.check_s3()
            pkts = sock.sniff(count=1, timeout=0.2)
            if not pkts:
                continue
            req = bytes(pkts[0])
            if not req:
                continue
            resp = self.handle(req)
            log(self.name, f"<- {req.hex(' ')}   -> {resp.hex(' ') if resp else '(no reply)'}")
            if resp:
                sock.send(resp)
        sock.close()


def build_ecus(hardened):
    return [
        UdsEcu("engine", 0x7E0, 0x7E8,
               dids={0xF190: b"WSIMCARIBOU000001", 0xF18C: b"SN-4242",
                     0xF195: b"SW 1.2.3", 0xF199: b"20260101"},
               secure_dids={0xF1A0: b"SECRET-CALIBRATION"},
               writable={0xF199, 0xF1A0},
               dtcs={0x030100: 0x2F,    # P0301 cylinder 1 misfire, active
                     0x042000: 0x08},   # P0420 catalyst efficiency, confirmed
               secret=b"engine-secret-k1", hardened=hardened),
        UdsEcu("transmission", 0x7E1, 0x7E9,
               dids={0xF190: b"WSIMCARIBOU000001", 0xF18C: b"TX-0815", 0x0100: b"\x03"},
               secure_dids={},
               writable={0x0100},
               dtcs={0x070000: 0x08},   # P0700 transmission control system
               secret=b"trans-secret-k2", hardened=hardened),
        UdsEcu("abs", 0x760, 0x768,
               dids={0xF190: b"WSIMCARIBOU000001", 0xF18C: b"ABS-77",
                     0x0200: struct.pack(">HHHH", 1200, 1198, 1203, 1201)},  # wheel speeds
               secure_dids={},
               writable=set(),
               dtcs={0x403500: 0x09},   # C0035 left front wheel speed sensor
               secret=b"abs-secret-k3", hardened=hardened),
    ]


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--hardened", action="store_true", help="enable the hardened security profile")
    args = ap.parse_args()

    ecus = build_ecus(args.hardened)
    threads = [threading.Thread(target=body_ecu, daemon=True)]
    threads += [threading.Thread(target=e.run, daemon=True) for e in ecus]
    for t in threads:
        t.start()
    mode = "HARDENED" if args.hardened else "WEAK"
    log("bus", f"simulated car ({mode} security) on {BUS['bustype']} {BUS['channel']}  (Ctrl+C to stop)")
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        pass
    finally:
        stop.set()
        for t in threads:
            t.join(timeout=2)
        log("bus", "stopped")
