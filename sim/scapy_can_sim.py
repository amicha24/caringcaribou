#!/usr/bin/env python3
"""
CAN / UDS simulation with scapy on a python-can virtual bus (no hardware needed).

What it simulates (all in one process, on virtual channel "vcan0"):
  * Body ECU   - broadcasts periodic frames: 0x0C9 engine RPM, 0x3E9 vehicle speed
  * Engine ECU - UDS server over ISO-TP (requests on 0x7E0, responses on 0x7E8)
                 supports: 0x10 session control, 0x11 ECU reset, 0x22 read DID,
                           0x27 security access (seed/key), 0x3E tester present
  * Tester     - sniffs the bus, decodes signals, then runs a UDS session:
                 enumerates services, reads DIDs, unlocks security access.

Run:  ~/caringcaribou/.venv/bin/python ~/caringcaribou/sim/scapy_can_sim.py
"""
import random
import struct
import threading
import time

from scapy.all import conf, load_contrib, load_layer

conf.contribs["CANSocket"] = {"use-python-can": True}  # macOS: no SocketCAN
conf.contribs["ISOTP"] = {"use-can-isotp-kernel-module": False}
load_layer("can")
import logging; logging.getLogger("scapy.runtime").setLevel(logging.ERROR)
load_contrib("cansocket")
load_contrib("isotp")
load_contrib("automotive.uds")

from scapy.packet import Raw  # noqa: E402
from scapy.layers.can import CAN  # noqa: E402
from scapy.contrib.cansocket import CANSocket  # noqa: E402
from scapy.contrib.isotp import ISOTPSocket  # noqa: E402
from scapy.contrib.automotive.uds import UDS  # noqa: E402

BUS = dict(bustype="virtual", channel="vcan0")
REQ_ID, RESP_ID = 0x7E0, 0x7E8
stop = threading.Event()


def new_can_socket():
    return CANSocket(**BUS)


# --------------------------------------------------------------------------- #
# Body ECU: periodic broadcast traffic
# --------------------------------------------------------------------------- #
def body_ecu():
    sock = new_can_socket()
    rpm, speed = 800, 0
    while not stop.is_set():
        rpm = max(700, min(6500, rpm + random.randint(-50, 150)))
        speed = max(0, min(200, speed + random.choice([0, 1, 1, 2])))
        sock.send(CAN(identifier=0x0C9, data=struct.pack(">HBBxxxx", rpm * 4, 0, 0)))
        sock.send(CAN(identifier=0x3E9, data=struct.pack(">HBBBBxx", speed * 100, 0, 0, 0, 0)))
        time.sleep(0.1)
    sock.close()


# --------------------------------------------------------------------------- #
# Engine ECU: UDS server
# --------------------------------------------------------------------------- #
DIDS = {
    0xF190: b"WSIMCARIBOU000001",  # VIN (17 chars -> needs multi-frame ISO-TP)
    0xF18C: b"SN-4242",           # ECU serial number
    0xF195: b"SW 1.2.3",          # software version
}
SECURE_DIDS = {0xF1A0: b"SECRET-CALIBRATION"}  # readable only after unlock
SECRET_XOR = 0x5A5A


def nrc(service, code):
    return bytes([0x7F, service, code])


def engine_ecu():
    isotp = ISOTPSocket(new_can_socket(), tx_id=RESP_ID, rx_id=REQ_ID, basecls=Raw)
    state = {"session": 1, "unlocked": False, "seed": None}

    while not stop.is_set():
        pkt = isotp.sniff(count=1, timeout=0.2)
        if not pkt:
            continue
        req = bytes(pkt[0])
        if not req:
            continue
        sid = req[0]

        if sid == 0x10 and len(req) == 2:                      # DiagnosticSessionControl
            if req[1] in (1, 2, 3):
                state.update(session=req[1], unlocked=False)
                resp = bytes([0x50, req[1]]) + b"\x00\x32\x01\xf4"
            else:
                resp = nrc(sid, 0x12)                          # subFunctionNotSupported
        elif sid == 0x11 and len(req) == 2:                    # ECUReset
            state.update(session=1, unlocked=False)
            resp = bytes([0x51, req[1]])
        elif sid == 0x3E:                                      # TesterPresent
            resp = b"\x7e\x00"
        elif sid == 0x22 and len(req) == 3:                    # ReadDataByIdentifier
            did = struct.unpack(">H", req[1:3])[0]
            if did in DIDS:
                resp = b"\x62" + req[1:3] + DIDS[did]
            elif did in SECURE_DIDS:
                resp = (b"\x62" + req[1:3] + SECURE_DIDS[did]) if state["unlocked"] \
                    else nrc(sid, 0x33)                        # securityAccessDenied
            else:
                resp = nrc(sid, 0x31)                          # requestOutOfRange
        elif sid == 0x27 and len(req) >= 2:                    # SecurityAccess
            if state["session"] != 3:
                resp = nrc(sid, 0x7F)                          # serviceNotSupportedInActiveSession
            elif req[1] == 0x01:                               # requestSeed
                state["seed"] = random.randint(0, 0xFFFF)
                resp = b"\x67\x01" + struct.pack(">H", state["seed"])
            elif req[1] == 0x02 and len(req) == 4:             # sendKey
                key = struct.unpack(">H", req[2:4])[0]
                if state["seed"] is not None and key == state["seed"] ^ SECRET_XOR:
                    state["unlocked"] = True
                    resp = b"\x67\x02"
                else:
                    resp = nrc(sid, 0x35)                      # invalidKey
            else:
                resp = nrc(sid, 0x12)
        else:
            resp = nrc(sid, 0x11)                              # serviceNotSupported
        isotp.send(resp)
    isotp.close()



# --------------------------------------------------------------------------- #
# Tester
# --------------------------------------------------------------------------- #
def describe(r):
    if r is None:
        return "no response"
    if r.service == 0x7F:
        return "NEGATIVE: " + r.sprintf("%UDS_NR.negativeResponseCode%")
    return "positive: " + r.summary().split(" / ")[1] + "  [" + bytes(r).hex(" ") + "]"


def tester():
    print("\n=== 1. Sniffing broadcast traffic for 1 second ===")
    sock = new_can_socket()
    pkts = sock.sniff(timeout=1.0)
    sock.close()
    ids = sorted({p.identifier for p in pkts})
    print(f"captured {len(pkts)} frames, IDs: {[hex(i) for i in ids]}")
    for p in pkts[-4:]:
        d = bytes(p.data)
        if p.identifier == 0x0C9:
            print(f"  0x0C9 {d.hex(' ')}  -> RPM   = {struct.unpack('>H', d[:2])[0] / 4:.0f}")
        elif p.identifier == 0x3E9:
            print(f"  0x3E9 {d.hex(' ')}  -> speed = {struct.unpack('>H', d[:2])[0] / 100:.0f} km/h")

    print("\n=== 2. UDS over ISO-TP (0x7E0 -> 0x7E8) ===")
    uds = ISOTPSocket(new_can_socket(), tx_id=REQ_ID, rx_id=RESP_ID, basecls=UDS)

    def req(p, label):
        r = uds.sr1(p, timeout=1, verbose=False)
        print(f"  {label:<38} -> {describe(r)}")
        return r

    print("-- service discovery (default session)")
    supported = []
    for sid in (0x10, 0x11, 0x14, 0x19, 0x22, 0x27, 0x2E, 0x31, 0x34, 0x3E):
        r = uds.sr1(UDS(bytes([sid, 0x00]) if sid != 0x22 else b"\x22\xf1\x90"),
                    timeout=0.5, verbose=False)
        if r is not None and not (r.service == 0x7F and r.negativeResponseCode == 0x11):
            supported.append(hex(sid))
    print(f"  supported services: {supported}")

    print("-- read identifiers")
    for did in (0xF190, 0xF18C, 0xF195, 0xF1A0, 0x1234):
        r = uds.sr1(UDS(b"\x22" + struct.pack(">H", did)), timeout=1, verbose=False)
        if r is not None and r.service == 0x62:
            val = bytes(r)[3:]
            print(f"  DID 0x{did:04X} = {val.decode(errors='replace')!r}")
        else:
            print(f"  DID 0x{did:04X} -> {describe(r)}")

    print("-- security access")
    req(UDS(b"\x27\x01"), "requestSeed in default session")
    req(UDS(b"\x10\x03"), "switch to extended session")
    r = req(UDS(b"\x27\x01"), "requestSeed")
    seed = struct.unpack(">H", bytes(r)[2:4])[0]
    req(UDS(b"\x27\x02\x00\x00"), "sendKey (wrong key 0x0000)")
    r = req(UDS(b"\x27\x01"), "requestSeed again")
    seed = struct.unpack(">H", bytes(r)[2:4])[0]
    key = seed ^ SECRET_XOR
    req(UDS(b"\x27\x02" + struct.pack(">H", key)), f"sendKey 0x{key:04X} (seed^0x5A5A)")
    r = req(UDS(b"\x22\xf1\xa0"), "read protected DID 0xF1A0")
    if r is not None and r.service == 0x62:
        print(f"  protected DID 0xF1A0 = {bytes(r)[3:].decode()!r}")
    req(UDS(b"\x11\x01"), "ECU hard reset")
    req(UDS(b"\x22\xf1\xa0"), "read 0xF1A0 after reset")
    uds.close()


if __name__ == "__main__":
    threads = [threading.Thread(target=f, daemon=True) for f in (body_ecu, engine_ecu)]
    for t in threads:
        t.start()
    time.sleep(0.3)
    try:
        tester()
    finally:
        stop.set()
        for t in threads:
            t.join(timeout=2)
    print("\nsimulation finished")
