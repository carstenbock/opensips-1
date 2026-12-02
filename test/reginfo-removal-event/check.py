#!/usr/bin/env python3
"""Client for test/reginfo-removal-event/run.sh (helm KI-372).

A UE registers and a watcher subscribes to its reg event. The contact is then
removed the way the S-CSCF does it after a Cx RTR, with the event the script
derived from the Reason-Code. The UE acts on that event: "deactivated" makes
it register again, "rejected" does not (TS 24.229 5.1.1.7), so the wrong word
leaves a phone off the network or brings a barred one back.
"""
import os
import re
import socket
import subprocess
import sys
import time
import xml.etree.ElementTree as ET

PROXY = ("127.0.0.1", 5460)
UE = ("127.0.0.1", 5461)
WATCHER = ("127.0.0.1", 5462)
AOR = "sip:alice@test"
NS = "{urn:ietf:params:xml:ns:reginfo}"
CONTAINER = os.environ.get("OPENSIPS_CONTAINER", "opensips-reginfo-removal-event-test")

ue = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
ue.bind(UE)
ue.settimeout(1.0)
watcher = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
watcher.bind(WATCHER)
watcher.settimeout(0.2)
failures = []


def check(cond, what):
    print(("ok   " if cond else "FAIL ") + what)
    if not cond:
        failures.append(what)


def headers(msg):
    head = msg.split("\r\n\r\n", 1)[0].split("\r\n")
    return head[0], [(l.split(":", 1)[0].strip(), l.split(":", 1)[1].strip())
                     for l in head[1:] if ":" in l]


def hdr(msg, name):
    for k, v in headers(msg)[1]:
        if k.lower() == name.lower():
            return v
    return None


def reply(sock, req, code, reason, extra=""):
    _, hs = headers(req)
    keep = [f"{k}: {v}" for k, v in hs
            if k.lower() in ("via", "from", "call-id", "cseq")]
    to = hdr(req, "To")
    if ";tag=" not in to:
        to += ";tag=w1"
    msg = "\r\n".join([f"SIP/2.0 {code} {reason}"] + keep + [f"To: {to}"]
                      + ([extra] if extra else []) + ["Content-Length: 0", "", ""])
    sock.sendto(msg.encode(), PROXY)


def register(port, callid, cseq, expires=600):
    msg = (f"REGISTER sip:test SIP/2.0\r\n"
           f"Via: SIP/2.0/UDP {UE[0]}:{UE[1]};branch=z9hG4bK-{callid}-{cseq}\r\n"
           f"From: <{AOR}>;tag=ue-{callid}\r\nTo: <{AOR}>\r\n"
           f"Call-ID: {callid}\r\nCSeq: {cseq} REGISTER\r\nMax-Forwards: 70\r\n"
           f"Contact: <sip:alice@127.0.0.1:{port}>;expires={expires}\r\n"
           "Content-Length: 0\r\n\r\n")
    deadline = time.time() + 30  # first run: wait for OpenSIPS to start
    while time.time() < deadline:
        ue.sendto(msg.encode(), PROXY)
        try:
            data = ue.recv(65535).decode()
        except socket.timeout:
            continue
        return data.split("\r\n", 1)[0]
    return None


def collect_notifies(seconds, code=200, reason="OK"):
    """NOTIFYs received by the watcher within seconds, each answered with code.
    A retransmission (same CSeq) is answered again but counted once."""
    seen = {}
    end = time.time() + seconds
    while time.time() < end:
        try:
            data = watcher.recv(65535).decode()
        except socket.timeout:
            continue
        if data.startswith("NOTIFY "):
            seen.setdefault(hdr(data, "CSeq"), data)
            reply(watcher, data, code, reason)
    return list(seen.values())


def contacts(notify):
    """{contact uri: (state, event)} and the list of contact ids."""
    body = notify.split("\r\n\r\n", 1)[1]
    root = ET.fromstring(body)
    out, ids = {}, []
    for reg in root.iter(NS + "registration"):
        for c in reg.iter(NS + "contact"):
            out[c.find(NS + "uri").text] = (c.get("state"), c.get("event"))
            ids.append(c.get("id"))
    return out, ids


def subscribe():
    sub = (f"SUBSCRIBE {AOR} SIP/2.0\r\n"
           f"Via: SIP/2.0/UDP {WATCHER[0]}:{WATCHER[1]};branch=z9hG4bK-sub-1\r\n"
           f"From: <sip:watcher@test>;tag=w-from\r\nTo: <{AOR}>\r\n"
           "Call-ID: sub-1\r\nCSeq: 1 SUBSCRIBE\r\nMax-Forwards: 70\r\n"
           f"Contact: <sip:watcher@{WATCHER[0]}:{WATCHER[1]}>\r\n"
           "Event: reg\r\nAccept: application/reginfo+xml\r\nExpires: 600\r\n"
           "Content-Length: 0\r\n\r\n")
    watcher.sendto(sub.encode(), PROXY)
    return collect_notifies(2.0)


def rtr(event, n):
    """The stand-in for a Cx RTR; returns the status line of the answer."""
    msg = (f"OPTIONS sip:alice@test SIP/2.0\r\n"
           f"Via: SIP/2.0/UDP {UE[0]}:{UE[1]};branch=z9hG4bK-rtr-{n}\r\n"
           f"From: <sip:hss@test>;tag=rtr-{n}\r\nTo: <{AOR}>\r\n"
           f"Call-ID: rtr-{n}\r\nCSeq: 1 OPTIONS\r\nMax-Forwards: 70\r\n"
           f"X-Event: {event}\r\nContent-Length: 0\r\n\r\n")
    ue.sendto(msg.encode(), PROXY)
    try:
        return ue.recv(65535).decode().split("\r\n", 1)[0]
    except socket.timeout:
        return None


def removed_as(notifies, port):
    if not notifies:
        return None
    return contacts(notifies[-1])[0].get(f"sip:alice@127.0.0.1:{port}")


def main():
    check(register(6001, "reg-a", 1) == "SIP/2.0 200 OK", "registration")
    time.sleep(0.5)
    check(len(subscribe()) == 1, "subscription accepted, initial NOTIFY")

    check(rtr("deactivated", 1) == "SIP/2.0 200 OK", "removal with event deactivated")
    got = removed_as(collect_notifies(2.0), 6001)
    check(got == ("terminated", "deactivated"),
          f"the UE is asked to register again: terminated/deactivated ({got})")

    check(register(6002, "reg-b", 1) == "SIP/2.0 200 OK", "registration after the removal")
    collect_notifies(2.0)
    check(rtr("rejected", 2) == "SIP/2.0 200 OK", "removal with event rejected")
    got = removed_as(collect_notifies(2.0), 6002)
    check(got == ("terminated", "rejected"),
          f"the UE is not asked to come back: terminated/rejected ({got})")

    # The choice must not outlive the RTR: the same worker handles ordinary
    # removals afterwards, and "rejected" there would end the calls of a UE
    # that only got a new contact.
    check(register(6003, "reg-c", 1) == "SIP/2.0 200 OK", "registration")
    collect_notifies(2.0)
    check(register(6004, "reg-d", 1) == "SIP/2.0 200 OK", "re-registration, new contact")
    got = removed_as(collect_notifies(2.0), 6003)
    check(got == ("terminated", "unregistered"),
          f"a replaced contact is unregistered again ({got})")

    check(rtr("gone", 3) == "SIP/2.0 488 Unknown event", "an unknown event is refused")
    check(len(collect_notifies(1.5)) == 0, "and removes nothing")

    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
