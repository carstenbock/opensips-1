#!/usr/bin/env python3
"""UEs for test/caller-prefs/run.sh.

TS 24.229 5.4.3.3 has the S-CSCF apply the caller preferences of RFC 3841
when it selects the contacts of a terminating request. What depends on it:
the IP-SM-GW sends a short message with
"Accept-Contact: *;+g.3gpp.smsip;require;explicit" and
"Request-Disposition: no-fork" (TS 24.341 5.3.3.4.3), so that it reaches one
contact that takes SMS over IP and no other device of the subscriber; RCS
addresses one client by its +sip.instance.

Each case below sends one request to an AoR and checks which of its
registered contacts receive it. The contacts differ in the feature
parameters (RFC 3840) of their registered Contact.
"""
import socket
import sys
import time

PROXY = ("127.0.0.1", 5480)
CALLER = ("127.0.0.1", 5481)
DOMAIN = "prefs.test"

caller = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
caller.bind(CALLER)
failures = []
seq = [0]

# AoR -> contact name -> Contact parameters
AORS = {
    # two devices of one subscriber: only the phone takes SMS and voice
    "alice": {
        "phone": '+g.3gpp.smsip;+g.3gpp.icsi-ref="urn%3Aurn-7%3A3gpp-service.ims.icsi.mmtel";'
                 'audio;+sip.instance="<urn:gsma:imei:35000000-000001-0>"',
        "tablet": 'video;+sip.instance="<urn:gsma:imei:35000000-000002-0>"',
        "plain": "",  # no feature parameters: immune to preferences
    },
    # RFC 3841 7.2.5, without the q values
    "rfc": {
        "u1": 'audio;video;methods="INVITE,BYE"',
        "u2": 'audio="FALSE";methods="INVITE";actor="msg-taker"',
        "u3": 'audio;actor="msg-taker";methods="INVITE";video',
        "u4": 'audio;methods="INVITE,OPTIONS"',
        "u5": "",
    },
    # contacts that differ in q and in what they registered
    "bob": {
        "low": 'q=0.2;audio;video',
        "high": 'q=0.8;audio',
        "high2": 'q=0.8;audio;video',
    },
    # every contact names its methods; none of them takes MESSAGE
    "carol": {
        "c1": 'methods="INVITE,BYE";audio',
        "c2": 'methods="INVITE";video',
    },
    # both take SUBSCRIBE, for different event packages
    "erin": {
        "e1": 'methods="SUBSCRIBE,NOTIFY";events="presence,reg"',
        "e2": 'methods="SUBSCRIBE";events="dialog"',
    },
    "dave": {
        "d1": 'language="en,fr";+app.level="#>=3";+app.mode="!silent"',
        "d2": 'language="de";+app.level="#1:2";+app.mode="silent"',
    },
}

socks = {}   # (aor, name) -> socket
port = 5490
for aor, cts in AORS.items():
    for name in cts:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.bind(("127.0.0.1", port))
        s.setblocking(False)
        socks[(aor, name)] = s
        port += 1


def check(cond, what):
    print(("ok   " if cond else "FAIL ") + what)
    if not cond:
        failures.append(what)


def transact(msg, timeout=1.0, tries=30):
    """Send from the caller socket and return the final response."""
    caller.settimeout(timeout)
    for _ in range(tries):
        caller.sendto(msg.encode(), PROXY)
        end = time.time() + timeout
        while time.time() < end:
            try:
                reply = caller.recv(65535).decode()
            except socket.timeout:
                break
            if not reply.startswith("SIP/2.0 1"):
                return reply
    sys.exit("no reply from OpenSIPS")


def register(aor, name, params):
    s = socks[(aor, name)]
    seq[0] += 1
    contact = f"<sip:{name}@127.0.0.1:{s.getsockname()[1]}>;expires=600"
    if params:
        contact += ";" + params
    r = transact(
        f"REGISTER sip:{DOMAIN} SIP/2.0\r\n"
        f"Via: SIP/2.0/UDP {CALLER[0]}:{CALLER[1]};branch=z9hG4bK-reg{seq[0]}\r\n"
        f"From: <sip:{aor}@{DOMAIN}>;tag=reg\r\nTo: <sip:{aor}@{DOMAIN}>\r\n"
        f"Call-ID: reg-{aor}-{name}\r\nCSeq: {seq[0]} REGISTER\r\nMax-Forwards: 70\r\n"
        f"Contact: {contact}\r\nContent-Length: 0\r\n\r\n")
    if not r.startswith("SIP/2.0 200"):
        sys.exit(f"REGISTER of {aor}/{name} failed: {r.splitlines()[0]}")


def send(aor, headers="", method="MESSAGE"):
    """Send a request to the AoR. Returns (status, names of the contacts
    that received it)."""
    seq[0] += 1
    hdrs = "".join(h + "\r\n" for h in headers) if isinstance(headers, list) \
        else (headers + "\r\n" if headers else "")
    msg = (f"{method} sip:{aor}@{DOMAIN} SIP/2.0\r\n"
           f"Via: SIP/2.0/UDP {CALLER[0]}:{CALLER[1]};branch=z9hG4bK-rq{seq[0]}\r\n"
           f"From: <sip:caller@{DOMAIN}>;tag=c{seq[0]}\r\nTo: <sip:{aor}@{DOMAIN}>\r\n"
           f"Call-ID: rq-{seq[0]}\r\nCSeq: 1 {method}\r\nMax-Forwards: 70\r\n"
           + ("Event: presence\r\n" if method == "SUBSCRIBE" else "")
           + hdrs + "Content-Length: 0\r\n\r\n")
    caller.settimeout(0.2)
    caller.sendto(msg.encode(), PROXY)
    got, status = set(), None
    end = time.time() + 1.0
    while time.time() < end and (status is None or time.time() < end - 0.6):
        for (a, name), s in socks.items():
            try:
                data, peer = s.recvfrom(65535)
            except BlockingIOError:
                continue
            req = data.decode()
            if req.startswith("ACK"):
                continue
            got.add(name if a == aor else f"{a}/{name}")
            # answer, so that the transaction ends: the Vias, From, To,
            # Call-ID and CSeq of the request
            keep = [l for l in req.split("\r\n")
                    if l.lower().startswith(("via:", "from:", "call-id:", "cseq:"))]
            to = next(l for l in req.split("\r\n") if l.lower().startswith("to:"))
            s.sendto(("SIP/2.0 200 OK\r\n" + "\r\n".join(keep) + f"\r\n{to};tag={name}\r\n"
                      "Content-Length: 0\r\n\r\n").encode(), peer)
        try:
            reply = caller.recv(65535).decode()
            if not reply.startswith("SIP/2.0 1") and status is None:
                status = int(reply.split()[1])
        except socket.timeout:
            pass
    return status, got


def case(what, aor, headers, want, status=200, method="MESSAGE"):
    st, got = send(aor, headers, method)
    check(st == status and got == set(want),
          f"{what}: {st} to {sorted(got)} (expected {status} to {sorted(want)})")


for aor, cts in AORS.items():
    for name, params in cts.items():
        register(aor, name, params)

SMSIP = "Accept-Contact: *;+g.3gpp.smsip;require;explicit"

# --- what the IP-SM-GW and RCS rely on -----------------------------------
case("without the flag every contact gets the request", "alice",
     [SMSIP, "X-No-Prefs: 1"], ["phone", "tablet", "plain"])
case("required explicit +g.3gpp.smsip reaches only the contact that registered it "
     "and the one without feature parameters", "alice", SMSIP, ["phone", "plain"])
case("the compact form 'a' is read as well", "alice",
     "a: *;+g.3gpp.smsip;require;explicit", ["phone", "plain"])
case("+sip.instance selects one device", "alice",
     'Accept-Contact: *;+sip.instance="<urn:gsma:imei:35000000-000002-0>";require;explicit',
     ["tablet", "plain"])
case("a string value is compared case-sensitively", "alice",
     'Accept-Contact: *;+sip.instance="<URN:gsma:imei:35000000-000002-0>";require;explicit',
     ["plain"])
case("the MMTel ICSI as a preference without require removes nobody", "alice",
     'Accept-Contact: *;+g.3gpp.icsi-ref="urn%3Aurn-7%3A3gpp-service.ims.icsi.mmtel"',
     ["phone", "tablet", "plain"], method="INVITE")
case("require without explicit keeps a contact that did not register the tag",
     "alice", "Accept-Contact: *;+g.3gpp.smsip;require", ["phone", "tablet", "plain"])
case("explicit preferences that leave no contact give 480", "dave",
     "Accept-Contact: *;+g.3gpp.smsip;require;explicit", [], status=480)

# --- RFC 3841 7.2.5 ------------------------------------------------------
case("RFC 3841 7.2.5: u3 rejected, u2 fails the required audio", "rfc",
     ['Reject-Contact: *;actor="msg-taker";video',
      "Accept-Contact: *;audio;require",
      "Accept-Contact: *;video;explicit",
      'Accept-Contact: *;methods="BYE";class="business";q=1.0'],
     ["u1", "u4", "u5"], method="INVITE")
case("Reject-Contact only removes a contact that registered all its tags", "rfc",
     'Reject-Contact: *;actor="msg-taker";video', ["u1", "u2", "u4", "u5"], method="INVITE")
case("several values in one header field and the compact form 'j'", "rfc",
     ['j: *;video, *;actor="msg-taker"'], ["u4", "u5"], method="INVITE")

# --- value matching (RFC 3841 8, RFC 2533) --------------------------------
case("a value list matches one of the contact's values", "dave",
     'Accept-Contact: *;language="FR,es";require;explicit', ["d1"])
case("a negated value matches a contact with another value", "dave",
     'Accept-Contact: *;language="!de";require;explicit', ["d1"])
case("a negated value of the contact is honoured", "dave",
     'Accept-Contact: *;+app.mode="silent";require;explicit', ["d2"])
case("a numeric value inside the contact's range", "dave",
     'Accept-Contact: *;+app.level="#=2";require;explicit', ["d2"])
case("a numeric range that meets the contact's lower bound", "dave",
     'Accept-Contact: *;+app.level="#3:9";require;explicit', ["d1"])
case("a valueless tag is TRUE and does not match FALSE", "rfc",
     "Accept-Contact: *;audio;require;explicit", ["u1", "u3", "u4", "u5"], method="INVITE")

# --- implicit preferences (RFC 3841 7.2.2) --------------------------------
case("implicit method preference: BYE only to contacts that take it", "rfc",
     "", ["u1", "u5"], method="BYE")
case("implicit preferences that leave no contact are not applied", "carol",
     "", ["c1", "c2"])
case("a Reject-Contact makes the preferences explicit: no method filter", "carol",
     "Reject-Contact: *;+nobody.has.this", ["c1", "c2"])
case("implicit method preference: OPTIONS", "rfc", "", ["u4", "u5"], method="OPTIONS")
case("SUBSCRIBE: the event package is an implicit preference too", "erin",
     "", ["e1"], method="SUBSCRIBE")

# --- Request-Disposition (RFC 3841 9.1) -----------------------------------
case("no-fork keeps the contact with the highest q", "bob",
     ["Request-Disposition: no-fork", "Accept-Contact: *;audio"], ["high"],
     method="INVITE")
case("no-fork: among equal q the better match of Accept-Contact wins", "bob",
     ["Request-Disposition: proxy, no-fork", "Accept-Contact: *;audio;video"], ["high2"],
     method="INVITE")
case("no-fork in the compact form, after the filter", "bob",
     ["d: no-fork", "Accept-Contact: *;video;require;explicit"], ["high2"], method="INVITE")
case("without no-fork the request forks to all that are left", "bob",
     "Accept-Contact: *;video;require;explicit", ["low", "high2"], method="INVITE")
case("an SMS as the IP-SM-GW sends it reaches one contact", "alice",
     [SMSIP, "Request-Disposition: no-fork"], ["phone"])

# --- requests that are refused (RFC 3841 11) ------------------------------
case("a trailing comma is malformed", "alice", "Accept-Contact: *;audio,", [], status=400)
case("an empty parameter is malformed", "alice", "Accept-Contact: *;;audio", [], status=400)
case("a value that does not start with * is malformed", "alice",
     "Accept-Contact: sip:x@y;audio", [], status=400)
case("an unclosed quote is malformed", "alice", 'Accept-Contact: *;language="en', [],
     status=400)
case("a numeric value that is none is malformed", "alice",
     'Accept-Contact: *;+app.level="#>=abc"', [], status=400)
case("20 preferences are taken", "alice",
     "Accept-Contact: " + ", ".join(["*;audio"] * 20), ["phone", "tablet", "plain"])
case("21 preferences are refused", "alice",
     "Accept-Contact: " + ", ".join(["*;audio"] * 21), [], status=400)
case("without the flag a malformed header is not looked at", "alice",
     ["Accept-Contact: *;audio,", "X-No-Prefs: 1"], ["phone", "tablet", "plain"])

sys.exit(1 if failures else 0)
