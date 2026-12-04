"""Send one REGISTER per user to an OpenSIPS node and wait for the 200s.

usage: register.py <node ip> <users> <call-id prefix> <cseq> <expires>
"""
import socket
import sys

ip, users, call, cseq, expires = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4], sys.argv[5]
sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.bind(("", 5070))     # the same contact in every run
sock.connect((ip, 5060))
me = "%s:%d" % sock.getsockname()
sock.settimeout(5)

MSG = ("REGISTER sip:test SIP/2.0\r\n"
       "Via: SIP/2.0/UDP {me};branch=z9hG4bK{call}{cseq}x{n}\r\n"
       "From: <sip:u{n}@test>;tag=t{n}\r\n"
       "To: <sip:u{n}@test>\r\n"
       "Call-ID: {call}-{n}\r\n"
       "CSeq: {cseq} REGISTER\r\n"
       "Contact: <sip:u{n}@{me}>\r\n"
       "Expires: {expires}\r\n"
       "Max-Forwards: 70\r\n"
       "Content-Length: 0\r\n\r\n")

answered = 0
for n in range(users):
    sock.send(MSG.format(me=me, n=n, call=call, cseq=cseq, expires=expires).encode())
    try:
        if sock.recv(4096).startswith(b"SIP/2.0 200"):
            answered += 1
    except socket.timeout:
        break
print("%s cseq %s expires %s: %d of %d users answered" % (call, cseq, expires, answered, users))
sys.exit(0 if answered == users else 1)
