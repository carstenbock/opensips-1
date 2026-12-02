"""Send one REGISTER per user to an OpenSIPS node and wait for the 200s.

usage: register.py <node ip> <users>
"""
import socket
import sys

ip, users = sys.argv[1], int(sys.argv[2])
sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.connect((ip, 5060))
me = "%s:%d" % sock.getsockname()
sock.settimeout(5)

MSG = ("REGISTER sip:test SIP/2.0\r\n"
       "Via: SIP/2.0/UDP {me};branch=z9hG4bK{n}\r\n"
       "From: <sip:u{n}@test>;tag=t{n}\r\n"
       "To: <sip:u{n}@test>\r\n"
       "Call-ID: kv-order-{n}\r\n"
       "CSeq: 1 REGISTER\r\n"
       "Contact: <sip:u{n}@{me}>;expires=600\r\n"
       "Max-Forwards: 70\r\n"
       "Content-Length: 0\r\n\r\n")

answered = 0
WINDOW = 10     # requests in flight: several workers of the node are busy at once
for start in range(0, users, WINDOW):
    batch = range(start, min(start + WINDOW, users))
    for n in batch:
        sock.send(MSG.format(me=me, n=n).encode())
    for _ in batch:
        try:
            if sock.recv(4096).startswith(b"SIP/2.0 200"):
                answered += 1
        except socket.timeout:
            break
print("registered %d of %d users" % (answered, users))
sys.exit(0 if answered == users else 1)
