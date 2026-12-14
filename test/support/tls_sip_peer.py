#!/usr/bin/env python3
"""Minimal independent TLS SIP peer for Sipper acceptance tests.

Usage: tls_sip_peer.py CERT KEY PORT [CONNECTIONS] [REQUESTS_PER_CONNECTION] [CURVE] [MODE]
Prints PORT and READY, then SNI/PROTOCOL/EARLY per connection, then BYTES, REQUESTS and
CONNECTIONS. Supports OPTIONS, INVITE with ACK and BYE, or CANCEL crossing a 487. Exits after the configured
number of connections.
"""
import re
import socket
import ssl
import sys

cert, key, port = sys.argv[1], sys.argv[2], int(sys.argv[3])
connections = int(sys.argv[4]) if len(sys.argv) > 4 else 1
per_connection = int(sys.argv[5]) if len(sys.argv) > 5 else 2

mode = sys.argv[7] if len(sys.argv) > 7 else "options"
context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.minimum_version = ssl.TLSVersion.TLSv1_3
context.maximum_version = ssl.TLSVersion.TLSv1_3
context.load_cert_chain(cert, key)
if len(sys.argv) > 6:
    context.set_ecdh_curve(sys.argv[6])


def remember_name(tls, name, _context):
    # RFC 9846 §4.2.2 allows another ClientHello after HelloRetryRequest.
    # Require the same name on every callback for this one connection.
    if not name or getattr(tls, "requested_name", name) != name:
        return ssl.ALERT_DESCRIPTION_ILLEGAL_PARAMETER
    tls.requested_name = name
    observed.add(name)


context.set_servername_callback(remember_name)

listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
listener.bind(("127.0.0.1", port))
listener.listen(connections)
listener.settimeout(8)
print("PORT", listener.getsockname()[1], flush=True)
print("READY", flush=True)

total_bytes = 0
total_requests = 0


def read_message(tls, buffer):
    while True:
        if b"\r\n\r\n" in buffer:
            head, rest = buffer.split(b"\r\n\r\n", 1)
            match = re.search(rb"Content-Length:\s*(\d+)", head, re.IGNORECASE)
            length = int(match.group(1)) if match else 0
            if len(rest) >= length:
                return head, rest[:length], rest[length:], True
        data = tls.recv(4096)
        if not data:
            return None, b"", buffer, False
        buffer += data


sessions = []
for _ in range(connections):
    connection, _address = listener.accept()
    connection.settimeout(8)
    observed = set()
    try:
        tls = context.wrap_socket(connection, server_side=True)
    except ssl.SSLError:
        if len(observed) != 1:
            raise
        print("SNI", observed.pop(), flush=True)
        print("REJECTED", flush=True)
        continue
    sessions.append(tls)
    print("SNI", tls.requested_name, flush=True)
    print("PROTOCOL", tls.version(), flush=True)
    print("EARLY", tls.pending(), flush=True)

    buffer = b""

    for _ in range(per_connection):
        message, body, buffer, ok = read_message(tls, buffer)
        if not ok:
            break

        total_bytes += len(message)
        headers = {}
        for line in message.split(b"\r\n")[1:]:
            if b":" in line:
                name, value = line.split(b":", 1)
                headers[name.strip().lower()] = value.strip()

        method, target, _version = message.split(b"\r\n", 1)[0].split()
        total_requests += 1
        if mode != "options":
            print("METHOD", method.decode("ascii"), flush=True)
            assert headers[b"via"].startswith(b"SIP/2.0/TLS ")
            assert headers[b"cseq"].endswith(b" " + method)
            if method == b"INVITE":
                invite = headers
                assert headers[b"content-type"] == b"application/sdp"
                assert body == b"local"
                assert target == b"sips:601@voice.example.test"
                assert headers[b"contact"] == b"<sips:600@ua.example.test:5091>"
            else:
                assert body == b""
                assert headers[b"call-id"] == invite[b"call-id"]
                if mode == "cancel":
                    assert headers[b"via"] == invite[b"via"]
                    assert target == b"sips:601@voice.example.test"
                else:
                    assert target == b"sips:callee@voice.example.test"
                    assert headers[b"via"] != invite[b"via"]
            if method == b"ACK":
                continue

        response = b"SIP/2.0 200 OK\r\n"
        for name in (b"Via", b"From", b"To", b"Call-ID", b"CSeq"):
            value = headers.get(name.lower())
            if value is None:
                continue
            if name.lower() == b"to" and b"tag=" not in value.lower():
                value += b";tag=py-peer"
            response += name + b": " + value + b"\r\n"
        if method == b"INVITE" and mode == "call":
            response += b"Contact: <sips:callee@voice.example.test>\r\n"
            response += b"Content-Type: application/sdp\r\nContent-Length: 6\r\n\r\nanswer"
        else:
            response += b"Content-Length: 0\r\n\r\n"
        if mode == "cancel" and method == b"INVITE":
            final = response.replace(b"200 OK", b"487 Request Terminated", 1)
            response = response.replace(b"200 OK", b"180 Ringing", 1)
        elif mode == "cancel" and method == b"CANCEL":
            response += final
        tls.sendall(response)

# Leave every session available for reuse until all names have been tried.
for tls in sessions:
    tls.close()

print("BYTES", total_bytes, flush=True)
print("REQUESTS", total_requests, flush=True)
print("CONNECTIONS", connections, flush=True)
listener.close()
