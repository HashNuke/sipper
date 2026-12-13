#!/usr/bin/env python3
"""Minimal independent TLS SIP peer for Sipper acceptance tests.

Usage: tls_sip_peer.py CERT KEY PORT
Prints READY, PROTOCOL <version>, BYTES <n>, REQUESTS <n> on stdout.
Answers two in-connection SIP requests with 200 OK and exits.
"""
import re
import socket
import ssl
import sys

cert, key, port = sys.argv[1], sys.argv[2], int(sys.argv[3])

context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.minimum_version = ssl.TLSVersion.TLSv1_3
context.maximum_version = ssl.TLSVersion.TLSv1_3
context.load_cert_chain(cert, key)

listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
listener.bind(("127.0.0.1", port))
listener.listen(1)
print("READY", flush=True)

connection, _address = listener.accept()
tls = context.wrap_socket(connection, server_side=True)
print("PROTOCOL", tls.version(), flush=True)
print("EARLY", tls.pending(), flush=True)

buffer = b""
bytes_received = 0
requests = 0

while requests < 2:
    data = tls.recv(4096)
    if not data:
        break

    bytes_received += len(data)
    buffer += data

    while True:
        if b"\r\n\r\n" not in buffer:
            break

        head, rest = buffer.split(b"\r\n\r\n", 1)
        match = re.search(rb"Content-Length:\s*(\d+)", head, re.IGNORECASE)
        length = int(match.group(1)) if match else 0

        if len(rest) < length:
            break

        message, buffer = head, rest[length:]
        headers = {}
        for line in message.split(b"\r\n")[1:]:
            if b":" in line:
                name, value = line.split(b":", 1)
                headers[name.strip().lower()] = value.strip()

        response = b"SIP/2.0 200 OK\r\n"
        for name in (b"Via", b"From", b"To", b"Call-ID", b"CSeq"):
            value = headers.get(name.lower())
            if value is None:
                continue
            if name.lower() == b"to" and b"tag=" not in value.lower():
                value += b";tag=py-peer"
            response += name + b": " + value + b"\r\n"
        response += b"Content-Length: 0\r\n\r\n"
        tls.sendall(response)
        requests += 1

print("BYTES", bytes_received, flush=True)
print("REQUESTS", requests, flush=True)
tls.close()
listener.close()
