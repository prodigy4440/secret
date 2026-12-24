"""Puts fingers on libfprint's virtual reader, which only root may do. Only for tests.

It reads the name of the next finger from the file /run/keys/scan.
"""
import os, socket, time

while True:
    time.sleep(0.05)
    try:
        finger = open("/run/keys/scan").read().encode()
        reader = socket.socket(socket.AF_UNIX)
        # Only there while somebody uses the reader.
        reader.connect("/run/keys/finger")
    except OSError:
        continue
    os.unlink("/run/keys/scan")
    reader.sendall(b"SCAN " + finger)
    reader.shutdown(socket.SHUT_WR)
    reader.recv(100)
