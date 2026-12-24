"""Another user on the bus of the system, for Integration/linux.sh.

flood    sends strange and large messages to every program that connects, and to those that will next.
victim   connects often, and says how often such a message arrived."""
import multiprocessing
import os
import re
import socket
import struct
import sys
import threading
import time

BUS = "org.freedesktop.DBus"


def message(kind, serial, fields, body=b"", order="<", extra=b""):
    """`fields` has the number, type and value of each."""
    data = b""
    for code, form, value in fields:
        data += b"\0" * (-len(data) % 8) + bytes([code, 1]) + form.encode() + b"\0"
        if form == "u":
            data += struct.pack(order + "I", value)
        elif form == "g":
            data += bytes([len(value)]) + value.encode() + b"\0"
        else:
            data += struct.pack(order + "I", len(value)) + value.encode() + b"\0"
    if extra:
        data += b"\0" * (-len(data) % 8) + extra
    start = struct.pack(order + "cBBBIII", b"l" if order == "<" else b"B", kind, 1, 1, len(body), serial, len(data))
    return start + data + b"\0" * (-len(data) % 8) + body


def connect():
    bus = socket.socket(socket.AF_UNIX)
    bus.connect("/run/dbus/system_bus_socket")
    bus.sendall(b"\0AUTH EXTERNAL " + str(os.getuid()).encode().hex().encode() + b"\r\n")
    assert bus.recv(200).startswith(b"OK")
    bus.sendall(b"BEGIN\r\n" + call(1, "Hello"))
    return bus


def call(serial, member, text=None):
    fields = [(1, "o", "/org/freedesktop/DBus"), (2, "s", BUS), (3, "s", member), (6, "s", BUS)]
    body = b""
    if text:
        fields.append((8, "g", "s"))
        body = struct.pack("<I", len(text)) + text.encode() + b"\0"
    return message(1, serial, fields, body)


def attacks(name):
    """A field that nobody knows, the other order of bytes, and what looks like an answer that says "false".
    dbus-daemon stops the last one."""
    yield signal(name, extra=b"\xc8\x02ai\0" + b"\0" * 7)
    yield signal(name, order=">")
    for serial in (3, 4):
        yield signal(name, [(5, "u", serial), (8, "g", "v")], b"\x01b\0\0\0\0\0\0")


def large(name):
    return signal(name, [(8, "g", "ay")], struct.pack("<I", 1500000) + b"x" * 1500000)


def signal(name, more=(), body=b"", **rest):
    return message(4, 7, [(1, "o", "/x"), (2, "s", "x.x"), (3, "s", "X"), (6, "s", name), *more], body, **rest)


def flood():
    newest = multiprocessing.Value("Q", 0)
    for number in range(4):
        multiprocessing.Process(target=send, args=(newest, number == 0), daemon=True).start()
    # On a connection of its own, so that nothing else delays it.
    bus = connect()
    bus.sendall(call(2, "AddMatch", "type='signal',member='NameOwnerChanged'"))
    print("ready", flush=True)
    while data := bus.recv(1 << 16):
        newest.value = max([newest.value] + [int(name) for name in re.findall(rb":1\.(\d+)\0", data)])


def send(newest, is_large):
    bus = connect()

    def drain():
        while bus.recv(1 << 20):
            pass

    threading.Thread(target=drain, daemon=True).start()
    while True:
        # A name that nobody has yet is an error, so only the next ones are worth it.
        names = [f":1.{newest.value + number}" for number in range(3)]
        bus.sendall(b"".join(small for name in names for small in attacks(name)))
        if is_large:
            bus.sendall(large(names[1]))


def victim():
    """For 100 connections or 20 seconds. dbus-broker, as on Fedora, lets much more through than dbus-daemon, and
    sometimes no answer comes any more. The service has a time limit for that, so this has one too."""
    got = tried = 0
    end = time.monotonic() + 20
    while tried < 100 and time.monotonic() < end:
        bus = connect()
        data, was_reached = b"", False
        bus.settimeout(1)
        try:
            # One call after the other, as the service does.
            for serial in range(2, 12):
                bus.sendall(call(serial, "GetId"))
                answer = b"\x05\x01u\0" + struct.pack("<I", serial)
                while answer not in data:
                    # Without an answer the flood alone would keep this going for ever.
                    if time.monotonic() > end:
                        raise TimeoutError
                    # Only the end of what is known already, in case something is cut in two.
                    data = data[-16:] + bus.recv(1 << 20)
                    was_reached = was_reached or b"x.x\0" in data
        except TimeoutError:
            pass
        got += was_reached
        tried += 1
        bus.close()
    print("reached", got, "of", tried)


{"flood": flood, "victim": victim}[sys.argv[1]]()
