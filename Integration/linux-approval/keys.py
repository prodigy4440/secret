"""Pretend security keys for the real tools of libfido2. Only for tests.

A file /run/keys/N.key plugs in /dev/hidrawN. Its words say which key it is, whether somebody touches it, and
what it wants: `a touch`, or `b touch pin always`. Removing the file unplugs it.
"""
import hashlib, hmac, os, select, socket, stat, struct, threading, time
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

FOLDER = "/run/keys"
PIN = b"1234"


def encode(value):
    def head(kind, number):
        for size, extra in ((24, None), (1 << 8, "B"), (1 << 16, ">H"), (1 << 32, ">I")):
            if number < size:
                if extra is None:
                    return bytes([kind << 5 | number])
                return bytes([kind << 5 | {"B": 24, ">H": 25, ">I": 26}[extra]]) + struct.pack(extra, number)

    if isinstance(value, bool):
        return b"\xf5" if value else b"\xf4"
    if isinstance(value, int):
        return head(0, value) if value >= 0 else head(1, -1 - value)
    if isinstance(value, bytes):
        return head(2, len(value)) + value
    if isinstance(value, str):
        return head(3, len(value.encode())) + value.encode()
    if isinstance(value, list):
        return head(4, len(value)) + b"".join(map(encode, value))
    # libfido2 refuses any other order.
    items = sorted((encode(k), encode(v)) for k, v in value.items())
    return head(5, len(value)) + b"".join(k + v for k, v in items)


def decode(data):
    def item(at):
        kind, number = data[at] >> 5, data[at] & 31
        at += 1
        if number >= 24 and kind != 7:
            size = 1 << (number - 24)
            number, at = int.from_bytes(data[at:at + size], "big"), at + size
        if kind == 0:
            return number, at
        if kind == 1:
            return -1 - number, at
        if kind in (2, 3):
            part = data[at:at + number]
            return (part if kind == 2 else part.decode()), at + number
        if kind == 4:
            result = []
            for _ in range(number):
                value, at = item(at)
                result.append(value)
            return result, at
        if kind == 5:
            result = {}
            for _ in range(number):
                key, at = item(at)
                result[key], at = item(at)
            return result, at
        return {20: False, 21: True}.get(number), at

    return item(0)[0]


class Problem(Exception):
    pass


def numbers(key):
    public = key.public_key().public_numbers()
    return public.x.to_bytes(32, "big"), public.y.to_bytes(32, "big")


class Key:
    def __init__(self):
        self.credentials = {}
        self.agreement = ec.generate_private_key(ec.SECP256R1())
        self.token = os.urandom(32)
        self.tries = 8
        self.count = 0

    def answer(self, message, words, touch):
        wants_pin = "pin" in words
        command, value = message[0], decode(message[1:]) if len(message) > 1 else {}
        if command == 4:
            return {1: ["FIDO_2_0"], 3: bytes(16), 4: {"rk": False, "up": True, "clientPin": wants_pin},
                    5: 1200, 6: [1]}
        if command == 6:
            return self.pin(value)
        if command not in (1, 2):
            raise Problem(0x01)
        verified = False
        proof = value.get(8 if command == 1 else 6)
        if proof is not None:
            digest = value[1 if command == 1 else 2]
            if not hmac.compare_digest(proof, hmac.new(self.token, digest, "sha256").digest()[:16]):
                raise Problem(0x33)
            verified = True
        if wants_pin and not verified and (command == 1 or "always" in words):
            raise Problem(0x36)
        self.count += 1
        if command == 1:
            touch()
            credential, private = os.urandom(64), ec.generate_private_key(ec.SECP256R1())
            self.credentials[credential] = (value[2]["id"], private)
            x, y = numbers(private)
            data = self.data(value[2]["id"], 0x41 | (4 if verified else 0)) + bytes(16)
            data += struct.pack(">H", 64) + credential + encode({1: 2, 3: -7, -1: 1, -2: x, -3: y})
            signature = private.sign(data + value[1], ec.ECDSA(hashes.SHA256()))
            return {1: "packed", 2: data, 3: {"alg": -7, "sig": signature}}
        for item in value.get(3, []):
            party, private = self.credentials.get(item["id"], (None, None))
            if party != value[1]:
                continue
            silent = value.get(5, {}).get("up") is False
            if not silent:
                touch()
            data = self.data(party, (0 if silent else 1) | (4 if verified else 0))
            signature = private.sign(data + value[2], ec.ECDSA(hashes.SHA256()))
            return {1: {"type": "public-key", "id": item["id"]}, 2: data, 3: signature}
        raise Problem(0x2E)

    def data(self, party, flags):
        return hashlib.sha256(party.encode()).digest() + bytes([flags]) + struct.pack(">I", self.count)

    def pin(self, value):
        if value[2] == 1:
            return {3: self.tries}
        if value[2] == 2:
            x, y = numbers(self.agreement)
            return {1: {1: 2, 3: -25, -1: 1, -2: x, -3: y}}
        if value[2] != 5:
            raise Problem(0x3E)
        point = ec.EllipticCurvePublicNumbers(
            int.from_bytes(value[3][-2], "big"), int.from_bytes(value[3][-3], "big"), ec.SECP256R1())
        secret = hashlib.sha256(self.agreement.exchange(ec.ECDH(), point.public_key())).digest()
        cipher = Cipher(algorithms.AES(secret), modes.CBC(bytes(16)))
        work = cipher.decryptor()
        if work.update(value[6]) + work.finalize() != hashlib.sha256(PIN).digest()[:16]:
            self.tries -= 1
            self.agreement = ec.generate_private_key(ec.SECP256R1())
            raise Problem(0x31)
        self.tries = 8
        work = cipher.encryptor()
        return {2: work.update(self.token) + work.finalize()}


class Device:
    def __init__(self, number, key):
        self.file, self.key = f"{FOLDER}/{number}.key", key
        self.path = f"{FOLDER}/hidraw{number}"
        self.server = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        # `secret` looks for a real device. The tools never open this one, see devices.c.
        self.node = f"/dev/hidraw{number}"
        os.mknod(self.node, 0o600 | stat.S_IFCHR, os.makedev(1, 3))
        self.server.bind(self.path)
        # As udev does for whoever sits at the computer.
        os.chmod(self.path, 0o666)
        self.server.listen(8)
        threading.Thread(target=self.serve, daemon=True).start()

    def words(self):
        try:
            return open(self.file).read().split()
        except OSError:
            return None

    def unplug(self):
        os.unlink(self.node)
        os.unlink(self.path)
        self.server.shutdown(socket.SHUT_RDWR)

    def serve(self):
        while True:
            try:
                connection = self.server.accept()[0]
            except OSError:
                return
            threading.Thread(target=self.talk, args=(connection,), daemon=True).start()

    def talk(self, connection):
        try:
            with connection:
                self.messages(connection)
        except OSError:
            pass

    def messages(self, connection):
        channel, command, size, data = b"", 0, 0, b""

        def send(command, data):
            packets = [bytes([0x80 | command]) + struct.pack(">H", len(data)) + data[:57]]
            for number, at in enumerate(range(57, len(data), 59)):
                packets.append(bytes([number]) + data[at:at + 59])
            for packet in packets:
                connection.send((channel + packet).ljust(64, b"\0"))

        def touch():
            while True:
                words = self.words()
                if words is None:
                    raise OSError("unplugged")
                if "touch" in words:
                    return
                send(0x3B, b"\x02")
                if select.select([connection], [], [], 0.1)[0]:
                    # Cancelled, or the tool is gone.
                    if not connection.recv(65):
                        raise OSError("ended")
                    raise Problem(0x2D)

        while True:
            while True:
                packet = connection.recv(65)
                if not packet or self.words() is None:
                    return
                packet = packet[1:]
                if packet[4] & 0x80:
                    channel, command = packet[:4], packet[4] & 0x7F
                    size, data = struct.unpack(">H", packet[5:7])[0], packet[7:]
                else:
                    data += packet[5:]
                if len(data) >= size:
                    break
            data = data[:size]
            if command == 0x06:
                send(0x06, data + b"\0\0\0\x01" + bytes([2, 1, 0, 0, 0x0C]))
            elif command == 0x10:
                try:
                    send(0x10, b"\0" + encode(self.key.answer(data, self.words() or [], touch)))
                except Problem as problem:
                    send(0x10, bytes([problem.args[0]]))


def main():
    os.makedirs(FOLDER, exist_ok=True)
    keys, devices = {}, {}
    while True:
        plugged = {file[:-4] for file in os.listdir(FOLDER) if file.endswith(".key")}
        for number in plugged - devices.keys():
            words = open(f"{FOLDER}/{number}.key").read().split()
            if words:
                devices[number] = Device(number, keys.setdefault(words[0], Key()))
        for number in devices.keys() - plugged:
            devices.pop(number).unplug()
        time.sleep(0.02)


main()
