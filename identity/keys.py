"""Ed25519, каноническое представление контакта и подпись discovery RPC."""
from dataclasses import asdict, dataclass
from hashlib import sha256
import json
import os
from pathlib import Path
import re
from tempfile import NamedTemporaryFile

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from config.settings import NODE_ID_BITS, ipv4
from transport.framing import Frame, VERSION, unique_object


def node_id(value):
    digits = NODE_ID_BITS // 4
    if not isinstance(value, str) or not re.fullmatch(rf"[0-9a-f]{{{digits}}}", value):
        raise ValueError(f"NodeID должен содержать {digits} строчных hex-цифр")
    return value


@dataclass(frozen=True)
class Contact:
    node_id: str
    public_key: str
    host: str
    port: int

    @property
    def address(self):
        return self.host, self.port

    @classmethod
    def parse(cls, obj):
        if not isinstance(obj, dict) or obj.keys() != {"node_id", "public_key", "host", "port"}:
            raise ValueError("неверная схема контакта")
        pk = bytes.fromhex(node_id(obj["public_key"]))
        if sha256(pk).hexdigest() != node_id(obj["node_id"]):
            raise ValueError("NodeID не соответствует открытому ключу")
        ipv4(obj["host"])
        if type(obj["port"]) is not int or not 1 <= obj["port"] <= 65535:
            raise ValueError("неверный порт контакта")
        return cls(**obj)


def load_key(directory: Path):
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    path = directory / "identity.key"
    if not path.exists():
        # Публикуем целый файл одним hard link. Уже существующий ключ не заменяется.
        with NamedTemporaryFile(dir=directory, prefix=".key-", delete=False) as tmp:
            temp = Path(tmp.name)
            try:
                tmp.write(Ed25519PrivateKey.generate().private_bytes_raw())
                tmp.flush()
                os.fsync(tmp.fileno())
            except BaseException:
                tmp.close()
                temp.unlink()
                raise
        try:
            os.link(temp, path)
        except FileExistsError:
            pass
        finally:
            temp.unlink()
    return Ed25519PrivateKey.from_private_bytes(path.read_bytes())


def canonical(obj) -> bytes:
    return json.dumps(obj, ensure_ascii=True, separators=(",", ":"), sort_keys=True, allow_nan=False).encode("ascii")


def discovery_payload_size(k: int) -> int:
    """Место для подписанного ответа с k контактами максимальной длины."""
    contact = asdict(Contact("0" * (NODE_ID_BITS // 4), "0" * 64, "255.255.255.254", 65535))
    return len(canonical({"sender": contact, "data": {"contacts": [contact] * k}, "sig": "0" * 128}))


def transcript(kind, flags, request_id, content):
    return b"overlay-discovery-v1\0" + bytes([VERSION, kind]) + int(flags).to_bytes(2, "big") + request_id.bytes + canonical(content)


class Identity:
    def __init__(self, directory, host, port):
        self.key = load_key(directory)
        public = self.key.public_key().public_bytes_raw()
        self.contact = Contact(sha256(public).hexdigest(), public.hex(), host, port)

    def frame(self, kind, flags, request_id, data):
        content = {"sender": asdict(self.contact), "data": data}
        sig = self.key.sign(transcript(kind, flags, request_id, content))
        return Frame(kind, flags, request_id, canonical({**content, "sig": sig.hex()}))


def verify(frame: Frame, expected_id=None):
    obj = json.loads(frame.payload.decode("utf-8"), object_pairs_hook=unique_object)
    if not isinstance(obj, dict) or obj.keys() != {"sender", "data", "sig"} or not isinstance(obj["data"], dict):
        raise ValueError("неверный конверт RPC")
    contact = Contact.parse(obj["sender"])
    if expected_id is not None and contact.node_id != expected_id:
        raise ValueError("ответил узел с другим NodeID")
    sig = obj.pop("sig")
    if not isinstance(sig, str) or not re.fullmatch("[0-9a-f]{128}", sig):
        raise ValueError("неверный формат подписи")
    key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(contact.public_key))
    try:
        key.verify(bytes.fromhex(sig), transcript(frame.kind, frame.flags, frame.request_id, obj))
    except InvalidSignature as exc:
        raise ValueError("неверная подпись RPC") from exc
    return contact, obj["data"]
