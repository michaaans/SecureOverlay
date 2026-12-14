"""Однократная локальная подготовка стенда. Закрытый ключ УЦ не записывается на диск."""
import argparse
from datetime import datetime, timedelta, timezone
from hashlib import sha256
from ipaddress import IPv4Address
import json
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from config.settings import Settings, endpoint, load
from identity.keys import load_key


def name(value):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, value)])


def certificate_peer(cert):
    """Проверяется дополнительно к проверке цепочки в OpenSSL."""
    key = cert.public_key()
    if not isinstance(key, Ed25519PublicKey):
        raise ValueError("ожидался ключ Ed25519")
    actual = sha256(key.public_bytes_raw()).hexdigest()
    if cert.subject != name(actual):
        raise ValueError("NodeID сертификата не соответствует ключу")
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        addresses = san.get_values_for_type(x509.UniformResourceIdentifier)
        ips = san.get_values_for_type(x509.IPAddress)
    except x509.ExtensionNotFound as exc:
        raise ValueError("нет адреса в сертификате") from exc
    if len(addresses) != 1 or len(ips) != 1:
        raise ValueError("неоднозначный адрес узла")
    host = str(ips[0])
    prefix = f"overlay://{host}:"
    if not addresses[0].startswith(prefix):
        raise ValueError("IP и URI сертификата расходятся")
    port = addresses[0][len(prefix):]
    if port == "0":
        return actual, host, 0
    return (actual, *endpoint(f"{host}:{port}"))


class Authority:
    """Вызывается только организатором стенда до запуска его узлов."""
    def __init__(self):
        self._key = Ed25519PrivateKey.generate()
        self._issuer = name("Overlay lab CA")
        self._issued = {}
        self.root = (self._builder(self._issuer, self._key.public_key(), True)
                     .sign(self._key, None))

    def _builder(self, subject, public, ca):
        now = datetime.now(timezone.utc)
        return (x509.CertificateBuilder().issuer_name(self._issuer).subject_name(subject)
                .public_key(public).serial_number(x509.random_serial_number())
                .not_valid_before(now - timedelta(minutes=5)).not_valid_after(now + timedelta(days=365))
                .add_extension(x509.BasicConstraints(ca=ca, path_length=0 if ca else None), critical=True)
                .add_extension(x509.KeyUsage(digital_signature=not ca, content_commitment=False,
                                             key_encipherment=False, data_encipherment=False,
                                             key_agreement=False, key_cert_sign=ca, crl_sign=ca,
                                             encipher_only=False, decipher_only=False), critical=True)
                .add_extension(x509.SubjectKeyIdentifier.from_public_key(public), critical=False)
                .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(self._key.public_key()),
                               critical=False))

    def issue(self, directory, host, port, seeds=None):
        public = load_key(directory).public_key()
        uid = sha256(public.public_bytes_raw()).hexdigest()
        if port and self._issued.setdefault((host, port), uid) != uid:
            raise ValueError(f"адрес {host}:{port} уже выдан другому NodeID")
        san = x509.SubjectAlternativeName([x509.IPAddress(IPv4Address(host)),
                                           x509.UniformResourceIdentifier(f"overlay://{host}:{port}")])
        roles = x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH, ExtendedKeyUsageOID.SERVER_AUTH])
        leaf = (self._builder(name(uid), public, False).add_extension(san, critical=False)
                .add_extension(roles, critical=False).sign(self._key, None))
        (directory / "node.pem").write_bytes(leaf.public_bytes(Encoding.PEM))
        (directory / "ca.pem").write_bytes(self.root.public_bytes(Encoding.PEM))
        (directory / "seeds.json").write_text(json.dumps(seeds or {}, indent=2), encoding="utf-8")
        return uid


def prepare(configs, root=None, renew=False):
    """Узлу выдаются только pins его bootstrap-контактов."""
    plans = []
    for i, cfg in enumerate(configs):
        cfg.validate()
        directory = (root / chr(ord("A") + i) if root is not None
                     else cfg.state_dir or Path("state") / f"node-{cfg.port}")
        if (directory / "node.pem").exists() or (directory / "ca.pem").exists():
            if not renew:
                raise ValueError(f"{directory} уже подготовлен. Для плановой замены УЦ укажите --renew")
            if not (directory / "identity.key").is_file():
                raise ValueError(f"{directory}: отсутствует прежний identity.key")
        plans.append((cfg, directory))
    if len({d.resolve() for _, d in plans}) != len(plans):
        raise ValueError("нужны разные каталоги состояния")
    addresses = [(c.host, c.port) for c, _ in plans if c.port]
    if len(set(addresses)) != len(addresses):
        raise ValueError("повтор адреса узла в профилях")
    for cfg, _ in plans:
        for seed in cfg.bootstrap:
            if seed not in addresses:
                raise ValueError(f"добавьте профиль bootstrap {seed} в этот же выпуск")
    ids = [sha256(load_key(d).public_key().public_bytes_raw()).hexdigest() for _, d in plans]
    if len(set(ids)) != len(ids):
        raise ValueError("два каталога используют одну identity")
    by_address = {(cfg.host, cfg.port): uid for (cfg, _), uid in zip(plans, ids)}
    ca = Authority()
    for cfg, directory in plans:
        pins = {f"{h}:{p}": by_address[h, p] for h, p in cfg.bootstrap}
        uid = ca.issue(directory, cfg.host, cfg.port, pins)
        print(f"{directory}  {cfg.host}:{cfg.port}  NodeID {uid}")


def main():
    parser = argparse.ArgumentParser(description="Выпустить сертификаты для одной группы узлов")
    parser.add_argument("profiles", type=Path, nargs="*", help="профили по порядку, по умолчанию node1..node5")
    parser.add_argument("--ports", nargs="+", type=int, help="вместо профилей — порты loopback без bootstrap")
    parser.add_argument("--root", type=Path, help="использовать подкаталоги A, B, C, ... в заданном каталоге")
    parser.add_argument("--renew", action="store_true", help="переиздать сертификаты всей остановленной группы")
    args = parser.parse_args()
    if args.ports and args.profiles:
        parser.error("задайте либо профили, либо --ports")
    try:
        if args.ports:
            if 0 in args.ports and args.root is None:
                parser.error("для автоматического порта нужен --root")
            configs = [Settings(port=p, state_dir=Path("state") / f"node-{p}") for p in args.ports]
        else:
            paths = args.profiles or [Path(f"config/node{i}.toml") for i in range(1, 6)]
            configs = [load(p, {}) for p in paths]
        if args.root and len(configs) > 26:
            parser.error("для --root поддерживается до 26 каталогов A–Z")
        prepare(configs, args.root, args.renew)
    except (OSError, ValueError, TypeError) as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    main()
