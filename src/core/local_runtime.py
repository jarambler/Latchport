"""Windows user's private runtime, trust material and service configuration."""

import ipaddress
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
from datetime import datetime, timedelta, timezone

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from cert_status import IDENTITY, PEM, server_id


def private_folder(path):
    from storage import safe_directory

    path = Path(path).absolute()
    path.mkdir(parents=True, exist_ok=True)
    safe_directory(path)
    system32 = Path(os.environ["SystemRoot"]) / "System32"
    result = subprocess.check_output(
        [str(system32 / "whoami.exe"), "/user", "/fo", "csv", "/nh"],
        creationflags=subprocess.CREATE_NO_WINDOW,
    )
    sid = re.search(rb"S-1-\d+(?:-\d+)+", result)
    if not sid:
        raise RuntimeError("无法读取 Windows 用户 SID")
    subprocess.run(
        [
            str(system32 / "icacls.exe"),
            str(path),
            "/inheritance:r",
            "/grant:r",
            "*" + sid[0].decode("ascii") + ":(OI)(CI)F",
            "*S-1-5-18:(OI)(CI)F",
        ],
        check=True,
        capture_output=True,
        creationflags=subprocess.CREATE_NO_WINDOW,
    )
    return path


def atomic_bytes(path, data):
    with tempfile.NamedTemporaryFile(dir=path.parent, prefix=".write-", delete=False) as out:
        tmp = Path(out.name)
        try:
            out.write(data)
        except BaseException:
            out.close()
            tmp.unlink(missing_ok=True)
            raise
    try:
        os.replace(tmp, path)
    finally:
        tmp.unlink(missing_ok=True)


def write_json(path, value):
    atomic_bytes(path, json.dumps(value, ensure_ascii=False, indent=2).encode())


def config(profile):
    path = profile / "settings.json"
    defaults = dict(
        runtime=str(profile / "runtime"),
        mode="local",
        host="localhost",
        port=8443,
        remote_host="localhost",
        remote_port=8443,
        remote_ca="",
    )
    if path.exists():
        settings = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(settings, dict):
            raise ValueError("启动设置已损坏")
        defaults.update(settings)
    return defaults


def _san(name):
    try:
        return x509.IPAddress(ipaddress.ip_address(name))
    except ValueError:
        name = name.encode("idna").decode()
        if len(name) > 253 or not all(
            re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", part)
            for part in name.split(".")
        ):
            raise ValueError("请输入有效的服务器 DNS 名或 IP 地址")
        return x509.DNSName(name)


def _pem_key(key):
    return key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )


def _certificate(subject, public, issuer, issuer_key, *, ca, names=(), identity=None):
    now = datetime.now(timezone.utc)
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(public)
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=730 if ca else 365))
        .add_extension(x509.BasicConstraints(ca=ca, path_length=0 if ca else None), True)
        .add_extension(x509.KeyUsage(True, False, False, False, False, ca, ca, False, False), True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(public), False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_key.public_key()), False
        )
    )
    if not ca:
        builder = builder.add_extension(x509.SubjectAlternativeName(names), False).add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), False
        )
        if identity is not None:
            builder = builder.add_extension(x509.UnrecognizedExtension(IDENTITY, identity), False)
    return builder.sign(issuer_key, hashes.SHA256())


def _sign_server(runtime, names, ca, ca_key, server_key, previous=b""):
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "File Transfer Server")])
    old = x509.load_pem_x509_certificate(previous) if previous else None
    cert = _certificate(subject, server_key.public_key(), ca.subject, ca_key, ca=False, names=names,
                        identity=server_id(old) if old else None)
    history = [row for row in previous.splitlines() if row.startswith(b"# retired ")]
    if old:
        history.append(f"# retired {old.serial_number:x} {int(datetime.now(timezone.utc).timestamp())}".encode())
    atomic_bytes(runtime/"authority/identity.pem", cert.public_bytes(PEM) + _pem_key(server_key)
                 + b"".join(row + b"\n" for row in history))
    return format(cert.serial_number, "x")


def ensure_runtime(runtime, hostname, *, rotate=False):
    """Preserve existing CA and keys. Extend SAN only for an explicitly selected LAN address."""
    from storage import safe_directory

    runtime = Path(runtime).absolute()
    required = [_san(n) for n in dict.fromkeys(["localhost", "127.0.0.1", "::1", hostname])]
    if runtime.exists():
        safe_directory(runtime)
        for sub in ("authority", "server", "client"):
            safe_directory(runtime / sub)
        identity = runtime/"authority/identity.pem"
        legacy = not identity.exists()
        bundle = ((runtime/"server/server.crt").read_bytes() + (runtime/"server/server.key").read_bytes()
                  if legacy else identity.read_bytes())
        cert = x509.load_pem_x509_certificate(bundle)
        names = list(cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value)
        if not legacy and not rotate and all(n in names for n in required):
            return format(cert.serial_number, "x")
        ca = x509.load_pem_x509_certificate((runtime / "client/ca.crt").read_bytes())
        ca_key = serialization.load_pem_private_key((runtime / "authority/ca.key").read_bytes(), None)
        key = serialization.load_pem_private_key(bundle, None)

        def public_der(certificate_or_key):
            return certificate_or_key.public_key().public_bytes(
                serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
            )

        if public_der(ca) != public_der(ca_key) or public_der(cert) != public_der(key):
            raise ValueError("现有证书与对应私钥不匹配，无法扩展局域网地址。")
        cert.verify_directly_issued_by(ca)
        if legacy:
            atomic_bytes(identity, bundle)
            (runtime/"server/server.crt").unlink()
            (runtime/"server/server.key").unlink()
        if not rotate and all(n in names for n in required):
            return format(cert.serial_number, "x")
        return _sign_server(runtime, list(dict.fromkeys(names + required)), ca, ca_key,
                            ec.generate_private_key(ec.SECP256R1()) if rotate else key, bundle)
    runtime.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=runtime.parent, prefix=".sft-init-") as temp:
        staged = private_folder(Path(temp) / "runtime")
        for sub in ("server/files", "authority", "client"):
            (staged / sub).mkdir(parents=True)
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "File Transfer Private Lab CA")])
        ca_key = ec.generate_private_key(ec.SECP256R1())
        ca = _certificate(name, ca_key.public_key(), name, ca_key, ca=True)
        key = ec.generate_private_key(ec.SECP256R1())
        (staged / "authority/ca.key").write_bytes(_pem_key(ca_key))
        (staged / "client/ca.crt").write_bytes(ca.public_bytes(serialization.Encoding.PEM))
        serial = _sign_server(staged, required, ca, ca_key, key)
        os.rename(staged, runtime)
        return serial
