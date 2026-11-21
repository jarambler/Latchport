"""Fresh, issuer-signed OCSP status before any credentials or worker tickets leave the client."""
from datetime import datetime, timedelta, timezone
import hashlib
import os
import ssl
from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509 import ocsp

IDENTITY = x509.ObjectIdentifier("2.25.256974655392152001244481224610758968347")
PEM = serialization.Encoding.PEM
DER = serialization.Encoding.DER


def server_id(cert):
    try:
        value = cert.extensions.get_extension_for_oid(IDENTITY).value.value
    except x509.ExtensionNotFound:
        value = hashlib.sha256(cert.public_key().public_bytes(
            DER, serialization.PublicFormat.SubjectPublicKeyInfo)).digest()
    if len(value) != 32:
        raise ValueError("服务器身份无效")
    return value


def retired(bundle):
    return {int(row.split()[2], 16): int(row.split()[3]) for row in bundle.splitlines()
            if row.startswith(b"# retired ")}


class Responder:
    def __init__(self, runtime):
        self.path = runtime/"authority/identity.pem"
        self.ca = x509.load_pem_x509_certificate((runtime/"client/ca.crt").read_bytes())
        self.key = serialization.load_pem_private_key((runtime/"authority/ca.key").read_bytes(), None)

    def __call__(self, serial, nonce):
        bundle = self.path.read_bytes()
        active = x509.load_pem_x509_certificate(bundle)
        when = retired(bundle).get(serial)
        if serial != active.serial_number and when is None:
            return ocsp.OCSPResponseBuilder.build_unsuccessful(ocsp.OCSPResponseStatus.UNAUTHORIZED).public_bytes(DER)
        now = datetime.now(timezone.utc)
        ref = ocsp.OCSPRequestBuilder().add_certificate(active, self.ca, hashes.SHA256()).build()
        return (ocsp.OCSPResponseBuilder().add_response_by_hash(
            ref.issuer_name_hash, ref.issuer_key_hash, serial, hashes.SHA256(),
            ocsp.OCSPCertStatus.REVOKED if when is not None else ocsp.OCSPCertStatus.GOOD,
            now, now + timedelta(minutes=2),
            datetime.fromtimestamp(when, timezone.utc) if when is not None else None,
            x509.ReasonFlags.superseded if when is not None else None)
            .responder_id(ocsp.OCSPResponderEncoding.HASH, self.ca)
            .add_extension(x509.OCSPNonce(nonce), False).sign(self.key, hashes.SHA256()).public_bytes(DER))


def verify_status(sock, ca):
    from protocol import send_frame, recv_frame
    cert = x509.load_der_x509_certificate(sock.getpeercert(binary_form=True))
    nonce = os.urandom(32)
    send_frame(sock, "STATUS", {"serial": format(cert.serial_number, "x"), "nonce": nonce.hex()})
    kind, info, payload = recv_frame(sock, idle_timeout=8)
    try:
        if kind != "OK" or payload:
            raise ValueError()
        issuer = x509.load_pem_x509_certificate(ca.read_bytes())
        cert.verify_directly_issued_by(issuer)
        response = ocsp.load_der_ocsp_response(bytes.fromhex(info["ocsp"]))
        if response.response_status != ocsp.OCSPResponseStatus.SUCCESSFUL:
            raise ValueError()
        issuer.public_key().verify(response.signature, response.tbs_response_bytes, ec.ECDSA(hashes.SHA256()))
        expected = ocsp.OCSPRequestBuilder().add_certificate(cert, issuer, hashes.SHA256()).build()
        now = datetime.now(timezone.utc)
        if (response.serial_number != cert.serial_number or response.issuer_key_hash != expected.issuer_key_hash
                or response.issuer_name_hash != expected.issuer_name_hash
                or response.extensions.get_extension_for_class(x509.OCSPNonce).value.nonce != nonce
                or not response.this_update_utc - timedelta(minutes=2) <= now <= response.next_update_utc):
            raise ValueError()
        if response.certificate_status != ocsp.OCSPCertStatus.GOOD:
            raise ssl.SSLCertVerificationError("服务器证书已撤销")
    except ssl.SSLCertVerificationError:
        raise
    except (ValueError, KeyError, TypeError, x509.ExtensionNotFound, InvalidSignature) as exc:
        raise ssl.SSLCertVerificationError("服务器证书状态无法验证，请联系服务管理者") from exc
    return cert
