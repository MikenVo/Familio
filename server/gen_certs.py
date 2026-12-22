"""
Script tạo Self-signed Root CA và chứng chỉ Server cho OGK-Server (TLS 1.2+).
Chạy: python gen_certs.py [--ip <SERVER_LAN_IP>]
"""

import argparse
import datetime
import hashlib
import ipaddress
import socket
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID


def get_lan_ip() -> str:
    """Tự động dò IP LAN hiện tại của máy."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("8.8.8.8", 80))
            return s.getsockname()[0]
    except OSError:
        return "127.0.0.1"


def generate_certs(lan_ip: str, out_dir: Path) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    now = datetime.datetime.now(datetime.timezone.utc)

    # 1. Tạo Root CA key & self-signed certificate
    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ca_name = x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, "VN"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "OpenGuard Kids"),
        x509.NameAttribute(NameOID.COMMON_NAME, "OpenGuard Kids Root CA"),
    ])
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=3650))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                key_encipherment=False,
                content_commitment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()),
            critical=False,
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),
            critical=False,
        )
        .sign(ca_key, hashes.SHA256())
    )

    # 2. Tạo Server key & certificate ký bởi Root CA (đủ X.509v3 chuẩn RFC 5280 cho OpenSSL 3 / Python 3.13)
    srv_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    srv_name = x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, "VN"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "OpenGuard Kids"),
        x509.NameAttribute(NameOID.COMMON_NAME, lan_ip),
    ])
    san_list: list[x509.GeneralName] = [
        x509.DNSName("localhost"),
        x509.IPAddress(ipaddress.ip_address("127.0.0.1")),
    ]
    if lan_ip != "127.0.0.1":
        san_list.append(x509.IPAddress(ipaddress.ip_address(lan_ip)))
    srv_cert = (
        x509.CertificateBuilder()
        .subject_name(srv_name)
        .issuer_name(ca_name)
        .public_key(srv_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=825))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                key_encipherment=True,
                content_commitment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),
            critical=False,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(srv_key.public_key()),
            critical=False,
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),
            critical=False,
        )
        .add_extension(x509.SubjectAlternativeName(san_list), critical=False)
        .sign(ca_key, hashes.SHA256())
    )

    # 3. Ghi các file ra thư mục certs/
    (out_dir / "root_ca.key").write_bytes(
        ca_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        )
    )
    root_ca_pem = ca_cert.public_bytes(serialization.Encoding.PEM)
    (out_dir / "root_ca.crt").write_bytes(root_ca_pem)

    (out_dir / "server.key").write_bytes(
        srv_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        )
    )
    (out_dir / "server.crt").write_bytes(srv_cert.public_bytes(serialization.Encoding.PEM))

    # 4. Tính SHA-256 của Root CA (DER) để Agent pin
    root_ca_sha256 = hashlib.sha256(ca_cert.public_bytes(serialization.Encoding.DER)).hexdigest()
    (out_dir / "root_ca_sha256.txt").write_text(root_ca_sha256 + "\n", encoding="utf-8")

    print("=== TẠO CHỨNG CHỈ THÀNH CÔNG ===")
    print(f"Server LAN IP  : {lan_ip}")
    print(f"Thư mục certs  : {out_dir}")
    print(f"ROOT_CA_SHA256 : {root_ca_sha256}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Tạo Root CA & Server Cert cho OGK-Server")
    parser.add_argument("--ip", default=None, help="IP LAN của Server (mặc định tự dò)")
    args = parser.parse_args()

    target_ip = args.ip or get_lan_ip()
    generate_certs(target_ip, Path(__file__).parent / "certs")
