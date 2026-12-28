"""
Script tạo Self-signed Root CA và chứng chỉ Server cho OGK-Server (TLS 1.2+).
Hỗ trợ giữ nguyên Root CA khi ký lại server.crt cho IP LAN mới (--keep-ca),
tuân thủ chuẩn RFC 5280 (SAN, SKI, AKI, KeyUsage, EKU=serverAuth) và giới hạn
thời hạn leaf cert <= 398 ngày cho iOS Safari / Android Chrome / Python 3.13.

Chạy: python gen_certs.py [--ip <SERVER_LAN_IP>] [--keep-ca] [--out-dir <DIR>]
"""

from __future__ import annotations

import argparse
import datetime
import hashlib
import ipaddress
import socket
import sys
from pathlib import Path
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

# iOS 13+ / Safari / Android Chrome giới hạn leaf cert <= 398 ngày
LEAF_CERT_VALIDITY_DAYS = 395
ROOT_CA_VALIDITY_DAYS = 3650


def _safe_print(text: str) -> None:
    """In an toàn tiếng Việt trên Windows console chưa bật UTF-8 (cp1252/cp437)."""
    try:
        print(text)
    except UnicodeEncodeError:
        enc = getattr(sys.stdout, "encoding", None) or "ascii"
        print(text.encode(enc, errors="replace").decode(enc, errors="replace"))


def get_lan_ip() -> str:
    """Tự động dò IP LAN hiện tại của máy."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("8.8.8.8", 80))
            return s.getsockname()[0]
    except OSError:
        return "127.0.0.1"


def cert_has_ip(cert_path: Path, ip_str: str) -> bool:
    """Kiểm tra xem chứng chỉ X.509 có chứa địa chỉ IP cụ thể trong SAN hay không."""
    if not cert_path.exists():
        return False
    try:
        target = ipaddress.ip_address(ip_str.strip())
        cert = x509.load_pem_x509_certificate(cert_path.read_bytes())
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        return target in san.get_values_for_type(x509.IPAddress)
    except Exception:
        return False


def _create_root_ca(now: datetime.datetime) -> tuple[rsa.RSAPrivateKey, x509.Certificate]:
    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ca_name = x509.Name(
        [
            x509.NameAttribute(NameOID.COUNTRY_NAME, "VN"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "OpenGuard Kids"),
            x509.NameAttribute(NameOID.COMMON_NAME, "OpenGuard Kids Root CA"),
        ]
    )
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=ROOT_CA_VALIDITY_DAYS))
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
    return ca_key, ca_cert


def generate_certs(
    lan_ip: str,
    out_dir: Path,
    *,
    keep_existing_ca: bool = False,
    extra_ips: list[str] | None = None,
) -> dict[str, Any]:
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    now = datetime.datetime.now(datetime.timezone.utc)

    ca_key_path = out_dir / "root_ca.key"
    ca_cert_path = out_dir / "root_ca.crt"
    reused_ca = False

    # 1. Tải lại Root CA sẵn có (nếu keep_existing_ca=True) hoặc tạo mới
    if keep_existing_ca and ca_key_path.exists() and ca_cert_path.exists():
        ca_key = serialization.load_pem_private_key(ca_key_path.read_bytes(), password=None)
        ca_cert = x509.load_pem_x509_certificate(ca_cert_path.read_bytes())
        reused_ca = True
    else:
        ca_key, ca_cert = _create_root_ca(now)
        ca_key_path.write_bytes(
            ca_key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.TraditionalOpenSSL,
                serialization.NoEncryption(),
            )
        )
        ca_cert_path.write_bytes(ca_cert.public_bytes(serialization.Encoding.PEM))

    ca_name = ca_cert.subject

    # 2. Tạo Server key & certificate ký bởi Root CA (RFC 5280 + <= 398 ngày cho iOS/Android)
    srv_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    clean_ip = (lan_ip or "127.0.0.1").strip()
    srv_name = x509.Name(
        [
            x509.NameAttribute(NameOID.COUNTRY_NAME, "VN"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "OpenGuard Kids"),
            x509.NameAttribute(NameOID.COMMON_NAME, clean_ip),
        ]
    )

    ip_set: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = [
        ipaddress.ip_address("127.0.0.1"),
    ]
    for candidate in [clean_ip, *(extra_ips or [])]:
        cand = (candidate or "").strip()
        if not cand:
            continue
        parsed = ipaddress.ip_address(cand)
        if parsed not in ip_set:
            ip_set.append(parsed)

    san_list: list[x509.GeneralName] = [x509.DNSName("localhost")]
    for ip_obj in ip_set:
        san_list.append(x509.IPAddress(ip_obj))

    srv_cert = (
        x509.CertificateBuilder()
        .subject_name(srv_name)
        .issuer_name(ca_name)
        .public_key(srv_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=LEAF_CERT_VALIDITY_DAYS))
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

    (out_dir / "server.key").write_bytes(
        srv_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        )
    )
    (out_dir / "server.crt").write_bytes(srv_cert.public_bytes(serialization.Encoding.PEM))

    # 3. Tính SHA-256 của Root CA (DER) để Agent pin
    root_ca_sha256 = hashlib.sha256(ca_cert.public_bytes(serialization.Encoding.DER)).hexdigest()
    (out_dir / "root_ca_sha256.txt").write_text(root_ca_sha256 + "\n", encoding="utf-8")

    san_ips_str = [str(ip) for ip in ip_set]
    _safe_print("=== TẠO CHỨNG CHỈ THÀNH CÔNG ===")
    _safe_print(f"Server LAN IP  : {clean_ip}")
    _safe_print(f"SAN IPs        : {', '.join(san_ips_str)}")
    _safe_print(f"Root CA        : {'Giữ nguyên Root CA sẵn có' if reused_ca else 'Tạo mới Root CA'}")
    _safe_print(f"Thư mục certs  : {out_dir}")
    _safe_print(f"ROOT_CA_SHA256 : {root_ca_sha256}")
    return {
        "lan_ip": clean_ip,
        "san_ips": san_ips_str,
        "reused_ca": reused_ca,
        "root_ca_sha256": root_ca_sha256,
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Tạo Root CA & Server Cert cho OGK-Server")
    parser.add_argument("--ip", default=None, help="IP LAN của Server (mặc định tự dò)")
    parser.add_argument(
        "--keep-ca",
        action="store_true",
        help="Giữ nguyên root_ca.crt/root_ca.key sẵn có và chỉ ký lại server.crt",
    )
    parser.add_argument(
        "--out-dir",
        default=None,
        help="Thư mục đầu ra cho chứng chỉ (mặc định .runtime/certs)",
    )
    args = parser.parse_args()

    target_ip = args.ip or get_lan_ip()
    target_dir = Path(args.out_dir) if args.out_dir else (Path(__file__).resolve().parent.parent / ".runtime" / "certs")
    generate_certs(target_ip, target_dir, keep_existing_ca=args.keep_ca)
