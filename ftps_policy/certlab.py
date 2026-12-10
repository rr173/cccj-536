"""Certificate / PKI helpers for the rotating FTPS policy station.

The runtime policy engine only needs Python's standard-library :mod:`ssl`
module.  This module is used by the acceptance tests (and by operators who
want a ready-made PKI) to mint a small test PKI with the ``openssl`` CLI:

* one or more server certificate authorities (each endpoint policy carries
  its own server certificate chain),
* one or more device certificate authorities (each endpoint policy carries
  its own trusted device CA),
* server leaf certificates with ``subjectAltName`` (IP + DNS),
* device leaf certificates with ``clientAuth`` extended key usage.

Every fingerprint reported by :mod:`ftps_policy` is the SHA-256 of the DER
encoding of the certificate (the same bytes OpenSSL prints as
``sha256 Fingerprint``).
"""

from __future__ import annotations

import base64
import hashlib
import os
import shutil
import subprocess
import tempfile
from dataclasses import dataclass
from typing import Iterable, List, Optional, Sequence


class CertLabError(RuntimeError):
    """Raised when the local PKI tooling fails."""


# ---------------------------------------------------------------------------
# PEM / fingerprint helpers (pure Python, no third-party dependency)
# ---------------------------------------------------------------------------

_PEM_BEGIN = b"-----BEGIN CERTIFICATE-----"
_PEM_END = b"-----END CERTIFICATE-----"


def pem_certificate_blocks(pem: bytes | str) -> List[bytes]:
    """Return the DER encoding of every CERTIFICATE PEM block in *pem*."""
    if isinstance(pem, str):
        pem = pem.encode("utf-8")
    ders: List[bytes] = []
    start = 0
    while True:
        begin = pem.find(_PEM_BEGIN, start)
        if begin == -1:
            break
        end = pem.find(_PEM_END, begin)
        if end == -1:
            raise CertLabError("PEM certificate block is truncated")
        b64 = pem[begin + len(_PEM_BEGIN) : end]
        try:
            ders.append(base64.b64decode(b"".join(b64.split()), validate=True))
        except Exception as err:  # noqa: BLE001
            raise CertLabError(f"invalid base64 in PEM certificate: {err}") from err
        start = end + len(_PEM_END)
    if not ders:
        raise CertLabError("no CERTIFICATE PEM block found in material")
    return ders


def certificate_fingerprint_sha256(der: bytes) -> str:
    """Return the hex SHA-256 fingerprint of a DER certificate."""
    return hashlib.sha256(der).hexdigest()


def fingerprints_in_pem(pem: bytes | str) -> List[str]:
    return [certificate_fingerprint_sha256(der) for der in pem_certificate_blocks(pem)]


def decode_cert_metadata(pem_path: str) -> dict:
    """Best-effort subject/issuer/not-after metadata for the first cert.

    Uses CPython's private ``_test_decode_cert`` (which is what the standard
    library itself uses for test support) and falls back to fingerprints.
    """
    meta: dict = {"path": pem_path}
    try:
        import ssl

        decoded = ssl._ssl._test_decode_cert(os.path.abspath(pem_path))  # type: ignore[attr-defined]
        meta["subject"] = _rdn_to_string(decoded.get("subject", ()))
        meta["issuer"] = _rdn_to_string(decoded.get("issuer", ()))
        meta["notBefore"] = decoded.get("notBefore")
        meta["notAfter"] = decoded.get("notAfter")
        meta["serialNumber"] = decoded.get("serialNumber")
    except Exception as err:  # noqa: BLE001
        meta["decode_error"] = str(err)
    try:
        with open(pem_path, "rb") as fh:
            meta["fingerprint_sha256"] = fingerprints_in_pem(fh.read())[0]
    except Exception:  # noqa: BLE001
        pass
    return meta


def _rdn_to_string(rdn: Sequence[Sequence[tuple]]) -> str:
    parts: List[str] = []
    for rdn in rdn:
        for key, value in rdn:
            parts.append(f"{key}={value}")
    return ",".join(parts)


# ---------------------------------------------------------------------------
# openssl-backed PKI factory
# ---------------------------------------------------------------------------


def find_openssl() -> str:
    exe = shutil.which("openssl")
    if not exe:
        raise CertLabError(
            "the 'openssl' CLI is required to mint test certificates but was "
            "not found on PATH"
        )
    return exe


def _run_openssl(args: Sequence[str], *, cwd: Optional[str] = None) -> bytes:
    exe = find_openssl()
    proc = subprocess.run(
        [exe, *args],
        cwd=cwd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )
    if proc.returncode != 0:
        detail = proc.stderr.decode("utf-8", "replace").strip()
        raise CertLabError(
            f"openssl {' '.join(args[:3])} ... failed ({proc.returncode}): {detail[-800:]}"
        )
    return proc.stdout


@dataclass(frozen=True)
class CertPaths:
    cert: str
    key: str
    chain: Optional[str] = None

    @property
    def chain_or_cert(self) -> str:
        return self.chain or self.cert


def generate_ca(workdir: str, name: str, cn: str) -> CertPaths:
    """Create a self-signed root CA named ``ca-<name>`` under *workdir*."""
    os.makedirs(workdir, exist_ok=True)
    cert = os.path.join(workdir, f"ca-{name}.crt")
    key = os.path.join(workdir, f"ca-{name}.key")
    _run_openssl(
        [
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            key,
            "-out",
            cert,
            "-days",
            "3650",
            "-subj",
            f"/CN={cn}",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-addext",
            "keyUsage=critical,keyCertSign,cRLSign",
        ]
    )
    return CertPaths(cert=cert, key=key, chain=cert)


def issue_leaf(
    workdir: str,
    name: str,
    cn: str,
    ca: CertPaths,
    *,
    server: bool = False,
    client: bool = False,
    san_ips: Iterable[str] = ("127.0.0.1",),
    san_dns: Iterable[str] = ("localhost",),
    days: int = 3650,
) -> CertPaths:
    """Issue a leaf certificate signed by *ca*.

    ``server=True`` adds ``serverAuth`` EKU and the given SANs;
    ``client=True`` adds ``clientAuth`` EKU.  The returned ``chain`` file
    concatenates the leaf and the CA certificate (a proper certificate
    chain for ``SSLContext.load_cert_chain``).
    """
    os.makedirs(workdir, exist_ok=True)
    key = os.path.join(workdir, f"{name}.key")
    csr = os.path.join(workdir, f"{name}.csr")
    cert = os.path.join(workdir, f"{name}.crt")
    chain = os.path.join(workdir, f"{name}.chain.pem")
    ext = os.path.join(workdir, f"{name}.ext.cnf")

    _run_openssl(
        [
            "req",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            key,
            "-out",
            csr,
            "-subj",
            f"/CN={cn}",
        ]
    )

    san_parts = [f"IP:{ip}" for ip in san_ips] + [f"DNS:{dns}" for dns in san_dns]
    eku = []
    if server:
        eku.append("serverAuth")
    if client:
        eku.append("clientAuth")
    ext_lines = ["basicConstraints=critical,CA:FALSE"]
    if eku:
        ext_lines.append("extendedKeyUsage=" + ",".join(eku))
    if san_parts:
        ext_lines.append("subjectAltName=" + ",".join(san_parts))
    ext_lines.append("keyUsage=critical,digitalSignature,keyEncipherment")
    with open(ext, "w", encoding="utf-8") as fh:
        fh.write("\n".join(ext_lines) + "\n")

    _run_openssl(
        [
            "x509",
            "-req",
            "-in",
            csr,
            "-CA",
            ca.cert,
            "-CAkey",
            ca.key,
            "-CAcreateserial",
            "-out",
            cert,
            "-days",
            str(days),
            "-extfile",
            ext,
        ]
    )

    # Build the chain file: leaf first, then the issuing CA.
    with open(chain, "wb") as out:
        with open(cert, "rb") as fh:
            shutil.copyfileobj(fh, out)
        with open(ca.cert, "rb") as fh:
            out.write(fh.read())

    for path in (csr, ext):
        try:
            os.remove(path)
        except OSError:
            pass
    return CertPaths(cert=cert, key=key, chain=chain)


def write_invalid_ca(path: str) -> str:
    """Write a PEM-looking but unusable trust file (negative test material)."""
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(
            "-----BEGIN CERTIFICATE-----\n"
            "this-is-not-a-valid-certificate-body\n"
            "-----END CERTIFICATE-----\n"
        )
    return path


def make_mismatched_key_copy(source_key: str, destination: str) -> str:
    """Copy *source_key* to *destination* so it can be paired with another cert."""
    os.makedirs(os.path.dirname(os.path.abspath(destination)), exist_ok=True)
    shutil.copyfile(source_key, destination)
    return destination


def temporary_pem_file(pem: bytes | str, suffix: str = ".pem") -> str:
    """Write PEM material to a private temp file and return its path."""
    if isinstance(pem, str):
        pem = pem.encode("utf-8")
    fd, path = tempfile.mkstemp(suffix=suffix)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(pem)
    except Exception:
        try:
            os.remove(path)
        except OSError:
            pass
        raise
    return path
