"""The door's own TLS key, and the certificates it makes for the sites.

Lock two can only ask for a ticket inside an https tunnel if it is the end of
that tunnel, which means presenting a certificate for the site Chrome asked for.
So it makes one, in memory, for each host, and the browser it owns is told by
flag to accept exactly one key:

    --ignore-certificate-errors-spki-list=<the hash of that key>

Measured on Google Chrome for Testing 160.0.8195.19: a page signed with that key
loads with the flag, does not load without it, and does not load when the flag
names another key's hash. The flag only matters beside the door's own
--user-data-dir, which door/browser.py makes fresh and deletes.

Three things this deliberately does not do. It installs nothing in the trust
store of the system or of any browser. It uses one key for every site - every
leaf carries the same public key, self-signed per host - because that is what
makes one hash cover every site the task names. And it never writes the key
anywhere new: ssl.load_cert_chain reads a chain only from files, so a site's
certificate is written to a throwaway file, and the key is read from the one
file in the guard home that already holds it.

The host goes in the subject alternative name, never in a common name: a common
name cannot hold more than 64 characters and a host name can, and a certificate
with a 100-character common name would simply fail to be made.
"""

from __future__ import annotations

import base64
import hashlib
import ipaddress
import shutil
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey
from cryptography.x509.oid import NameOID

from proxy.task_lock import ensure_door_tls_key

# What the subject says, which is nothing about the site. The host is in the
# subject alternative name, where it belongs and where there is room for it.
SUBJECT = "mcp-security-proxy door"

# A fixed, long-past window, so nothing here depends on what day it is. Chrome
# is not checking these dates - it is accepting the key by its hash - and lock
# two checks the real site's dates properly, which is the check that matters.
VALID_FROM = datetime(2020, 1, 1, tzinfo=timezone.utc)
VALID_FOR = timedelta(days=36500)


def door_tls_key() -> RSAPrivateKey:
    """The door's key, made on first use, read from the guard home after that."""
    loaded = serialization.load_pem_private_key(
        ensure_door_tls_key().encode("ascii"), password=None
    )
    if not isinstance(loaded, RSAPrivateKey):
        raise TypeError("the door's TLS key is not an RSA key")
    return loaded


def spki_hash(key: RSAPrivateKey) -> str:
    """What --ignore-certificate-errors-spki-list wants: base64 of sha256 of the
    public key's SubjectPublicKeyInfo."""
    der = key.public_key().public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return base64.b64encode(hashlib.sha256(der).digest()).decode("ascii")


def _bare(host: str) -> str:
    """An IPv6 host without the brackets Chrome asks for it with."""
    return host[1:-1] if host.startswith("[") and host.endswith("]") else host


def _named(host: str) -> x509.GeneralName:
    """The host as a subject alternative name: an address if it is one, else a name."""
    try:
        return x509.IPAddress(ipaddress.ip_address(_bare(host)))
    except ValueError:
        return x509.DNSName(host)


def certificate_for(host: str, key: RSAPrivateKey) -> bytes:
    """A PEM certificate for one host, carrying the door's own public key."""
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, SUBJECT)])
    built = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(VALID_FROM)
        .not_valid_after(VALID_FROM + VALID_FOR)
        .add_extension(x509.SubjectAlternativeName([_named(host)]), critical=False)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    return built.public_bytes(serialization.Encoding.PEM)


class Certificates:
    """One certificate per host, made once and kept while the door is open.

    The files are the chain only. The key is the one in the guard home, which is
    passed to load_cert_chain by path and is never copied.
    """

    def __init__(self, key: RSAPrivateKey, key_path: Path):
        self.key = key
        self.key_path = key_path
        self.where = Path(tempfile.mkdtemp(prefix="door-certificates-"))
        self._made: dict[str, Path] = {}

    def files_for(self, host: str) -> tuple[Path, Path]:
        """(chain, key) for load_cert_chain. Measured at 0.9 ms a host to make."""
        chain = self._made.get(host)
        if chain is None:
            # Not the host itself: a host name is a page's to choose and this is
            # a file name.
            name = hashlib.sha256(host.encode("utf-8")).hexdigest()[:32]
            chain = self.where / f"{name}.pem"
            chain.write_bytes(certificate_for(host, self.key))
            self._made[host] = chain
        return chain, self.key_path

    def close(self) -> None:
        shutil.rmtree(self.where, ignore_errors=True)
        self._made.clear()
