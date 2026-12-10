"""Independently manageable FTPS mutual-authentication policies.

A :class:`PolicySpec` is the complete, endpoint-scoped rotation unit:

* one server certificate chain + matching private key (what the endpoint
  presents during ``AUTH TLS`` and on every protected data connection that
  belongs to a session pinned to this generation),
* one trusted device certificate authority material (the CAs allowed to sign
  device certificates for this endpoint generation),
* optional TLS behaviour flags.

:class:`FtpsPolicy` is the *validated, immutable* runtime object: it owns a
private :class:`ssl.SSLContext` built from the material.  Validation and
context construction happen **before** a registry swap, so a bad new
policy can never displace the one currently serving an endpoint.

:class:`PolicyRegistry` holds the current committed policy per endpoint and
performs atomic generation-bumped swaps.  All FTP I/O runs on pyftpdlib's
single I/O-loop thread; the management HTTP thread calls :meth:`apply_spec`,
which only publishes a new reference after the expensive validation has
succeeded.  Live control connections capture the exact ``FtpsPolicy`` used
by their ``AUTH TLS`` and keep using it (and its context) for the lifetime
of the session, including freshly opened data connections after a rotation.
"""

from __future__ import annotations

import os
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Union

from .certlab import (
    certificate_fingerprint_sha256,
    decode_cert_metadata,
    pem_certificate_blocks,
    temporary_pem_file,
)

__all__ = [
    "PolicyError",
    "PolicySpec",
    "FtpsPolicy",
    "ApplyResult",
    "PolicyRegistry",
]

PathOrPem = Union[str, bytes, None]


class PolicyError(ValueError):
    """The proposed policy material is invalid; the active policy is kept."""


@dataclass(frozen=True)
class PolicySpec:
    """Complete policy material for one endpoint generation.

    Materials may be given as filesystem paths (``cert_chain`` /
    ``private_key`` / ``trusted_ca``) or inline PEM (``*_pem``).  At least
    one form must be supplied for each of the three roles.
    """

    endpoint_id: str
    cert_chain: Optional[str] = None
    private_key: Optional[str] = None
    trusted_ca: Optional[str] = None
    cert_chain_pem: PathOrPem = None
    private_key_pem: PathOrPem = None
    trusted_ca_pem: PathOrPem = None
    require_client_cert: bool = True
    min_tls_version: str = "TLSv1_2"
    source: Dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_config(cls, endpoint_id: str, cfg: Dict[str, Any],
                    base_dir: Optional[str] = None) -> "PolicySpec":
        """Build a spec from the JSON config / admin request shape.

        Relative paths are resolved against *base_dir* (usually the directory
        of the station configuration file).
        """

        def resolve(value: Optional[str]) -> Optional[str]:
            if value is None:
                return None
            if base_dir and not os.path.isabs(value):
                return os.path.abspath(os.path.join(base_dir, value))
            return os.path.abspath(value)

        return cls(
            endpoint_id=endpoint_id,
            cert_chain=resolve(cfg.get("cert_chain")),
            private_key=resolve(cfg.get("private_key")),
            trusted_ca=resolve(cfg.get("trusted_ca")),
            cert_chain_pem=cfg.get("cert_chain_pem"),
            private_key_pem=cfg.get("private_key_pem"),
            trusted_ca_pem=cfg.get("trusted_ca_pem"),
            require_client_cert=bool(cfg.get("require_client_cert", True)),
            min_tls_version=str(cfg.get("min_tls_version", "TLSv1_2")),
            source={k: v for k, v in cfg.items() if not k.endswith("_pem")},
        )

    def material_summary(self) -> Dict[str, Any]:
        return {
            "cert_chain": self.cert_chain,
            "private_key": self.private_key,
            "trusted_ca": self.trusted_ca,
            "cert_chain_pem_present": self.cert_chain_pem is not None,
            "private_key_pem_present": self.private_key_pem is not None,
            "trusted_ca_pem_present": self.trusted_ca_pem is not None,
            "require_client_cert": self.require_client_cert,
            "min_tls_version": self.min_tls_version,
        }


@dataclass(frozen=True)
class ApplyResult:
    endpoint_id: str
    generation: int
    previous_generation: int
    applied_at: float
    applied_at_iso: str
    server_cert_fingerprint: str
    trusted_ca_fingerprints: List[str]
    require_client_cert: bool

    def to_dict(self) -> Dict[str, Any]:
        return {
            "ok": True,
            "endpoint": self.endpoint_id,
            "generation": self.generation,
            "previous_generation": self.previous_generation,
            "applied_at": self.applied_at,
            "applied_at_iso": self.applied_at_iso,
            "server_cert_fingerprint_sha256": self.server_cert_fingerprint,
            "trusted_ca_fingerprints_sha256": self.trusted_ca_fingerprints,
            "require_client_cert": self.require_client_cert,
        }


def _read_path(path: str, role: str) -> bytes:
    if not isinstance(path, str) or not path:
        raise PolicyError(f"{role}: path is empty")
    if not os.path.isfile(path):
        raise PolicyError(f"{role}: material file does not exist: {path}")
    try:
        with open(path, "rb") as fh:
            return fh.read()
    except OSError as err:
        raise PolicyError(f"{role}: cannot read {path}: {err}") from err


def _material_bytes(path: Optional[str], pem: PathOrPem, role: str) -> bytes:
    if pem is not None:
        if isinstance(pem, str):
            return pem.encode("utf-8")
        if isinstance(pem, bytes):
            return pem
        raise PolicyError(f"{role}: PEM material must be a string or bytes")
    if path is None:
        raise PolicyError(
            f"{role}: neither a file path nor inline PEM was provided"
        )
    return _read_path(path, role)


class FtpsPolicy:
    """A validated, immutable policy with its own server SSL context."""

    def __init__(
        self,
        endpoint_id: str,
        generation: int,
        spec: PolicySpec,
        context: "ssl.SSLContext",  # noqa: F821 - string annotation
        *,
        server_der: bytes,
        server_chain_ders: List[bytes],
        server_meta: Dict[str, Any],
        ca_ders: List[bytes],
        ca_meta: List[Dict[str, Any]],
        created_at: float,
    ) -> None:
        self.endpoint_id = endpoint_id
        self.generation = generation
        self.spec = spec
        self.ssl_context = context
        self.server_der = server_der
        self.server_chain_ders = server_chain_ders
        self.server_cert_fingerprint = certificate_fingerprint_sha256(server_der)
        self.server_meta = server_meta
        self.ca_ders = ca_ders
        self.trusted_ca_fingerprints = [
            certificate_fingerprint_sha256(der) for der in ca_ders
        ]
        self.ca_meta = ca_meta
        self.created_at = created_at

    # ------------------------------------------------------------------
    # construction / validation
    # ------------------------------------------------------------------

    @classmethod
    def build(cls, endpoint_id: str, spec: PolicySpec,
              generation: int = 1) -> "FtpsPolicy":
        """Validate *spec* and build the runtime context.

        Raises :class:`PolicyError` with an operator-readable reason when the
        certificate/key do not match or the trust material is unusable.  No
        shared state is mutated.
        """
        import ssl

        if spec.endpoint_id != endpoint_id:
            raise PolicyError(
                f"spec endpoint {spec.endpoint_id!r} does not match target "
                f"{endpoint_id!r}"
            )

        chain_bytes = _material_bytes(
            spec.cert_chain, spec.cert_chain_pem, "server certificate chain"
        )
        key_bytes = _material_bytes(
            spec.private_key, spec.private_key_pem, "private key"
        )
        ca_bytes = _material_bytes(
            spec.trusted_ca, spec.trusted_ca_pem, "trusted device CA"
        )

        # Parse the PEM structure first so malformed material fails early with
        # a precise message.
        try:
            chain_ders = pem_certificate_blocks(chain_bytes)
        except Exception as err:  # noqa: BLE001
            raise PolicyError(
                f"server certificate chain is invalid PEM/X.509: {err}"
            ) from err
        try:
            ca_ders = pem_certificate_blocks(ca_bytes)
        except Exception as err:  # noqa: BLE001
            raise PolicyError(
                f"trusted device CA material is invalid PEM/X.509: {err}"
            ) from err

        # OpenSSL needs file paths for load_cert_chain / load_verify_locations.
        # Path-supplied materials are used in place; inline PEM is spooled to a
        # private temp file that is removed once OpenSSL has parsed it.
        temp_files: List[str] = []
        chain_path = spec.cert_chain
        key_path = spec.private_key
        ca_path = spec.trusted_ca
        try:
            if spec.cert_chain_pem is not None:
                chain_path = temporary_pem_file(chain_bytes, ".chain.pem")
                temp_files.append(chain_path)
            if spec.private_key_pem is not None:
                key_path = temporary_pem_file(key_bytes, ".key.pem")
                temp_files.append(key_path)
            if spec.trusted_ca_pem is not None:
                ca_path = temporary_pem_file(ca_bytes, ".ca.pem")
                temp_files.append(ca_path)

            assert chain_path and key_path and ca_path

            try:
                context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            except Exception as err:  # noqa: BLE001
                raise PolicyError(
                    f"cannot create TLS server context: {err}"
                ) from err

            # Conservative, modern defaults.  We deliberately do not enable
            # TLS session resumption caching/tickets: each policy generation
            # owns a fresh context anyway, and disabling resumption guarantees
            # that a device dropped from the trust scope cannot sneak back via
            # an old session-id/ticket.  Every data connection therefore performs
            # a full mTLS handshake and is fingerprint-bound to the control
            # connection's device.
            try:
                context.minimum_version = _tls_version(spec.min_tls_version)
            except (ValueError, AttributeError):
                pass
            options = (
                ssl.OP_NO_SSLv2
                | ssl.OP_NO_SSLv3
                | getattr(ssl, "OP_NO_COMPRESSION", 0)
                | getattr(ssl, "OP_NO_TICKET", 0)
            )
            context.options |= options

            # This is the check that rejects a cert/key mismatch (OpenSSL
            # verifies that the private key matches the certificate).
            try:
                context.load_cert_chain(certfile=chain_path, keyfile=key_path)
            except ssl.SSLError as err:
                raise PolicyError(
                    "server certificate chain and private key are missing, "
                    f"unreadable, or do not match: {_ssl_error_text(err)}"
                ) from err
            except OSError as err:
                raise PolicyError(
                    f"cannot load server certificate/key files: {err}"
                ) from err

            # This validates the trusted CA bundle (bad PEM / not a cert).
            try:
                context.load_verify_locations(cafile=ca_path)
            except ssl.SSLError as err:
                raise PolicyError(
                    "trusted device CA material is invalid or could not be "
                    f"loaded: {_ssl_error_text(err)}"
                ) from err
            except OSError as err:
                raise PolicyError(
                    f"cannot load trusted device CA file {ca_path}: {err}"
                ) from err

            if spec.require_client_cert:
                context.verify_mode = ssl.CERT_REQUIRED
            else:
                context.verify_mode = ssl.CERT_NONE
            try:
                context.verify_flags |= ssl.VERIFY_X509_TRUSTED_FIRST
            except (AttributeError, ValueError):
                pass

            # Decode metadata while any inline-PEM temp files still exist.
            server_meta = decode_cert_metadata(chain_path)
            ca_meta = [decode_cert_metadata(ca_path)]
            ca_meta[0]["all_fingerprints_sha256"] = [
                certificate_fingerprint_sha256(der) for der in ca_ders
            ]
        finally:
            for path in temp_files:
                try:
                    os.remove(path)
                except OSError:
                    pass

        return cls(
            endpoint_id=endpoint_id,
            generation=generation,
            spec=spec,
            context=context,
            server_der=chain_ders[0],
            server_chain_ders=chain_ders,
            server_meta=server_meta,
            ca_ders=ca_ders,
            ca_meta=ca_meta,
            created_at=time.time(),
        )

    # ------------------------------------------------------------------
    # observability
    # ------------------------------------------------------------------

    def status_dict(self) -> Dict[str, Any]:
        return {
            "endpoint": self.endpoint_id,
            "generation": self.generation,
            "created_at": self.created_at,
            "require_client_cert": self.spec.require_client_cert,
            "min_tls_version": self.spec.min_tls_version,
            "server_cert": {
                "fingerprint_sha256": self.server_cert_fingerprint,
                **{
                    k: v
                    for k, v in self.server_meta.items()
                    if k not in ("path",)
                },
                "chain_length": len(self.server_chain_ders),
            },
            "trusted_device_cas": [
                {
                    "fingerprint_sha256": fp,
                    **{
                        k: v
                        for k, v in self.ca_meta[0].items()
                        if k not in ("path", "all_fingerprints_sha256")
                    },
                }
                for fp in self.trusted_ca_fingerprints
            ],
        }


def _tls_version(name: str) -> "ssl.TLSVersion":  # noqa: F821
    import ssl

    mapping = {
        "TLSv1_2": ssl.TLSVersion.TLSv1_2,
        "TLSv1_3": ssl.TLSVersion.TLSv1_3,
        "TLSv1": ssl.TLSVersion.TLSv1,
        "TLSv1_1": ssl.TLSVersion.TLSv1_1,
    }
    if name not in mapping:
        raise ValueError(f"unsupported min_tls_version {name!r}")
    return mapping[name]


def _ssl_error_text(err: BaseException) -> str:
    parts: List[str] = []
    for args in getattr(err, "args", ()):  # noqa: B009
        if isinstance(args, str):
            parts.append(args)
        elif isinstance(args, tuple):
            text = " ".join(str(x) for x in args if isinstance(x, str))
            if text:
                parts.append(text)
        # numeric OpenSSL reason codes are not useful to operators
    text = " | ".join(p for p in parts if p) or str(err)
    return text.strip()


class PolicyRegistry:
    """Thread-safe holder of the active policy per endpoint."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._apply_lock = threading.Lock()
        self._active: Dict[str, FtpsPolicy] = {}
        self._results: Dict[str, ApplyResult] = {}
        self._session_counts: Dict[str, int] = {}
        self._condition = threading.Condition(self._lock)

    # ------------------------------------------------------------------
    # registration / reads (fast path used by the I/O thread on AUTH)
    # ------------------------------------------------------------------

    def add(self, policy: FtpsPolicy) -> FtpsPolicy:
        with self._condition:
            self._active[policy.endpoint_id] = policy
            self._session_counts.setdefault(policy.endpoint_id, 0)
            self._results[policy.endpoint_id] = ApplyResult(
                endpoint_id=policy.endpoint_id,
                generation=policy.generation,
                previous_generation=0,
                applied_at=policy.created_at,
                applied_at_iso=_iso(policy.created_at),
                server_cert_fingerprint=policy.server_cert_fingerprint,
                trusted_ca_fingerprints=list(policy.trusted_ca_fingerprints),
                require_client_cert=policy.spec.require_client_cert,
            )
            self._condition.notify_all()
        return policy

    def active(self, endpoint_id: str) -> FtpsPolicy:
        with self._lock:
            try:
                return self._active[endpoint_id]
            except KeyError as err:
                raise KeyError(f"no policy registered for endpoint {endpoint_id!r}") from err

    def endpoint_ids(self) -> List[str]:
        with self._lock:
            return sorted(self._active)

    def last_result(self, endpoint_id: str) -> ApplyResult:
        with self._lock:
            return self._results[endpoint_id]

    def wait_for_generation(self, endpoint_id: str, generation: int,
                            timeout: Optional[float] = None) -> FtpsPolicy:
        """Block until *endpoint_id* reaches at least *generation*."""
        deadline = None if timeout is None else time.monotonic() + timeout
        with self._condition:
            while True:
                policy = self._active.get(endpoint_id)
                if policy is not None and policy.generation >= generation:
                    return policy
                remaining = None
                if deadline is not None:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise TimeoutError(
                            f"endpoint {endpoint_id!r} did not reach generation "
                            f"{generation} within {timeout}s"
                        )
                self._condition.wait(remaining)

    # ------------------------------------------------------------------
    # rotation
    # ------------------------------------------------------------------

    def apply_spec(self, endpoint_id: str, spec: PolicySpec) -> ApplyResult:
        """Validate *spec*, then atomically publish it as the active policy.

        Validation/build runs while holding the per-endpoint apply lock but
        outside the registry condition; any :class:`PolicyError` leaves the
        previous policy exactly where it was.
        """
        with self._apply_lock:
            with self._lock:
                previous = self._active.get(endpoint_id)
                previous_generation = previous.generation if previous else 0
                next_generation = previous_generation + 1 if previous else 1

            # Expensive / fallible step: builds a private SSLContext.
            new_policy = FtpsPolicy.build(endpoint_id, spec, next_generation)

            applied_at = time.time()
            result = ApplyResult(
                endpoint_id=endpoint_id,
                generation=next_generation,
                previous_generation=previous_generation,
                applied_at=applied_at,
                applied_at_iso=_iso(applied_at),
                server_cert_fingerprint=new_policy.server_cert_fingerprint,
                trusted_ca_fingerprints=list(new_policy.trusted_ca_fingerprints),
                require_client_cert=new_policy.spec.require_client_cert,
            )
            with self._condition:
                self._active[endpoint_id] = new_policy
                self._results[endpoint_id] = result
                self._session_counts.setdefault(endpoint_id, 0)
                self._condition.notify_all()
            return result

    def validate_spec(self, endpoint_id: str, spec: PolicySpec) -> Dict[str, Any]:
        """Build *spec* without publishing it (dry-run validation)."""
        with self._apply_lock:
            policy = FtpsPolicy.build(endpoint_id, spec, 0)
        info = policy.status_dict()
        info["valid"] = True
        return info

    # ------------------------------------------------------------------
    # session accounting (best effort, for status output)
    # ------------------------------------------------------------------

    def note_session(self, endpoint_id: str, delta: int) -> None:
        with self._lock:
            current = self._session_counts.get(endpoint_id, 0) + delta
            self._session_counts[endpoint_id] = max(0, current)

    def session_count(self, endpoint_id: str) -> int:
        with self._lock:
            return self._session_counts.get(endpoint_id, 0)

    def status(self, endpoint_id: str) -> Dict[str, Any]:
        with self._lock:
            policy = self._active.get(endpoint_id)
            if policy is None:
                raise KeyError(f"unknown endpoint {endpoint_id!r}")
            result = self._results.get(endpoint_id)
            count = self._session_counts.get(endpoint_id, 0)
        data = policy.status_dict()
        data["active_control_connections"] = count
        if result is not None:
            data["last_apply"] = result.to_dict()
        return data

    def status_all(self) -> List[Dict[str, Any]]:
        return [self.status(eid) for eid in self.endpoint_ids()]


def _iso(ts: float) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime(ts)) + (
        f".{int((ts % 1) * 1000):03d}"
    )
