"""Quantum-readiness check for a public TLS endpoint.

Checks, without needing OpenSSL 3.5:
  * negotiated TLS version and cipher (normal handshake via Python ssl)
  * certificate key type/size, signature algorithm, expiry
  * which post-quantum hybrid key-exchange groups the server accepts
    (raw TLS 1.3 ClientHello that offers ONE group with an empty key_share;
     a server that supports it must answer with a HelloRetryRequest naming it)
Outputs a findings report and a CycloneDX 1.6 CBOM fragment.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import os
import socket
import ssl
import struct
import uuid
from dataclasses import dataclass, field, asdict

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa

# IANA TLS supported_groups codepoints
PQ_GROUPS = {
    0x11EC: "X25519MLKEM768",
    0x11EB: "SecP256r1MLKEM768",
    0x11ED: "SecP384r1MLKEM1024",
    0x6399: "X25519Kyber768Draft00 (obsolete pre-standard)",
}
CLASSIC_PROBE = {0x001D: "x25519"}

HRR_RANDOM = bytes.fromhex(
    "CF21AD74E59A6111BE1D8C021E65B891C2A211167ABB8C5E079E09E2C8A8339C"
)


# ---------------------------------------------------------------- raw probe
def _ext(ext_type: int, data: bytes) -> bytes:
    return struct.pack("!HH", ext_type, len(data)) + data


def _client_hello(host: str, group: int) -> bytes:
    sni_name = host.encode("idna")
    sni = struct.pack("!HBH", len(sni_name) + 3, 0, len(sni_name)) + sni_name
    sig_algs = [0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806,
                0x0401, 0x0501, 0x0601, 0x0807, 0x0808]
    exts = b"".join([
        _ext(0, sni),
        _ext(43, b"\x02\x03\x04"),                       # supported_versions: TLS 1.3 only
        _ext(10, struct.pack("!HH", 2, group)),         # supported_groups: just this one
        _ext(13, struct.pack("!H", 2 * len(sig_algs)) +
             b"".join(struct.pack("!H", s) for s in sig_algs)),
        _ext(51, struct.pack("!H", 0)),                 # key_share: empty -> forces HRR
        _ext(45, b"\x01\x01"),                          # psk_key_exchange_modes
    ])
    suites = struct.pack("!HHHH", 6, 0x1301, 0x1302, 0x1303)
    body = (b"\x03\x03" + os.urandom(32) + b"\x20" + os.urandom(32) + suites +
            b"\x01\x00" + struct.pack("!H", len(exts)) + exts)
    hs = b"\x01" + struct.pack("!I", len(body))[1:] + body
    return b"\x16\x03\x01" + struct.pack("!H", len(hs)) + hs


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("connection closed")
        buf += chunk
    return buf


def probe_group(host: str, group: int, port: int = 443, timeout: float = 6.0) -> bool | None:
    """True = server selects this group, False = refuses, None = could not tell."""
    try:
        with socket.create_connection((host, port), timeout=timeout) as s:
            s.sendall(_client_hello(host, group))
            rtype, _ver, rlen = struct.unpack("!BHH", _recv_exact(s, 5))
            rec = _recv_exact(s, rlen)
    except (OSError, ConnectionError):
        return None
    if rtype == 0x15:            # alert: handshake_failure / unsupported
        return False
    if rtype != 0x16 or not rec or rec[0] != 0x02:
        return None
    body = rec[4:]
    rnd = body[2:34]
    if rnd != HRR_RANDOM:
        # A real ServerHello with no key share from us would be a protocol error.
        return None
    # parse HRR extensions to find key_share.selected_group
    p = 34
    sid_len = body[p]; p += 1 + sid_len
    p += 2 + 1                   # cipher suite + compression
    ext_total = struct.unpack("!H", body[p:p + 2])[0]; p += 2
    end = p + ext_total
    while p + 4 <= end:
        et, el = struct.unpack("!HH", body[p:p + 4]); p += 4
        if et == 51 and el >= 2:
            return struct.unpack("!H", body[p:p + 2])[0] == group
        p += el
    return None


# ---------------------------------------------------------------- normal handshake
def _key_desc(pub) -> tuple[str, int | None, str | None]:
    if isinstance(pub, rsa.RSAPublicKey):
        return "RSA", pub.key_size, None
    if isinstance(pub, ec.EllipticCurvePublicKey):
        return "ECDSA", pub.key_size, pub.curve.name
    if isinstance(pub, ed25519.Ed25519PublicKey):
        return "Ed25519", 256, None
    if isinstance(pub, ed448.Ed448PublicKey):
        return "Ed448", 456, None
    if isinstance(pub, dsa.DSAPublicKey):
        return "DSA", pub.key_size, None
    return type(pub).__name__, None, None


def fetch_tls(host: str, port: int = 443, timeout: float = 8.0) -> dict:
    ctx = ssl.create_default_context()
    with socket.create_connection((host, port), timeout=timeout) as raw:
        with ctx.wrap_socket(raw, server_hostname=host) as s:
            der = s.getpeercert(binary_form=True)
            version, cipher = s.version(), s.cipher()[0]
    cert = x509.load_der_x509_certificate(der)
    ktype, ksize, curve = _key_desc(cert.public_key())
    return {
        "tls_version": version,
        "cipher": cipher,
        "subject": cert.subject.rfc4514_string(),
        "issuer": cert.issuer.rfc4514_string(),
        "not_before": cert.not_valid_before_utc.isoformat(),
        "not_after": cert.not_valid_after_utc.isoformat(),
        "days_left": (cert.not_valid_after_utc - dt.datetime.now(dt.timezone.utc)).days,
        "key_type": ktype,
        "key_size": ksize,
        "curve": curve,
        "sig_alg": cert.signature_algorithm_oid._name,
        "sig_alg_oid": cert.signature_algorithm_oid.dotted_string,
        "sha256": hashlib.sha256(der).hexdigest(),
    }


# ---------------------------------------------------------------- assessment
@dataclass
class Finding:
    severity: str          # high / medium / low / ok
    area: str
    title: str
    detail: str
    reference: str = ""


@dataclass
class Report:
    host: str
    checked_at: str
    tls: dict
    pq_groups: dict
    findings: list[Finding] = field(default_factory=list)
    score: int = 0
    grade: str = ""

    def to_dict(self) -> dict:
        d = asdict(self)
        return d


CERTIN = "CERT-In CIAD-2026-0063"
RBI = "RBI Q-SAFE draft (Dec 2026), CBOM recommendation"


def assess(host: str, port: int = 443) -> Report:
    tls = fetch_tls(host, port)
    pq = {name: probe_group(host, gid, port) for gid, name in PQ_GROUPS.items()}
    baseline = probe_group(host, 0x001D, port)
    now = dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")
    r = Report(host=host, checked_at=now, tls=tls, pq_groups=pq)
    f = r.findings
    score = 100

    # TLS version
    if tls["tls_version"] != "TLSv1.3":
        score -= 25
        f.append(Finding("high", "Protocol", f"{tls['tls_version']} negotiated, not TLS 1.3",
                         "Post-quantum hybrid key exchange only exists in TLS 1.3. Enable TLS 1.3 first.",
                         CERTIN))
    else:
        f.append(Finding("ok", "Protocol", "TLS 1.3 negotiated", "Prerequisite for hybrid PQC is in place."))

    # Key exchange
    standard_pq = [n for n in ("X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024") if pq.get(n)]
    if standard_pq:
        f.append(Finding("ok", "Key exchange", f"Hybrid post-quantum key exchange supported: {', '.join(standard_pq)}",
                         "Traffic to modern browsers is protected against harvest-now-decrypt-later.", CERTIN))
    else:
        unknown = baseline is None or all(v is None for v in pq.values())
        score -= 45
        if unknown:
            f.append(Finding("high", "Key exchange", "Could not confirm post-quantum key exchange",
                             "The probe got no clear answer (firewall, proxy or TLS 1.2-only). Treat as not quantum-safe until confirmed.",
                             CERTIN))
        else:
            f.append(Finding("high", "Key exchange", "No post-quantum key exchange (X25519MLKEM768 not offered)",
                             "Recorded traffic could be decrypted later by a quantum computer (harvest now, decrypt later). "
                             "Enable hybrid X25519MLKEM768 (OpenSSL 3.5+, recent nginx/Cloudflare/AWS ALB/GCP LB).",
                             CERTIN))
    if pq.get("X25519Kyber768Draft00 (obsolete pre-standard)") and not standard_pq:
        f.append(Finding("medium", "Key exchange", "Only the obsolete Kyber draft group is supported",
                         "Browsers have dropped X25519Kyber768Draft00. Move to standard X25519MLKEM768."))

    # Certificate
    kt, ks, curve = tls["key_type"], tls["key_size"], tls["curve"]
    if kt == "RSA":
        sev = "high" if (ks or 0) < 2048 else "medium"
        score -= 20 if sev == "high" else 10
        f.append(Finding(sev, "Certificate", f"RSA-{ks} certificate key (quantum-vulnerable)",
                         "Public post-quantum certificates are not issued by browser-trusted CAs yet. "
                         "Record it in the CBOM, keep certificate rotation automated, and plan for ML-DSA. "
                         + ("RSA below 2048 bits is weak even today." if sev == "high" else ""),
                         RBI))
    elif kt == "ECDSA":
        score -= 10
        note = " CERT-In names P-384 as the interim choice over P-256." if curve == "secp256r1" else ""
        f.append(Finding("medium", "Certificate", f"ECDSA {curve} certificate key (quantum-vulnerable)",
                         "Expected today: no browser-trusted PQ certificates exist yet. Record it in the CBOM and keep rotation automated." + note,
                         CERTIN))
    else:
        f.append(Finding("medium", "Certificate", f"{kt} certificate key", "Record it in the CBOM.", RBI))

    if tls["days_left"] < 30:
        score -= 10
        f.append(Finding("high" if tls["days_left"] < 7 else "medium", "Certificate",
                         f"Certificate expires in {tls['days_left']} days", "Renew, and automate renewal (ACME)."))

    if "sha1" in tls["sig_alg"].lower():
        score -= 15
        f.append(Finding("high", "Certificate", "SHA-1 signature on certificate", "Replace now; SHA-1 is broken classically."))

    r.score = max(score, 0)
    r.grade = "A" if r.score >= 85 else "B" if r.score >= 70 else "C" if r.score >= 50 else "D"
    order = {"high": 0, "medium": 1, "low": 2, "ok": 3}
    r.findings.sort(key=lambda x: order[x.severity])
    return r


# ---------------------------------------------------------------- CycloneDX CBOM
_KEX_OIDS = {"X25519MLKEM768": None, "SecP256r1MLKEM768": None, "SecP384r1MLKEM1024": None}


def to_cbom(r: Report) -> dict:
    t = r.tls
    cert_ref, key_ref, sig_ref, proto_ref = (f"{r.host}:{x}" for x in ("cert", "pubkey", "sigalg", "tls"))
    kt = t["key_type"]
    key_param = f"{t['curve']}" if t["curve"] else str(t["key_size"])
    comps = [
        {
            "type": "cryptographic-asset", "bom-ref": proto_ref,
            "name": f"TLS endpoint {r.host}",
            "cryptoProperties": {
                "assetType": "protocol",
                "protocolProperties": {
                    "type": "tls",
                    "version": t["tls_version"].replace("TLSv", ""),
                    "cipherSuites": [{"name": t["cipher"]}],
                },
            },
        },
        {
            "type": "cryptographic-asset", "bom-ref": cert_ref,
            "name": f"Certificate {r.host}",
            "cryptoProperties": {
                "assetType": "certificate",
                "certificateProperties": {
                    "subjectName": t["subject"], "issuerName": t["issuer"],
                    "notValidBefore": t["not_before"], "notValidAfter": t["not_after"],
                    "signatureAlgorithmRef": sig_ref, "subjectPublicKeyRef": key_ref,
                    "certificateFormat": "X.509", "certificateExtension": "crt",
                },
            },
        },
        {
            "type": "cryptographic-asset", "bom-ref": key_ref,
            "name": f"{kt}-{key_param}",
            "cryptoProperties": {
                "assetType": "algorithm",
                "algorithmProperties": {
                    "primitive": "signature", "parameterSetIdentifier": key_param,
                    "executionEnvironment": "software-plain-ram",
                    "certificationLevel": ["none"],
                    "nistQuantumSecurityLevel": 0,
                },
            },
        },
        {
            "type": "cryptographic-asset", "bom-ref": sig_ref,
            "name": t["sig_alg"],
            "cryptoProperties": {
                "assetType": "algorithm", "oid": t["sig_alg_oid"],
                "algorithmProperties": {"primitive": "signature", "nistQuantumSecurityLevel": 0},
            },
        },
    ]
    for name, ok in r.pq_groups.items():
        if ok and name in _KEX_OIDS:
            comps.append({
                "type": "cryptographic-asset", "bom-ref": f"{r.host}:kex:{name}",
                "name": name,
                "cryptoProperties": {
                    "assetType": "algorithm",
                    "algorithmProperties": {"primitive": "kem", "parameterSetIdentifier": name,
                                            "nistQuantumSecurityLevel": 5 if "1024" in name else 3},
                },
            })
    return {
        "bomFormat": "CycloneDX", "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}", "version": 1,
        "metadata": {"timestamp": r.checked_at,
                     "tools": {"components": [{"type": "application", "name": "pqc-tls-check", "version": "0.1.0"}]}},
        "components": comps,
        "dependencies": [{"ref": proto_ref, "dependsOn": [cert_ref] +
                          [c["bom-ref"] for c in comps if ":kex:" in c["bom-ref"]]},
                         {"ref": cert_ref, "dependsOn": [key_ref, sig_ref]}],
    }
