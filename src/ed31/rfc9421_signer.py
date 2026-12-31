"""RFC 9421 Web Bot Auth Ed25519 HTTP Message Signer, Verifier & Self-Signed JWKS Directory."""

from __future__ import annotations

import base64
import hashlib
import json
import re
import time
from typing import Any
from urllib.parse import urlparse

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

MIN_TTL_SECONDS = 60
MAX_TTL_SECONDS = 300
DEFAULT_CLOCK_SKEW_SECONDS = 5


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64std(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def generate_ed25519_keypair() -> tuple[Ed25519PrivateKey, dict[str, str]]:
    """Generate an Ed25519 keypair and its public JWK with deterministic RFC 7638 kid."""
    priv = Ed25519PrivateKey.generate()
    pub_raw = priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    x_b64u = _b64url(pub_raw)
    canonical = json.dumps(
        {"crv": "Ed25519", "kty": "OKP", "x": x_b64u},
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")
    kid = _b64url(hashlib.sha256(canonical).digest())
    jwk = {
        "kty": "OKP",
        "crv": "Ed25519",
        "x": x_b64u,
        "kid": kid,
        "use": "sig",
        "alg": "EdDSA",
    }
    return priv, jwk


def build_signature_base(
    *,
    authority: str,
    signature_agent: str,
    created: int,
    expires: int,
    keyid: str,
    tag: str = "web-bot-auth",
) -> tuple[str, str]:
    """Construct canonical RFC 9421 signature base string (STRICTLY no trailing newline)."""
    sig_params = (
        f'("@authority" "signature-agent");'
        f'created={created};expires={expires};keyid="{keyid}";tag="{tag}"'
    )
    base = (
        f'"@authority": {authority}\n'
        f'"signature-agent": "{signature_agent}"\n'
        f'"@signature-params": {sig_params}'
    )
    return base, sig_params


class WebBotAuthSigner:
    """Egress-proxy Ed25519 signer implementing RFC 9421 Web Bot Auth + dual-key rotation."""

    def __init__(
        self,
        *,
        agent_url: str,
        private_key: Ed25519PrivateKey,
        public_jwk: dict[str, str],
        previous_public_jwk: dict[str, str] | None = None,
        previous_private_key: Ed25519PrivateKey | None = None,
    ) -> None:
        parsed = urlparse(agent_url)
        if parsed.scheme != "https" or not parsed.netloc:
            raise ValueError("agent_url must be a valid https:// origin")
        self.agent_url = agent_url.rstrip("/")
        self.private_key = private_key
        self.public_jwk = dict(public_jwk)
        self.previous_public_jwk = dict(previous_public_jwk) if previous_public_jwk else None
        self.previous_private_key = previous_private_key

    def sign_request(
        self,
        *,
        target_authority: str,
        ttl_seconds: int = 120,
        now_ts: int | None = None,
    ) -> dict[str, str]:
        if not (MIN_TTL_SECONDS <= ttl_seconds <= MAX_TTL_SECONDS):
            raise ValueError(f"ttl_seconds must be between {MIN_TTL_SECONDS} and {MAX_TTL_SECONDS}")
        if not target_authority or " " in target_authority or "/" in target_authority:
            raise ValueError("target_authority must be a clean host[:port]")

        created = int(time.time()) if now_ts is None else int(now_ts)
        expires = created + int(ttl_seconds)
        base, sig_params = build_signature_base(
            authority=target_authority,
            signature_agent=self.agent_url,
            created=created,
            expires=expires,
            keyid=self.public_jwk["kid"],
        )
        sig_bytes = self.private_key.sign(base.encode("ascii"))
        return {
            "Signature-Agent": f'"{self.agent_url}"',
            "Signature-Input": f"sig1={sig_params}",
            "Signature": f"sig1=:{_b64std(sig_bytes)}:",
        }

    def build_jwks_directory_response(self, *, ttl_seconds: int = 3600, now_ts: int | None = None) -> dict[str, Any]:
        """Generate /.well-known/http-message-signatures-directory with Content-Digest binding,
        aligned Cache-Control max-age, and dual-key signatures during rotation."""
        if ttl_seconds <= 0:
            raise ValueError("ttl_seconds must be positive")
        keys = [self.public_jwk]
        if self.previous_public_jwk:
            keys.append(self.previous_public_jwk)
        body_bytes = json.dumps({"keys": keys}, separators=(",", ":")).encode("utf-8")
        content_digest = f"sha-256=:{_b64std(hashlib.sha256(body_bytes).digest())}:"

        created = int(time.time()) if now_ts is None else int(now_ts)
        expires = created + int(ttl_seconds)
        authority = urlparse(self.agent_url).netloc

        signers: list[tuple[str, Ed25519PrivateKey, str]] = [
            ("sig1", self.private_key, self.public_jwk["kid"]),
        ]
        if self.previous_public_jwk and self.previous_private_key:
            signers.append(("sig2", self.previous_private_key, self.previous_public_jwk["kid"]))

        sig_inputs: list[str] = []
        sig_values: list[str] = []
        for label, key_obj, kid in signers:
            sig_params = (
                f'("@authority";req "content-digest");'
                f'created={created};expires={expires};keyid="{kid}";'
                f'tag="http-message-signatures-directory"'
            )
            base = (
                f'"@authority";req: {authority}\n'
                f'"content-digest": {content_digest}\n'
                f'"@signature-params": {sig_params}'
            )
            sig_bytes = key_obj.sign(base.encode("ascii"))
            sig_inputs.append(f"{label}={sig_params}")
            sig_values.append(f"{label}=:{_b64std(sig_bytes)}:")

        return {
            "path": "/.well-known/http-message-signatures-directory",
            "headers": {
                "Content-Type": "application/http-message-signatures-directory+json",
                "Cache-Control": f"public, max-age={int(ttl_seconds)}",
                "Content-Digest": content_digest,
                "Signature-Input": ", ".join(sig_inputs),
                "Signature": ", ".join(sig_values),
            },
            "body": body_bytes.decode("utf-8"),
        }


_SIG_INPUT_RE = re.compile(
    r'^sig1=\("@authority" "signature-agent"\);created=(\d+);expires=(\d+);keyid="([^"]+)";tag="([^"]+)"$'
)
_SIG_VAL_RE = re.compile(r"^sig1=:([A-Za-z0-9+/=]+):$")


def verify_web_bot_auth(
    *,
    target_authority: str,
    headers: dict[str, str],
    jwks_keys: list[dict[str, str]],
    now_ts: int | None = None,
    clock_skew_seconds: int = DEFAULT_CLOCK_SKEW_SECONDS,
) -> dict[str, Any]:
    """Verify RFC 9421 Web Bot Auth headers fail-closed (case-insensitive HTTP header lookup)."""
    norm = {str(k).lower().strip(): str(v).strip() for k, v in headers.items()}
    agent_hdr = norm.get("signature-agent", "")
    sig_input = norm.get("signature-input", "")
    sig_hdr = norm.get("signature", "")

    if not (agent_hdr.startswith('"') and agent_hdr.endswith('"') and len(agent_hdr) > 2):
        return {"valid": False, "reason": "INVALID_SIGNATURE_AGENT_QUOTING"}
    signature_agent = agent_hdr[1:-1]

    m_in = _SIG_INPUT_RE.match(sig_input)
    if not m_in:
        return {"valid": False, "reason": "INVALID_SIGNATURE_INPUT_SYNTAX"}
    created, expires, keyid, tag = int(m_in.group(1)), int(m_in.group(2)), m_in.group(3), m_in.group(4)

    if tag != "web-bot-auth":
        return {"valid": False, "reason": "INVALID_TAG"}
    if expires <= created or (expires - created) > MAX_TTL_SECONDS:
        return {"valid": False, "reason": "INVALID_REPLAY_WINDOW"}

    now = int(time.time()) if now_ts is None else int(now_ts)
    if created > now + clock_skew_seconds:
        return {"valid": False, "reason": "SIGNATURE_FROM_FUTURE"}
    if now > expires + clock_skew_seconds:
        return {"valid": False, "reason": "SIGNATURE_EXPIRED"}

    m_sig = _SIG_VAL_RE.match(sig_hdr)
    if not m_sig:
        return {"valid": False, "reason": "INVALID_SIGNATURE_BYTE_SEQUENCE"}

    try:
        sig_bytes = base64.b64decode(m_sig.group(1), validate=True)
    except Exception:
        return {"valid": False, "reason": "INVALID_SIGNATURE_BASE64"}

    jwk = next((k for k in jwks_keys if k.get("kid") == keyid), None)
    if jwk is None:
        return {"valid": False, "reason": "UNKNOWN_KEYID"}

    x_padded = jwk["x"] + "=" * (-len(jwk["x"]) % 4)
    pub = Ed25519PublicKey.from_public_bytes(base64.urlsafe_b64decode(x_padded))
    base, _ = build_signature_base(
        authority=target_authority,
        signature_agent=signature_agent,
        created=created,
        expires=expires,
        keyid=keyid,
        tag=tag,
    )
    try:
        pub.verify(sig_bytes, base.encode("ascii"))
    except InvalidSignature:
        return {"valid": False, "reason": "BAD_CRYPTOGRAPHIC_SIGNATURE"}

    return {
        "valid": True,
        "agent": signature_agent,
        "keyid": keyid,
        "expires": expires,
    }
