"""Fail-closed 4-state HTTP 402 / x402 Budget State Machine & Ed25519 Signed Execution Receipts."""

from __future__ import annotations

import base64
import hashlib
import json
from dataclasses import dataclass, field
from decimal import Decimal, InvalidOperation
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey


def _to_dec(value: str | int | float | Decimal) -> Decimal:
    try:
        d = Decimal(str(value))
    except (InvalidOperation, ValueError) as exc:
        raise ValueError(f"Invalid USD amount: {value}") from exc
    if d.is_nan() or d.is_infinite() or d < Decimal("0"):
        raise ValueError(f"Amount must be finite and non-negative: {value}")
    return d


@dataclass
class BudgetPolicy:
    policy_id: str
    tenant_id: str
    enabled: bool
    max_per_request_usd: Decimal
    max_per_session_usd: Decimal
    max_daily_usd: Decimal
    allowed_origins: set[str]
    supported_rails: set[str]
    require_human_approval_above_usd: Decimal | None = None


@dataclass
class Http402BudgetController:
    """4-state idempotent controller with atomic quote reservations preventing concurrent cap bypass."""

    policy: BudgetPolicy
    session_spent_usd: Decimal = field(default_factory=lambda: Decimal("0"))
    daily_spent_usd: Decimal = field(default_factory=lambda: Decimal("0"))
    session_reserved_usd: Decimal = field(default_factory=lambda: Decimal("0"))
    daily_reserved_usd: Decimal = field(default_factory=lambda: Decimal("0"))
    reserved_quotes: dict[str, dict[str, Any]] = field(default_factory=dict)
    settled_ledger: dict[str, dict[str, Any]] = field(default_factory=dict)

    def derive_idempotency_key(
        self,
        *,
        run_id: str,
        origin: str,
        canonical_request: str,
    ) -> str:
        blob = f"{self.policy.tenant_id}|{run_id}|{origin}|{canonical_request}".encode("utf-8")
        return hashlib.sha256(blob).hexdigest()

    def evaluate_quote(
        self,
        *,
        run_id: str,
        origin: str,
        canonical_request: str,
        amount_usd: str | int | float | Decimal,
        rail: str,
    ) -> dict[str, Any]:
        amt = _to_dec(amount_usd)
        idem_key = self.derive_idempotency_key(
            run_id=run_id,
            origin=origin,
            canonical_request=canonical_request,
        )

        if idem_key in self.settled_ledger:
            return {
                "state": "VERIFY_AND_RECEIPT",
                "idempotent_replay": True,
                "idempotency_key": idem_key,
                "record": self.settled_ledger[idem_key],
            }

        if idem_key in self.reserved_quotes:
            existing = self.reserved_quotes[idem_key]
            if existing["amount_usd"] != amt or existing["rail"] != rail or existing["origin"] != origin:
                return {"state": "FAIL_CLOSED_OVER_BUDGET", "reason": "RESERVATION_MISMATCH"}
            return {
                "state": "IDEMPOTENT_SETTLE",
                "idempotency_key": idem_key,
                "approved_usd": str(amt),
                "rail": rail,
                "already_reserved": True,
            }

        if not self.policy.enabled:
            return {"state": "FAIL_CLOSED_OVER_BUDGET", "reason": "POLICY_DISABLED"}
        if origin not in self.policy.allowed_origins:
            return {"state": "FAIL_CLOSED_OVER_BUDGET", "reason": "ORIGIN_NOT_ALLOWLISTED"}
        if rail not in self.policy.supported_rails:
            return {"state": "FAIL_CLOSED_OVER_BUDGET", "reason": "RAIL_NOT_SUPPORTED"}
        if amt > self.policy.max_per_request_usd:
            return {"state": "FAIL_CLOSED_OVER_BUDGET", "reason": "EXCEEDS_PER_REQUEST_CAP"}
        if self.session_spent_usd + self.session_reserved_usd + amt > self.policy.max_per_session_usd:
            return {"state": "FAIL_CLOSED_OVER_BUDGET", "reason": "EXCEEDS_SESSION_CAP"}
        if self.daily_spent_usd + self.daily_reserved_usd + amt > self.policy.max_daily_usd:
            return {"state": "FAIL_CLOSED_OVER_BUDGET", "reason": "EXCEEDS_DAILY_CAP"}
        if (
            self.policy.require_human_approval_above_usd is not None
            and amt > self.policy.require_human_approval_above_usd
        ):
            return {"state": "HITL_APPROVAL_REQUIRED", "reason": "EXCEEDS_AUTO_APPROVAL_THRESHOLD"}

        self.session_reserved_usd += amt
        self.daily_reserved_usd += amt
        self.reserved_quotes[idem_key] = {
            "amount_usd": amt,
            "rail": rail,
            "origin": origin,
        }
        return {
            "state": "IDEMPOTENT_SETTLE",
            "idempotency_key": idem_key,
            "approved_usd": str(amt),
            "rail": rail,
        }

    def release_reservation(self, idempotency_key: str) -> bool:
        """Release a reserved quote if upstream settlement failed or was aborted."""
        res = self.reserved_quotes.pop(idempotency_key, None)
        if res is None:
            return False
        self.session_reserved_usd -= res["amount_usd"]
        self.daily_reserved_usd -= res["amount_usd"]
        return True

    def commit_settlement(
        self,
        *,
        idempotency_key: str,
        amount_usd: str | int | float | Decimal,
        rail: str,
        settlement_tx_hash: str,
    ) -> dict[str, Any]:
        amt = _to_dec(amount_usd)

        if idempotency_key in self.settled_ledger:
            rec = self.settled_ledger[idempotency_key]
            if rec["amount_usd"] != str(amt) or rec["rail"] != rail:
                raise ValueError("Settlement replay mismatch against committed ledger record")
            return rec

        if not self.policy.enabled:
            raise ValueError("Cannot commit settlement while budget policy is disabled")
        reserved = self.reserved_quotes.get(idempotency_key)
        if reserved is None:
            raise ValueError("Unapproved settlement: idempotency_key has no active quote reservation")
        if reserved["amount_usd"] != amt or reserved["rail"] != rail:
            raise ValueError("Settlement amount or rail does not match approved quote reservation")

        self.reserved_quotes.pop(idempotency_key)
        self.session_reserved_usd -= amt
        self.daily_reserved_usd -= amt
        self.session_spent_usd += amt
        self.daily_spent_usd += amt

        rec = {
            "idempotency_key": idempotency_key,
            "amount_usd": str(amt),
            "rail": rail,
            "settlement_tx_hash": settlement_tx_hash,
        }
        self.settled_ledger[idempotency_key] = rec
        return rec


def sign_execution_receipt(
    payload_without_sig: dict[str, Any],
    *,
    private_key: Ed25519PrivateKey,
    keyid: str,
) -> dict[str, Any]:
    body = {k: v for k, v in payload_without_sig.items() if k != "signature"}
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
    sig = base64.urlsafe_b64encode(private_key.sign(canonical)).rstrip(b"=").decode("ascii")
    out = dict(body)
    out["signature"] = {"alg": "Ed25519", "keyid": keyid, "sig": sig}
    return out


def verify_execution_receipt(receipt: dict[str, Any], *, public_jwk: dict[str, str]) -> bool:
    sig_obj = receipt.get("signature")
    if not isinstance(sig_obj, dict):
        return False
    if sig_obj.get("alg") != "Ed25519" or sig_obj.get("keyid") != public_jwk.get("kid"):
        return False
    sig_b64u = sig_obj.get("sig", "")
    body = {k: v for k, v in receipt.items() if k != "signature"}
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")

    try:
        sig_bytes = base64.urlsafe_b64decode(sig_b64u + "=" * (-len(sig_b64u) % 4))
        x_bytes = base64.urlsafe_b64decode(public_jwk["x"] + "=" * (-len(public_jwk["x"]) % 4))
        pub = Ed25519PublicKey.from_public_bytes(x_bytes)
        pub.verify(sig_bytes, canonical)
        return True
    except (InvalidSignature, ValueError):
        return False
