"""Money. Two instruments, both keeping the real card out of reach:
- Stripe Issuing virtual cards (currently disabled as a stopgap until a supported per-site flow exists).
- Stripe PaymentIntents against the user's saved card when we are the merchant (e.g. Duffel bookings)."""
import logging
import os
from decimal import Decimal, Inexact, InvalidOperation, Overflow, localcontext
from typing import Any

import stripe

from app.harness import state

logger = logging.getLogger(__name__)

ZERO_DECIMAL_CURRENCIES = frozenset({
    "BIF", "CLP", "DJF", "GNF", "JPY", "KMF", "KRW", "MGA",
    "PYG", "RWF", "VND", "VUV", "XAF", "XOF", "XPF",
})
TWO_DECIMAL_WHOLE_ONLY_CURRENCIES = frozenset({"ISK", "UGX"})
THREE_DECIMAL_CURRENCIES = frozenset({"BHD", "JOD", "KWD", "OMR", "TND"})


def _stripe_api_key() -> str:
    return os.environ.get("STRIPE_SECRET_KEY", "").strip()


def has_only_safe_sim_keys() -> bool:
    """Return True when no Stripe key is set and DUFFEL_TOKEN is empty or a duffel_test_ token."""
    if _stripe_api_key():
        return False
    duffel_token = os.environ.get("DUFFEL_TOKEN", "").strip()
    return not (duffel_token and not duffel_token.startswith("duffel_test_"))


def is_simulation_allowed() -> bool:
    """Allow simulated PaymentIntents only when opted in with no Stripe key and no non-test Duffel token."""
    return os.environ.get("ALLOW_SIMULATED_PAYMENTS", "").strip() == "true" and has_only_safe_sim_keys()


_MAX_MAJOR_AMOUNT = Decimal("1e12")


def _to_minor_units(amount: float | str | Decimal, currency: str) -> tuple[int, str]:
    """Convert a major-unit amount to Stripe minor units using exact Decimal arithmetic."""
    if not isinstance(currency, str):
        raise TypeError(f"invalid currency type: {type(currency).__name__}")
    code = currency.strip().upper()
    if len(code) != 3 or not code.isascii() or not code.isalpha():
        raise ValueError(f"invalid currency: {currency!r}")

    if isinstance(amount, bool):
        raise TypeError("amount must be a numeric value")
    try:
        dec = amount if isinstance(amount, Decimal) else Decimal(str(amount).strip())
    except InvalidOperation as exc:
        raise ValueError(f"invalid amount: {amount!r}") from exc
    if not dec.is_finite() or dec <= 0:
        raise ValueError(f"amount must be finite and greater than 0: {amount!r}")
    if dec > _MAX_MAJOR_AMOUNT:
        raise ValueError(f"amount exceeds supported maximum: {amount!r}")

    try:
        with localcontext() as ctx:
            ctx.prec = 28
            ctx.traps[Inexact] = True
            ctx.traps[Overflow] = True
            if code in ZERO_DECIMAL_CURRENCIES:
                if dec != dec.to_integral_value():
                    raise ValueError(f"{code} does not support fractional units: {amount!r}")
                units = int(dec)
            elif code in TWO_DECIMAL_WHOLE_ONLY_CURRENCIES:
                if dec != dec.to_integral_value():
                    raise ValueError(f"{code} requires whole major units: {amount!r}")
                units = int(dec * 100)
            elif code in THREE_DECIMAL_CURRENCIES:
                scaled = dec * 1000
                if scaled != scaled.to_integral_value() or int(scaled) % 10 != 0:
                    raise ValueError(f"{code} minor units must end in 0 (at most 2 decimals): {amount!r}")
                units = int(scaled)
            else:
                scaled = dec * 100
                if scaled != scaled.to_integral_value():
                    raise ValueError(f"{code} supports at most 2 decimal places: {amount!r}")
                units = int(scaled)
    except (InvalidOperation, Inexact, Overflow) as exc:
        raise ValueError(f"invalid amount precision or scale: {amount!r}") from exc

    if units <= 0:
        raise ValueError(f"amount must be greater than 0: {amount!r}")
    return units, code.lower()


def mint_virtual_card(user_id: str, amount: float | str | Decimal, currency: str, summary: str) -> dict[str, Any]:
    del user_id, amount, currency, summary
    return {
        "error": (
            "Virtual card minting is disabled until a supported per-site payment flow is implemented. "
            "Stop at the payment page and hand off to the user."
        )
    }


def charge_saved_card(
    user_id: str,
    amount: float | str | Decimal,
    currency: str,
    idempotency_key: str,
    description: str,
) -> str:
    key = _stripe_api_key()
    if not key:
        if not is_simulation_allowed():
            raise RuntimeError("Stripe is not configured and simulated payments are disabled.")
        _to_minor_units(amount, currency)
        return f"pi_sim_{idempotency_key}"

    minor_units, curr_lower = _to_minor_units(amount, currency)
    user = state.get_user(user_id) or {}
    cust = user.get("stripe_customer_id")
    pm = user.get("stripe_payment_method_id")
    if not cust or not pm:
        raise RuntimeError(f"No saved payment method configured for user {user_id}.")

    pi = stripe.PaymentIntent.create(
        amount=minor_units,
        currency=curr_lower,
        customer=cust,
        payment_method=pm,
        off_session=True,
        confirm=True,
        description=description,
        idempotency_key=idempotency_key,
        api_key=key,
    )
    if pi.status != "succeeded":
        raise RuntimeError(f"payment {pi.status}")
    return str(pi.id)


def refund(payment_intent_id: str | None, reason: str) -> dict[str, Any]:
    pi_id = str(payment_intent_id or "").strip()
    if not pi_id:
        return {"refunded": False, "error": "payment_intent_id is required."}
    if pi_id.startswith("pi_sim_"):
        return {"refunded": True, "refund_id": f"re_sim_{pi_id}", "status": "succeeded", "simulated": True}
    key = _stripe_api_key()
    if not key:
        return {"refunded": False, "error": "STRIPE_SECRET_KEY is not configured."}
    try:
        r = stripe.Refund.create(
            payment_intent=pi_id,
            metadata={"reason": str(reason or "")[:500]},
            idempotency_key=f"refund-{pi_id}",
            api_key=key,
        )
        status = getattr(r, "status", None)
        refund_id = getattr(r, "id", None)
        if status == "succeeded":
            return {"refunded": True, "refund_id": refund_id, "status": status}
        failure_reason = getattr(r, "failure_reason", None)
        return {
            "refunded": False,
            "refund_id": refund_id,
            "status": status,
            "error": str(failure_reason) if failure_reason else f"refund {status}",
        }
    except Exception as exc:
        logger.exception("Stripe refund failed for %s", pi_id)
        return {"refunded": False, "error": str(exc)}
