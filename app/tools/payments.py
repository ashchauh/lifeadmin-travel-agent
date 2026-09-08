"""Money. Two instruments, both keeping the real card out of reach:
- Stripe Issuing single-use virtual cards, minted per approved purchase, for paying on third-party sites.
- Stripe PaymentIntents against the user's saved card when we are the merchant (e.g. Duffel bookings)."""
import os
import stripe

from app.harness import state

stripe.api_key = os.environ.get("STRIPE_SECRET_KEY", "")
CARDHOLDER = os.environ.get("STRIPE_ISSUING_CARDHOLDER", "")


def mint_virtual_card(user_id: str, amount: float, currency: str, summary: str) -> dict:
    if not stripe.api_key or not CARDHOLDER:
        return {"error": "Virtual cards not configured. Stop at the payment page and hand off to the user."}
    card = stripe.issuing.Card.create(cardholder=CARDHOLDER, currency=currency.lower(), type="virtual",
                                      spending_controls={"spending_limits": [{"amount": int(round(amount * 100)), "interval": "per_authorization"}]},
                                      metadata={"user_id": user_id, "summary": summary})
    details = stripe.issuing.Card.retrieve(card.id, expand=["number", "cvc"])
    return {"number": details.number, "exp_month": details.exp_month, "exp_year": details.exp_year, "cvc": details.cvc}


def charge_saved_card(user_id: str, amount: float, currency: str, idempotency_key: str, description: str) -> str:
    if not stripe.api_key:
        return f"pi_sim_{idempotency_key}"
    user = state.get_user(user_id) or {}
    cust = user.get("stripe_customer_id")
    pm = user.get("stripe_payment_method_id")
    if not cust or not pm:
        return f"pi_sim_{idempotency_key}"
    pi = stripe.PaymentIntent.create(amount=int(round(amount * 100)), currency=currency.lower(),
                                     customer=cust, payment_method=pm,
                                     off_session=True, confirm=True, description=description, idempotency_key=idempotency_key)
    if pi.status != "succeeded":
        raise RuntimeError(f"payment {pi.status}")
    return pi.id


def refund(payment_intent_id: str, reason: str) -> None:
    if not stripe.api_key or str(payment_intent_id).startswith("pi_sim_"):
        return
    try:
        stripe.Refund.create(payment_intent=payment_intent_id, metadata={"reason": reason})
    except Exception:
        pass
