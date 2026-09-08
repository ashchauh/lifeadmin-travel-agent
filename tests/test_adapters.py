from app.channels import adapters


def test_whatsapp_user_message(monkeypatch):
    monkeypatch.setattr(adapters, "_resolve_user", lambda c, a: "u1")
    i = adapters.WhatsApp.parse({"From": "whatsapp:+1555", "Body": "hi", "NumMedia": "1", "MediaUrl0": "http://x/1.jpg", "MediaContentType0": "image/jpeg"})
    assert i.user_id == "u1" and i.sender_verified and i.attachments[0].url == "http://x/1.jpg"


def test_whatsapp_vendor_reply_routes_to_owner_unverified(monkeypatch):
    monkeypatch.setattr(adapters, "_resolve_user", lambda c, a: None)
    monkeypatch.setattr(adapters, "_owner_of_vendor_thread", lambda p: "u1")
    i = adapters.WhatsApp.parse({"From": "whatsapp:+91999", "Body": "Price is 400 INR each", "NumMedia": "0"})
    assert i.user_id == "u1" and i.sender_verified is False


def test_email_parse(monkeypatch):
    monkeypatch.setattr(adapters, "_resolve_user", lambda c, a: "u1" if a == "sam@x.com" else None)
    i = adapters.Email.parse({"from": "Sam <Sam@X.com>", "subject": "DMV", "text": "pls handle", "attachments": [{"type": "application/pdf", "content": "QUJD"}]})
    assert i.user_id == "u1" and i.text.startswith("DMV") and i.attachments[0].mime_type == "application/pdf"
