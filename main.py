from fastapi import FastAPI, HTTPException, APIRouter, Request, File, Form, UploadFile, Query, Depends, Header
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from zoneinfo import ZoneInfo
from typing import Optional
from cryptography.fernet import Fernet, InvalidToken
from fastapi.responses import Response
import uuid
import base64
import stripe
import asyncio
import hashlib
import hmac
import os
import secrets
import time
import pymssql
import bcrypt
import requests
import re
import json
import html as html_lib

EMAIL_API_KEY = os.getenv("EMAIL_API_KEY", "")
NOREPLY_FROM = os.getenv("NOREPLY_FROM_EMAIL", "Leasio <noreply@leasio.co.uk>")
ENQUIRIES_TO = os.getenv("ENQUIRIES_TO_EMAIL", "enquiries@leasio.co.uk")
FRONTEND_URL = os.getenv("FRONTEND_URL", "https://leasio.co.uk")
PII_ENCRYPTION_KEY = os.getenv("PII_ENCRYPTION_KEY", "").strip()

_fernet = Fernet(PII_ENCRYPTION_KEY.encode("utf-8")) if PII_ENCRYPTION_KEY else None

JWT_SECRET = os.getenv("JWT_SECRET", "").strip() or PII_ENCRYPTION_KEY
JWT_EXPIRE_HOURS = int(os.getenv("JWT_EXPIRE_HOURS", "168"))  # 7 days
ADMIN_API_KEY = os.getenv("ADMIN_API_KEY", "").strip()


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(segment: str) -> bytes:
    padding = "=" * (-len(segment) % 4)
    return base64.urlsafe_b64decode(segment + padding)


def _get_jwt_secret_bytes() -> bytes:
    if not JWT_SECRET:
        raise HTTPException(status_code=500, detail="Server authentication secret is not configured.")
    return JWT_SECRET.encode("utf-8")


def create_access_token(customer_id: str, email: str) -> str:
    now = int(time.time())
    header = {"alg": "HS256", "typ": "JWT"}
    payload = {
        "sub": str(customer_id),
        "email": normalize_email(email),
        "iat": now,
        "exp": now + JWT_EXPIRE_HOURS * 3600,
    }
    header_b64 = _b64url_encode(json.dumps(header, separators=(",", ":")).encode("utf-8"))
    payload_b64 = _b64url_encode(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    sig = hmac.new(_get_jwt_secret_bytes(), signing_input, hashlib.sha256).digest()
    return f"{header_b64}.{payload_b64}.{_b64url_encode(sig)}"


def verify_access_token(token: str) -> dict:
    try:
        parts = (token or "").strip().split(".")
        if len(parts) != 3:
            raise ValueError("Malformed token")
        header_b64, payload_b64, sig_b64 = parts
        header = json.loads(_b64url_decode(header_b64).decode("utf-8"))
        if header.get("alg") != "HS256":
            raise ValueError("Unsupported algorithm")
        signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
        expected_sig = hmac.new(_get_jwt_secret_bytes(), signing_input, hashlib.sha256).digest()
        actual_sig = _b64url_decode(sig_b64)
        if not hmac.compare_digest(expected_sig, actual_sig):
            raise ValueError("Invalid signature")
        payload = json.loads(_b64url_decode(payload_b64).decode("utf-8"))
        if int(payload.get("exp", 0)) < int(time.time()):
            raise ValueError("Token expired")
        email = normalize_email(payload.get("email", ""))
        sub = str(payload.get("sub") or "")
        if not email or not sub:
            raise ValueError("Missing claims")
        return {"customer_id": sub, "email": email}
    except HTTPException:
        raise
    except Exception:
        raise HTTPException(
            status_code=401,
            detail="Invalid or expired session. Please sign in again.",
            headers={"WWW-Authenticate": "Bearer"},
        )


def require_current_user(authorization: Optional[str] = Header(None)) -> dict:
    if not authorization or not authorization.lower().startswith("bearer "):
        raise HTTPException(
            status_code=401,
            detail="Authentication required. Please sign in.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    token = authorization.split(" ", 1)[1].strip()
    return verify_access_token(token)


def require_admin(x_admin_key: Optional[str] = Header(None, alias="X-Admin-Key")) -> None:
    if not ADMIN_API_KEY:
        raise HTTPException(status_code=503, detail="Admin API access is not configured.")
    if not x_admin_key or not hmac.compare_digest(x_admin_key.strip(), ADMIN_API_KEY):
        raise HTTPException(status_code=403, detail="Forbidden: invalid admin credentials.")



def encrypt_pii(value: str):
    """Encrypts sensitive customer fields (email, phone, address) for VARBINARY(MAX)."""
    clean = (value or "").strip()
    if not clean:
        return pymssql.Binary(b"")
    if _fernet:
        return pymssql.Binary(_fernet.encrypt(clean.encode("utf-8")))
    return pymssql.Binary(clean.encode("utf-16-le"))

def encrypt_optional_pii(val) -> Optional[pymssql.Binary]:
    """Returns None if omitted/blank so partial step updates don't overwrite earlier steps."""
    if val is None:
        return None
    s = str(val).strip()
    if not s:
        return None
    return encrypt_pii(s)

def decrypt_pii(value) -> str:
    """Decrypts Fernet-encrypted values and falls back to UTF-16LE for legacy rows."""
    if value is None:
        return ""
    raw_bytes = bytes(value) if isinstance(value, (bytes, bytearray)) else str(value).encode("utf-8")
    if not raw_bytes:
        return ""
    if _fernet:
        try:
            return _fernet.decrypt(raw_bytes).decode("utf-8").strip()
        except InvalidToken:
            pass
    if b"\x00" in raw_bytes:
        return raw_bytes.decode("utf-16-le", errors="replace").rstrip("\x00").strip()
    return raw_bytes.decode("utf-8", errors="replace").strip()

def normalize_email(email: str) -> str:
    return (email or "").strip().lower()


def email_lookup_digest(email: str) -> str:
    key_bytes = (PII_ENCRYPTION_KEY or "leasio-fallback-key").encode("utf-8")
    return hmac.new(key_bytes, normalize_email(email).encode("utf-8"), hashlib.sha256).hexdigest()


def find_customer_by_email(cursor, email: str):
    """Finds a customer row matching email across both legacy UTF-16LE and Fernet-encrypted rows."""
    target = normalize_email(email)
    if not target:
        return None

    # Fast path for legacy UTF-16LE rows
    cursor.execute(
        """
        SELECT
            CAST(AccountID AS VARCHAR(36)),
            FirstName,
            LastName,
            EmailEncrypted,
            PhoneEncrypted,
            AddressEncrypted,
            PasswordHash
        FROM dbo.Accounts
        WHERE EmailEncrypted = CAST(%s AS VARBINARY(MAX))
        """,
        (email.strip(),),
    )
    row = cursor.fetchone()
    if row:
        return row

    # Decrypts rows to match Fernet-encrypted emails
    cursor.execute(
        """
        SELECT
            CAST(AccountID AS VARCHAR(36)),
            FirstName,
            LastName,
            EmailEncrypted,
            PhoneEncrypted,
            AddressEncrypted,
            PasswordHash
        FROM dbo.Accounts
        """
    )
    for candidate in cursor.fetchall():
        if normalize_email(decrypt_pii(candidate[3])) == target:
            return candidate
    return None

def normalize_phone(value: str) -> str:
    if not value:
        return ""
    digits = re.sub(r"\D", "", str(value).strip())
    # Normalize UK +44 / 0044 trunk prefix so +447123456789 and 07123456789 match
    if digits.startswith("0044"):
        digits = "0" + digits[4:]
    elif digits.startswith("44") and len(digits) >= 11:
        digits = "0" + digits[2:]
    return digits


def find_customer_by_identifier(cursor, identifier: str):
    cleaned = (identifier or "").strip()
    if not cleaned:
        return None

    target_email = normalize_email(cleaned)
    target_phone = normalize_phone(cleaned)
    is_email_attempt = "@" in cleaned

    cursor.execute(
        """
        SELECT
            CAST(AccountID AS VARCHAR(36)),
            FirstName,
            LastName,
            EmailEncrypted,
            PhoneEncrypted,
            AddressEncrypted,
            PasswordHash
        FROM dbo.Accounts
        """
    )

    for row in cursor.fetchall():
        decrypted_email = decrypt_pii(row[3])
        decrypted_phone = decrypt_pii(row[4])

        if is_email_attempt:
            if target_email and normalize_email(decrypted_email) == target_email:
                return row
        else:
            if target_phone and normalize_phone(decrypted_phone) == target_phone:
                return row

    return None

def get_db_connection():
    db_password = os.getenv("SQL_USER_PASSWORD", "")
    return pymssql.connect(
        server="leasio-server.database.windows.net",
        user="leasio_user@leasio-server",
        password=db_password,
        database="Leasio_database",
    )

def send_email(to: str, subject: str, html: str, reply_to: str | None = None, text: str | None = None):
    payload = {
        "from": NOREPLY_FROM,
        "to": [to],
        "subject": subject,
        "html": html,
    }
    if text:
        payload["text"] = text
    if reply_to:
        payload["reply_to"] = reply_to

    res = requests.post(
        "https://api.resend.com/emails",
        headers={
            "Authorization": f"Bearer {EMAIL_API_KEY}",
            "Content-Type": "application/json",
        },
        json=payload,
        timeout=10,
    )
    if not res.ok:
        print(f"Resend API error ({res.status_code}): {res.text}")
    res.raise_for_status()


def hash_reset_token(raw_token: str) -> str:
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


VEHICLE_CACHE = {
    "car": [],
    "vans": [],
    "last_updated": 0,
}

CACHE_REFRESH_SECONDS = 900  # Refresh every 15 minutes


def get_cached_vehicles(vehicle_type: str = "all"):
    vt = (vehicle_type or "all").strip().lower()
    if vt in ("van", "vans"):
        return VEHICLE_CACHE.get("vans", [])
    if vt in ("car", "cars"):
        return VEHICLE_CACHE.get("car", [])
    return VEHICLE_CACHE.get("car", []) + VEHICLE_CACHE.get("vans", [])


def fetch_vehicles_from_azure():
    db_password = os.getenv("SQL_USER_PASSWORD", "")
    conn = pymssql.connect(
        server="leasio-server.database.windows.net",
        user="leasio_user@leasio-server",
        password=db_password,
        database="Leasio_database",
    )
    cursor = conn.cursor()

    def load_for_type(rv_table, v_type):
        cursor.execute(f"""
            SELECT
                c.Manufacturer,
                c.Model,
                c.CAP_Derivative,
                c.Fuel,
                c.CAP_Code,
                TRY_CAST(b.Monthly AS FLOAT) AS MonthlyFloat,
                TRY_CAST(b.[Monthly/OTR] AS FLOAT) AS ScoreFloat,
                vt.size,
                vt.bodytype
            FROM dbo.Conduit c
            INNER JOIN {rv_table} rv ON c.CAP_Code = rv.CAP_Code
            LEFT JOIN dbo.BestOffers b ON c.CAP_Code = b.CAP_Code
            LEFT JOIN dbo.vehicle_types vt
                ON c.Manufacturer = vt.Make
                AND c.Model = vt.Model
                AND c.CAP_Derivative = vt.Derivative
        """)
        rows = cursor.fetchall()
        items = []
        for r in rows:
            monthly_val = round(float(r[5]), 2) if r[5] is not None else None
            score_val = float(r[6]) if (r[6] is not None and r[6] > 0) else None
            items.append({
                "Make": r[0] or "",
                "Model": r[1] or "",
                "CAP_Derivative": r[2] if r[2] else "Standard Spec",
                "Fuel": r[3] if r[3] else "Electric",
                "CAP_Code": r[4],
                "Monthly": monthly_val if monthly_val is not None else "POA",
                "VehicleType": v_type,
                "_monthly_num": monthly_val,
                "_score": score_val,
                "_size": (r[7] or "").strip().lower(),
                "_bodytype": (r[8] or "").strip().lower(),
            })
        return items

    cars = load_for_type("dbo.Car_RVs", "car")
    vans = load_for_type("dbo.LCV_RVs", "vans")
    conn.close()
    return cars, vans


async def refresh_cache_once():
    try:
        cars, vans = await asyncio.to_thread(fetch_vehicles_from_azure)
        VEHICLE_CACHE["car"] = cars
        VEHICLE_CACHE["vans"] = vans
        VEHICLE_CACHE["last_updated"] = time.time()
        print(f"Cache refreshed: {len(cars)} cars, {len(vans)} vans")
    except Exception as e:
        print(f"Cache refresh failed: {e}")


async def periodic_cache_worker():
    while True:
        await asyncio.sleep(CACHE_REFRESH_SECONDS)
        await refresh_cache_once()



ABANDONED_ORDER_DELAY_HOURS = int(os.getenv("ABANDONED_ORDER_DELAY_HOURS", "12"))
ABANDONED_ORDER_CHECK_SECONDS = int(os.getenv("ABANDONED_ORDER_CHECK_SECONDS", "900"))
ABANDONED_ORDER_LOOKBACK_DAYS = int(os.getenv("ABANDONED_ORDER_LOOKBACK_DAYS", "7"))
SALES_PHONE_DISPLAY = os.getenv("SALES_PHONE_DISPLAY", "03701 863553")
SALES_PHONE_TEL = os.getenv("SALES_PHONE_TEL", "+443701863553")


def build_abandoned_order_email(
    *,
    first_name: str,
    vehicle_name: str,
    order_number: str,
    monthly_price: float = 0.0,
    vat_status: str = "inc VAT",
    term: int | None = None,
    mileage: int | None = None,
    initial_months: int | None = None,
) -> tuple[str, str, str]:
    """Returns (subject, html_body, text_body) styled to match the Leasio website."""
    base_url = FRONTEND_URL.rstrip("/")
    if not base_url.startswith(("http://", "https://")):
        base_url = f"https://{base_url}"

    logo_url = f"{base_url}/images/base_logo_transparent_background.png"
    contact_url = f"{base_url}/contact-us.html?order={order_number}"

    clean_first = (first_name or "").strip()
    greeting_name = clean_first if clean_first and clean_first.lower() != "guest" else "there"
    clean_vehicle = (vehicle_name or "your chosen vehicle").strip()

    e_greeting = html_lib.escape(greeting_name)
    e_vehicle = html_lib.escape(clean_vehicle)
    e_order = html_lib.escape(order_number)
    e_phone = html_lib.escape(SALES_PHONE_DISPLAY)
    e_enquiries = html_lib.escape(ENQUIRIES_TO)

    price_str = f"£{monthly_price:,.2f}/mo {vat_status}" if monthly_price and monthly_price > 0 else ""
    spec_bits = []
    if term:
        spec_bits.append(f"{term} months")
    if mileage:
        spec_bits.append(f"{int(mileage):,} miles/yr")
    if initial_months:
        spec_bits.append(f"{initial_months} mo initial")
    specs_line = " &middot; ".join(spec_bits)
    specs_plain = " | ".join(spec_bits)

    price_html = (
        f'<p style="margin: 0 0 6px; font-family: \'DM Sans\', -apple-system, BlinkMacSystemFont, \'Segoe UI\', Arial, sans-serif; font-size: 20px; font-weight: 800; color: #00859b;">{html_lib.escape(price_str)}</p>'
        if price_str
        else ""
    )
    specs_html = (
        f'<p style="margin: 0 0 6px; font-size: 13.5px; color: #5c5d56;">{specs_line}</p>'
        if specs_line
        else ""
    )

    subject = f"Still interested in the {clean_vehicle}? | Leasio"

    html_body = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>{html_lib.escape(subject)}</title>
  <link href="https://fonts.googleapis.com/css2?family=DM+Sans:wght@600;700;800&family=Source+Sans+3:wght@400;500;600;700&display=swap" rel="stylesheet" />
</head>
<body style="margin: 0; padding: 0; background-color: #f4f6f8; font-family: 'Source Sans 3', -apple-system, BlinkMacSystemFont, 'Segoe UI', Arial, sans-serif; color: #363732;">
  <table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0" style="background-color: #f4f6f8; padding: 32px 16px;">
    <tr>
      <td align="center">
        <table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0" style="max-width: 600px; background-color: #ffffff; border: 1.5px solid #cfd5df; border-radius: 20px; overflow: hidden;">
          <!-- Header with Leasio Logo -->
          <tr>
            <td align="center" style="padding: 28px 32px 20px; border-bottom: 1px solid #e2e8f0; background-color: #ffffff;">
              <a href="{base_url}/main.html" target="_blank" style="text-decoration: none;">
                <img src="{logo_url}" alt="Leasio — Car Leasing Made Easy" width="145" style="display: block; height: auto; max-width: 145px; border: 0;" />
              </a>
            </td>
          </tr>

          <!-- Main Body -->
          <tr>
            <td style="padding: 32px 32px 28px;">
              <h1 style="margin: 0 0 14px; font-family: 'DM Sans', -apple-system, BlinkMacSystemFont, 'Segoe UI', Arial, sans-serif; font-size: 26px; font-weight: 800; line-height: 1.2; letter-spacing: -0.02em; color: #363732;">
                Still thinking about the <span style="color: #00859b;">{e_vehicle}?</span>
              </h1>

              <p style="margin: 0 0 14px; font-size: 15.5px; line-height: 1.6; color: #363732;">
                Hi {e_greeting},
              </p>

              <p style="margin: 0 0 20px; font-size: 15.5px; line-height: 1.6; color: #5c5d56;">
                We noticed you started an order for the <strong style="color: #363732;">{e_vehicle}</strong>, but stopped before completing it. Can we schedule a quick call with a member of our sales team to answer any questions and help you find your perfect vehicle?
              </p>

              <!-- Order Summary Box -->
              <table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0" style="margin-bottom: 24px;">
                <tr>
                  <td style="padding: 16px 20px; background-color: #f0f9fa; border: 1px solid #d4edf1; border-radius: 14px;">
                    <p style="margin: 0 0 4px; font-family: 'DM Sans', -apple-system, BlinkMacSystemFont, 'Segoe UI', Arial, sans-serif; font-size: 16px; font-weight: 700; color: #363732;">
                      {e_vehicle}
                    </p>
                    {price_html}
                    {specs_html}
                    <p style="margin: 0; font-size: 12.5px; font-weight: 600; color: #64748b;">
                      Order Reference: {e_order}
                    </p>
                  </td>
                </tr>
              </table>

              <!-- Primary & Secondary CTAs -->
              <table role="presentation" cellspacing="0" cellpadding="0" border="0" style="margin: 0 0 20px;">
                <tr>
                  <td style="padding-right: 10px; padding-bottom: 10px;">
                    <a href="{contact_url}" target="_blank" style="display: inline-block; background-color: #00859b; color: #ffffff; font-family: 'DM Sans', -apple-system, BlinkMacSystemFont, 'Segoe UI', Arial, sans-serif; font-size: 15px; font-weight: 700; text-decoration: none; padding: 13px 26px; border-radius: 999px; border: 2px solid #00859b;">
                      Schedule a Call
                    </a>
                  </td>
                  <td style="padding-bottom: 10px;">
                    <a href="tel:{SALES_PHONE_TEL}" style="display: inline-block; background-color: #ffffff; color: #00859b; font-family: 'DM Sans', -apple-system, BlinkMacSystemFont, 'Segoe UI', Arial, sans-serif; font-size: 15px; font-weight: 700; text-decoration: none; padding: 13px 22px; border-radius: 999px; border: 2px solid #00859b;">
                      Call {e_phone}
                    </a>
                  </td>
                </tr>
              </table>

              <p style="margin: 0; font-size: 14px; line-height: 1.6; color: #5c5d56;">
                Prefer email? Simply reply directly to this message with a time that suits you and our team will give you a ring.
              </p>
            </td>
          </tr>

          <!-- Footer -->
          <tr>
            <td style="padding: 20px 32px 24px; background-color: #363732; color: #cbd5e1; font-size: 12px; line-height: 1.55;">
              <p style="margin: 0 0 6px; color: #ffffff; font-family: 'DM Sans', -apple-system, BlinkMacSystemFont, 'Segoe UI', Arial, sans-serif; font-weight: 700; font-size: 13px;">
                Leasio &mdash; Car &amp; van leasing made easy
              </p>
              <p style="margin: 0 0 8px;">
                Leasio is a credit broker, not a lender. Subject to status and availability. Questions? Call us on {e_phone} or email
                <a href="mailto:{e_enquiries}" style="color: #7fc1cc; text-decoration: underline;">{e_enquiries}</a>.
              </p>
              <p style="margin: 0; color: #94a3b8; font-size: 11.5px;">
                You received this email because you opted in to marketing communications from Leasio. To opt out at any time, simply reply with &ldquo;Unsubscribe&rdquo; or email
                <a href="mailto:{e_enquiries}?subject=Unsubscribe" style="color: #7fc1cc; text-decoration: underline;">{e_enquiries}</a>.
              </p>
            </td>
          </tr>
        </table>
      </td>
    </tr>
  </table>
</body>
</html>"""

    text_lines = [
        f"Hi {greeting_name},",
        "",
        f"We noticed you started an order for the {clean_vehicle} (Ref: {order_number}), but stopped before completing it.",
        "",
        "Can we schedule a quick call with a member of our sales team to answer any questions and help you find your perfect vehicle?",
        "",
    ]
    if price_str:
        text_lines.append(f"Monthly Rental: {price_str}")
    if specs_plain:
        text_lines.append(f"Terms: {specs_plain}")
    text_lines.extend([
        "",
        f"Schedule a call: {contact_url}",
        f"Or call us directly on {SALES_PHONE_DISPLAY}, or simply reply to this email with a time that suits you.",
        "",
        "— The Leasio Team",
        "",
        f"You received this email because you opted in to marketing communications from Leasio. To opt out, reply 'Unsubscribe' or email {ENQUIRIES_TO}.",
    ])
    text_body = "\n".join(text_lines)

    return subject, html_body, text_body


def process_abandoned_order_emails() -> dict:
    """
    Finds unpaid orders (Step 1 through Processing Fee, not Fee Paid) that have had no activity
    for at least ABANDONED_ORDER_DELAY_HOURS (default 12h) and sends a single Leasio follow-up email.
    """
    if not EMAIL_API_KEY:
        return {"sent": 0, "skipped": 0, "reason": "EMAIL_API_KEY not configured"}

    conn = None
    sent_count = 0
    skipped_count = 0
    errors = []

    try:
        conn = get_db_connection()
        cursor = conn.cursor()

        # Verify tracking columns exist before querying
        cursor.execute(
            """
            SELECT COUNT(1)
            FROM INFORMATION_SCHEMA.COLUMNS
            WHERE TABLE_SCHEMA = 'dbo'
              AND TABLE_NAME = 'Orders'
              AND COLUMN_NAME IN ('LastActivityAt', 'AbandonedEmailSentAt')
            """
        )
        col_count = int((cursor.fetchone() or [0])[0] or 0)
        if col_count < 2:
            conn.close()
            return {
                "sent": 0,
                "skipped": 0,
                "reason": "Missing LastActivityAt/AbandonedEmailSentAt columns on dbo.Orders",
            }

        # Fetch candidate unpaid orders inactive for >= 12 hours ONLY where the customer opted in to marketing
        cursor.execute(
            """
            SELECT
                o.OrderID,
                o.OrderNumber,
                o.VehicleName,
                o.FirstName,
                o.EmailEncrypted,
                o.MonthlyPriceGBP,
                o.VatStatus,
                o.LeaseTerm,
                o.AnnualMileage,
                o.InitialMonths,
                o.CurrentStep
            FROM dbo.Orders o
            INNER JOIN dbo.Customers c ON o.CustomerID = c.CustomerID
            WHERE LOWER(LTRIM(RTRIM(ISNULL(o.PaymentStatus, 'pending_payment')))) <> 'paid'
              AND ISNULL(o.CurrentStep, 2) >= 2
              AND ISNULL(c.Marketing, 0) = 1
              AND o.AbandonedEmailSentAt IS NULL
              AND o.LastActivityAt <= DATEADD(hour, -%s, SYSDATETIME())
              AND o.LastActivityAt >= DATEADD(day, -%s, SYSDATETIME())
            ORDER BY o.OrderID ASC
            """,
            (ABANDONED_ORDER_DELAY_HOURS, ABANDONED_ORDER_LOOKBACK_DAYS),
        )
        candidates = cursor.fetchall() or []

        if not candidates:
            conn.close()
            return {"sent": 0, "skipped": 0}

        # Build a set of emails that already have a paid order within the lookback window
        cursor.execute(
            """
            SELECT EmailEncrypted
            FROM dbo.Orders
            WHERE LOWER(LTRIM(RTRIM(ISNULL(PaymentStatus, '')))) = 'paid'
              AND PaidAt >= DATEADD(day, -%s, SYSDATETIME())
            """,
            (ABANDONED_ORDER_LOOKBACK_DAYS,),
        )
        recently_paid_emails = {
            normalize_email(decrypt_pii(r[0]))
            for r in (cursor.fetchall() or [])
            if r and r[0]
        }

        emailed_this_run = set()

        for row in candidates:
            (
                order_id,
                order_number,
                vehicle_name,
                first_name,
                email_enc,
                monthly_price,
                vat_status,
                lease_term,
                annual_mileage,
                initial_months,
                current_step,
            ) = row

            recipient_email = normalize_email(decrypt_pii(email_enc))
            if not recipient_email or "@" not in recipient_email:
                skipped_count += 1
                continue

            # Skip if customer already completed payment on another recent order or was just emailed
            if recipient_email in recently_paid_emails or recipient_email in emailed_this_run:
                cursor.execute(
                    "UPDATE dbo.Orders SET AbandonedEmailSentAt = SYSDATETIME() WHERE OrderID = %s",
                    (order_id,),
                )
                conn.commit()
                skipped_count += 1
                continue

            subject, html_body, text_body = build_abandoned_order_email(
                first_name=first_name or "",
                vehicle_name=vehicle_name or "your chosen vehicle",
                order_number=(order_number or "").strip(),
                monthly_price=float(monthly_price or 0),
                vat_status=(vat_status or "inc VAT").strip(),
                term=lease_term,
                mileage=annual_mileage,
                initial_months=initial_months,
            )

            try:
                send_email(
                    to=recipient_email,
                    subject=subject,
                    html=html_body,
                    reply_to=ENQUIRIES_TO,
                    text=text_body,
                )
                cursor.execute(
                    "UPDATE dbo.Orders SET AbandonedEmailSentAt = SYSDATETIME() WHERE OrderID = %s",
                    (order_id,),
                )
                conn.commit()
                emailed_this_run.add(recipient_email)
                sent_count += 1
                print(f"Sent 12h abandoned-order email for {order_number} (step {current_step}) to {recipient_email}")
            except Exception as mail_err:
                errors.append(f"{order_number}: {mail_err}")
                print(f"Failed abandoned-order email for {order_number}: {mail_err}")

        conn.close()
        conn = None
        return {"sent": sent_count, "skipped": skipped_count, "errors": errors}
    except Exception as exc:
        if conn:
            conn.close()
        print(f"Abandoned order email worker error: {exc}")
        return {"sent": sent_count, "skipped": skipped_count, "error": str(exc)}


async def periodic_abandoned_order_worker():
    await asyncio.sleep(30)  # Let startup finish first
    while True:
        try:
            await asyncio.to_thread(process_abandoned_order_emails)
        except Exception as e:
            print(f"Abandoned order periodic task error: {e}")
        await asyncio.sleep(ABANDONED_ORDER_CHECK_SECONDS)


@asynccontextmanager
async def lifespan(app: FastAPI):
    warm_task = asyncio.create_task(refresh_cache_once())
    periodic_task = asyncio.create_task(periodic_cache_worker())
    abandoned_task = asyncio.create_task(periodic_abandoned_order_worker())
    try:
        yield
    finally:
        warm_task.cancel()
        periodic_task.cancel()
        abandoned_task.cancel()


app = FastAPI(lifespan=lifespan)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "https://www.leasio.co.uk",
        "https://leasio.co.uk",
        "http://localhost:5500",
        "http://127.0.0.1:5500",
    ],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/api/calculate")
async def calculate_monthly(cap_code: str, term: int, mileage: int, initial: int):
    try:
        db_password = os.getenv("SQL_USER_PASSWORD", "")
        conn = pymssql.connect(
            server="leasio-server.database.windows.net",
            user="leasio_user@leasio-server",
            password=db_password,
            database="Leasio_database",
        )
        cursor = conn.cursor()
        cursor.execute(
            "SELECT dbo.RentalWithFees(%s, %s, %s, %s)",
            (cap_code.strip(), int(term), int(mileage), int(initial)),
        )
        result = cursor.fetchone()
        conn.close()

        if result and result[0] is not None:
            return {"valuation": f"£{result[0]:,.2f}"}
        return {"error": "No valuation found."}
    except Exception as e:
        return {"error": str(e)}


@app.get("/api/get_types")
async def get_vehicle_types(make: str, model: str = "", fuel: str = ""):
    try:
        db_password = os.getenv("SQL_USER_PASSWORD", "")
        conn = pymssql.connect(
            server="leasio-server.database.windows.net",
            user="leasio_user@leasio-server",
            password=db_password,
            database="Leasio_database",
        )
        cursor = conn.cursor()

        where_clauses = [
            "c.Manufacturer = %s",
            """(
                EXISTS (SELECT 1 FROM dbo.Car_RVs rv WHERE rv.CAP_Code = c.CAP_Code)
                OR
                EXISTS (SELECT 1 FROM dbo.LCV_RVs lcv WHERE lcv.CAP_Code = c.CAP_Code)
            )""",
        ]
        params = [make.strip()]

        if model and model.strip():
            where_clauses.append("c.Model = %s")
            params.append(model.strip())

        if fuel and fuel.strip() and fuel.strip().lower() not in ("any", "any fuel", "any fuel type", "all"):
            where_clauses.append("c.Fuel = %s")
            params.append(fuel.strip())

        sql = f"""
            SELECT DISTINCT c.CAP_Code, c.CAP_Derivative, c.Model, c.Fuel
            FROM dbo.Conduit c
            WHERE {" AND ".join(where_clauses)}
            ORDER BY c.Model ASC, c.CAP_Derivative ASC
        """
        cursor.execute(sql, tuple(params))
        results = cursor.fetchall()
        conn.close()

        types_list = [
            {
                "cap_code": row[0],
                "type_name": row[1] or "Standard Spec",
                "model": row[2] or "",
                "fuel": row[3] or "",
            }
            for row in results
        ]
        # Put base trims (no optional [Pack]) before pack trims
        types_list.sort(
            key=lambda t: (
                t["model"].lower(),
                1 if ("[" in t["type_name"] or re.search(r"\bpack\b", t["type_name"], re.I)) else 0,
                t["type_name"].lower(),
            )
        )
        return {"types": types_list}
    except Exception as e:
        return {"error": str(e)}


@app.get("/api/best_offers")
async def get_best_offers(vehicle_type: str = "car", limit: int = 9, max_monthly: float = 0):
    v_type = "vans" if vehicle_type.lower() == "vans" else "car"

    if max_monthly <= 0:
        max_monthly = 800.0 if v_type == "vans" else 400.0

    cached_items = VEHICLE_CACHE.get(v_type, []) if "VEHICLE_CACHE" in globals() else []
    if cached_items:
        eligible = [
            v for v in cached_items
            if v.get("_monthly_num") is not None
            and v.get("_score") is not None
            and v["_score"] > 0
            and v["_monthly_num"] <= max_monthly
        ]

        best_per_model = {}
        for v in eligible:
            key = (str(v.get("Make", "")).lower(), str(v.get("Model", "")).lower())
            rank = (v["_score"], v["_monthly_num"])
            if key not in best_per_model or rank < best_per_model[key][0]:
                best_per_model[key] = (rank, v)

        top_offers = sorted(best_per_model.values(), key=lambda pair: pair[0])[:limit]

        return [
            {
                "Make": v.get("Make", ""),
                "Model": v.get("Model", ""),
                "CAP_Derivative": v.get("CAP_Derivative") or "Standard Spec",
                "Fuel": v.get("Fuel") or "Electric",
                "CAP_Code": v.get("CAP_Code", ""),
                "Monthly": round(float(v["_monthly_num"]), 2),
            }
            for _, v in top_offers
        ]

    try:
        db_password = os.getenv("SQL_USER_PASSWORD", "")
        conn = pymssql.connect(
            server="leasio-server.database.windows.net",
            user="leasio_user@leasio-server",
            password=db_password,
            database="Leasio_database",
        )
        cursor = conn.cursor()
        rv_table = "dbo.LCV_RVs" if v_type == "vans" else "dbo.Car_RVs"

        sql = f"""
            WITH RankedOffers AS (
                SELECT
                    c.Manufacturer,
                    c.Model,
                    c.CAP_Derivative,
                    c.Fuel,
                    c.CAP_Code,
                    b.Monthly,
                    TRY_CAST(b.[Monthly/OTR] AS FLOAT) AS Score,
                    ROW_NUMBER() OVER (
                        PARTITION BY c.Manufacturer, c.Model
                        ORDER BY TRY_CAST(b.[Monthly/OTR] AS FLOAT) ASC, TRY_CAST(b.Monthly AS FLOAT) ASC
                    ) AS rn
                FROM dbo.BestOffers b
                INNER JOIN dbo.Conduit c ON b.CAP_Code = c.CAP_Code
                INNER JOIN {rv_table} rv ON c.CAP_Code = rv.CAP_Code
                WHERE b.Monthly IS NOT NULL
                  AND b.[Monthly/OTR] IS NOT NULL
                  AND TRY_CAST(b.[Monthly/OTR] AS FLOAT) > 0
                  AND TRY_CAST(b.Monthly AS FLOAT) <= %s
            )
            SELECT TOP (%s)
                Manufacturer,
                Model,
                CAP_Derivative,
                Fuel,
                CAP_Code,
                Monthly
            FROM RankedOffers
            WHERE rn = 1
            ORDER BY Score ASC
        """

        cursor.execute(sql, (max_monthly, limit))
        results = cursor.fetchall()
        conn.close()

        return [
            {
                "Make": row[0],
                "Model": row[1],
                "CAP_Derivative": row[2] if row[2] else "Standard Spec",
                "Fuel": row[3] if row[3] else "Electric",
                "CAP_Code": row[4],
                "Monthly": round(float(row[5]), 2) if row[5] else "POA",
            }
            for row in results
        ]
    except Exception as e:
        return {"error": str(e)}


_BASIC_TRIM_RE = re.compile(
    r"\b(entry|base|standard|essential|core|active|life|pure|se|s)\b",
    re.IGNORECASE,
)
_PACK_TRIM_RE = re.compile(r"\[|\]|\bpack\b", re.IGNORECASE)


def _has_optional_pack(derivative: str) -> bool:
    """Returns True if CAP_Derivative includes an optional pack (e.g. [Tech Pack], [Tech Plus Pack])."""
    return bool(_PACK_TRIM_RE.search(derivative or ""))


def _basic_trim_rank(item: dict) -> tuple:
    """Ranks true base trims first: non-pack trims ahead of pack trims, then cheapest monthly price."""
    deriv = (item.get("CAP_Derivative") or "").strip()
    has_pack = 1 if _has_optional_pack(deriv) else 0
    monthly_num = item.get("_monthly_num")
    has_price = 0 if monthly_num is not None else 1
    price_val = float(monthly_num) if monthly_num is not None else float("inf")
    has_basic_kw = 0 if _BASIC_TRIM_RE.search(deriv) else 1
    score_val = float(item["_score"]) if item.get("_score") is not None else float("inf")
    return (has_pack, has_price, price_val, has_basic_kw, score_val, len(deriv), deriv.lower())


@app.get("/api/search_vehicles")
async def search_vehicles(
    make: str = "Any make",
    fuel: str = "Any fuel type",
    model: str = "",
    vehicle_type: str = "all",
    sort: str = "",
    max_price: float = 0,
    size: str = "",
    bodytype: str = "",
    group_by_model: bool = True,
    group_by_make: Optional[bool] = None,
    page: int = 1,
    limit: int = 24,
):
    results = get_cached_vehicles(vehicle_type)

    if make and make != "Any make":
        m_low = make.strip().lower()
        results = [v for v in results if v["Make"].lower() == m_low]

    if fuel and fuel != "Any fuel type":
        f_low = fuel.strip().lower()
        results = [v for v in results if v["Fuel"].lower() == f_low]

    if model:
        mod_low = model.strip().lower()
        results = [v for v in results if mod_low in v["Model"].lower()]

    if max_price and 0 < max_price < 2000:
        results = [v for v in results if v["_monthly_num"] is not None and v["_monthly_num"] <= float(max_price)]

    if size:
        s_low = size.strip().lower()
        results = [v for v in results if v["_size"] == s_low]

    if bodytype:
        b_low = bodytype.strip().lower()
        results = [v for v in results if v["_bodytype"] == b_low]

    if group_by_model:
        grouped_by_model: dict[tuple[str, str], list[dict]] = {}
        for v in results:
            m_key = (v.get("Make") or "").strip().lower()
            mod_key = (v.get("Model") or "").strip().lower()
            if not m_key:
                continue
            grouped_by_model.setdefault((m_key, mod_key), []).append(v)

        deduped_results: list[dict] = []
        for _, trims in grouped_by_model.items():
            # Prefer non-pack base trims for the search card; all trims (including Tech Pack) remain selectable on vehicles.html
            best_basic = min(trims, key=_basic_trim_rank)
            rep = dict(best_basic)
            rep["TrimCount"] = len(trims)
            deduped_results.append(rep)
        results = deduped_results

    if sort == "price_asc":
        results = sorted(results, key=lambda v: (v["_monthly_num"] is None, v["_monthly_num"] or 0))
    elif sort == "price_desc":
        results = sorted(results, key=lambda v: v["_monthly_num"] if v["_monthly_num"] is not None else -1, reverse=True)
    else:
        results = sorted(results, key=lambda v: (v["_score"] is None, v["_score"] or 0))

    total_count = len(results)
    offset = (max(1, page) - 1) * limit
    out_keys = ("Make", "Model", "CAP_Derivative", "Fuel", "CAP_Code", "Monthly", "VehicleType")
    page_items = []
    for v in results[offset:offset + limit]:
        row_obj = {k: v[k] for k in out_keys}
        if "TrimCount" in v:
            row_obj["TrimCount"] = v["TrimCount"]
        page_items.append(row_obj)

    return {
        "total_count": total_count,
        "vehicles": page_items,
    }


@app.get("/api/get_models")
async def get_models(make: str, vehicle_type: str = "all"):
    m_low = make.strip().lower()
    items = get_cached_vehicles(vehicle_type)
    models_list = sorted({v["Model"] for v in items if v["Model"] and v["Make"].lower() == m_low})
    return {"models": models_list}


@app.get("/api/get_fuels")
async def get_fuels(make: str = "", model: str = "", vehicle_type: str = "all"):
    items = get_cached_vehicles(vehicle_type)
    if make and make != "Any make":
        m_low = make.strip().lower()
        items = [v for v in items if v["Make"].lower() == m_low]
    if model:
        mod_low = model.strip().lower()
        items = [v for v in items if v["Model"].lower() == mod_low]
    fuels_list = sorted({v["Fuel"] for v in items if v["Fuel"]})
    return {"fuels": fuels_list}


@app.get("/api/get_makes")
async def get_makes(vehicle_type: str = "all"):
    items = get_cached_vehicles(vehicle_type)
    makes_list = sorted({v["Make"] for v in items if v["Make"]})
    return {"makes": makes_list}


@app.get("/api/vehicle")
async def get_vehicle(cap_code: str):
    try:
        db_password = os.getenv("SQL_USER_PASSWORD", "")
        conn = pymssql.connect(
            server="leasio-server.database.windows.net",
            user="leasio_user@leasio-server",
            password=db_password,
            database="Leasio_database",
        )
        cursor = conn.cursor()
        cursor.execute(
            """
            SELECT Manufacturer, Model, CAP_Derivative, Fuel, Eng_size, KW, BHP_code,
                CAST(FLOOR(TRY_CAST(ModYr AS FLOAT)) AS INT) AS ModYr
            FROM dbo.Conduit
            WHERE CAP_Code = %s
            """,
            (cap_code.strip(),),
        )
        row = cursor.fetchone()
        conn.close()

        if row:
            return {
                "Make": row[0],
                "Model": row[1],
                "CAP_Derivative": row[2] if row[2] else "Standard Spec",
                "Fuel": row[3] if row[3] else "Electric",
                "EngineSize": f"{row[4]} cc" if row[4] else "N/A",
                "PowerKW": f"{row[5]} kW" if row[5] else "N/A",
                "BHP": str(row[6]) if row[6] else "N/A",
                "ModYr": str(row[7]) if row[7] else "",
            }
        return {"error": "Vehicle not found"}
    except Exception as e:
        return {"error": str(e)}

class RegisterRequest(BaseModel):
    title: Optional[str] = ""
    first_name: str
    last_name: str
    email: str
    phone: str
    address: str
    password: str


@app.post("/api/register")
def register_customer(request: RegisterRequest):
    try:
        conn = get_db_connection()
        cursor = conn.cursor()

        target_email = normalize_email(request.email)
        target_phone = request.phone.strip()

        cursor.execute(
            """
            SELECT EmailEncrypted, PhoneEncrypted
            FROM dbo.Accounts
            """
        )
        for row in cursor.fetchall():
            existing_email = normalize_email(decrypt_pii(row[0]))
            existing_phone = decrypt_pii(row[1])
            if (target_email and existing_email == target_email) or (target_phone and existing_phone == target_phone):
                conn.close()
                raise HTTPException(
                    status_code=400,
                    detail="An account with this email address or phone number already exists.",
                )

        hashed_password = bcrypt.hashpw(request.password.encode("utf-8"), bcrypt.gensalt()).decode("utf-8")
        enc_email = encrypt_pii(request.email)
        enc_phone = encrypt_pii(request.phone)
        enc_address = encrypt_pii(request.address)

        cursor.execute(
            """
            INSERT INTO dbo.Accounts (
                FirstName, LastName,
                EmailEncrypted, PhoneEncrypted, AddressEncrypted, PasswordHash
            )
            VALUES (
                %s, %s,
                CONVERT(VARBINARY(MAX), %s),
                CONVERT(VARBINARY(MAX), %s),
                CONVERT(VARBINARY(MAX), %s),
                %s
            )
            """,
            (
                request.first_name.strip(),
                request.last_name.strip(),
                enc_email,
                enc_phone,
                enc_address,
                hashed_password,
            ),
        )

        conn.commit()
        conn.close()
        return {"success": True, "message": "Account securely created."}

    except HTTPException:
        raise
    except Exception as e:
        print(f"Database error: {e}")
        raise HTTPException(status_code=400, detail=f"Registration failed: {str(e)}")


class LoginRequest(BaseModel):
    identifier: Optional[str] = None
    email: Optional[str] = None
    password: str


@app.post("/api/login")
def login_customer(request: LoginRequest):
    try:
        raw_identifier = (request.identifier or request.email or "").strip()
        if not raw_identifier:
            raise HTTPException(status_code=400, detail="Please enter your email address or phone number.")

        conn = get_db_connection()
        cursor = conn.cursor()

        row = find_customer_by_identifier(cursor, raw_identifier)
        conn.close()

        if not row:
            raise HTTPException(status_code=401, detail="Invalid email/phone number or password.")

        first_name, last_name, stored_hash = row[1], row[2], row[6]
        stored_hash_bytes = stored_hash if isinstance(stored_hash, bytes) else str(stored_hash).encode("utf-8")

        if not bcrypt.checkpw(request.password.encode("utf-8"), stored_hash_bytes):
            raise HTTPException(status_code=401, detail="Invalid email/phone number or password.")

        decrypted_email = decrypt_pii(row[3]) or (raw_identifier if "@" in raw_identifier else "")
        decrypted_phone = decrypt_pii(row[4]) or ""
        decrypted_address = decrypt_pii(row[5]) or ""

        access_token = create_access_token(str(row[0]), decrypted_email)

        return {
            "success": True,
            "message": "Login successful.",
            "access_token": access_token,
            "token_type": "bearer",
            "user": {
                "customer_id": str(row[0]),
                "first_name": first_name or "",
                "last_name": last_name or "",
                "email": decrypted_email,
                "phone": decrypted_phone,
                "address": decrypted_address,
            },
        }

    except HTTPException:
        raise
    except Exception as e:
        print(f"Login error: {e}")
        raise HTTPException(status_code=500, detail="An error occurred during login.")


class QuoteRequest(BaseModel):
    email: Optional[str] = None
    cap_code: str
    make: str
    model: str
    derivative: str
    term: int
    mileage: int
    initial: int = 12
    Initial: int | None = None
    price: float
    is_business: bool


@app.post("/api/save_quote")
def save_quote(req: QuoteRequest, current_user: dict = Depends(require_current_user)):
    try:
        conn = get_db_connection()
        cursor = conn.cursor()

        user_row = find_customer_by_email(cursor, current_user["email"])
        if not user_row:
            conn.close()
            raise HTTPException(status_code=404, detail="Customer not found.")

        customer_id = user_row[0]
        exact_cap = req.cap_code.strip()
        initial_val = req.Initial if req.Initial is not None else (req.initial or 12)
        price_val = float(req.price)
        business_val = 1 if req.is_business else 0

        cursor.execute(
            """
            INSERT INTO dbo.SavedQuotes (AccountID, CAP_Code, Make, Model, Derivative, Term, Mileage, Initial, MonthlyRental, IsBusiness)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
            """,
            (
                customer_id,
                exact_cap,
                req.make,
                req.model,
                req.derivative,
                int(req.term),
                int(req.mileage),
                int(initial_val),
                price_val,
                business_val,
            ),
        )

        conn.commit()
        conn.close()
        return {"success": True}

    except HTTPException:
        raise
    except Exception as e:
        print(f"Save Quote Error: {e}")
        raise HTTPException(status_code=500, detail=str(e))


class DeleteQuoteRequest(BaseModel):
    email: Optional[str] = None
    quote_id: int


@app.get("/api/get_quotes")
def get_quotes(email: Optional[str] = None, current_user: dict = Depends(require_current_user)):
    try:
        conn = get_db_connection()
        cursor = conn.cursor()

        user_row = find_customer_by_email(cursor, current_user["email"])
        if not user_row:
            conn.close()
            return []

        customer_id = user_row[0]

        cursor.execute(
            """
            DELETE FROM dbo.SavedQuotes
            WHERE AccountID = %s
              AND SavedAt < DATEADD(day, -30, SYSDATETIME())
            """,
            (customer_id,),
        )
        conn.commit()

        cursor.execute(
            """
            SELECT QuoteID, CAP_Code, Make, Model, Derivative, Term, Mileage, Initial, MonthlyRental, IsBusiness, SavedAt
            FROM dbo.SavedQuotes
            WHERE AccountID = %s
            ORDER BY SavedAt DESC
            """,
            (customer_id,),
        )

        rows = cursor.fetchall()
        conn.close()

        return [
            {
                "QuoteID": r[0],
                "CAP_Code": r[1].strip() if r[1] else "",
                "Make": r[2],
                "Model": r[3],
                "Derivative": r[4],
                "Term": r[5],
                "Mileage": r[6],
                "Initial": r[7],
                "MonthlyRental": float(r[8]) if r[8] is not None else 0.0,
                "IsBusiness": bool(r[9]),
                "SavedAt": r[10].isoformat() if r[10] else None,
            }
            for r in rows
        ]
    except Exception as e:
        print(f"Get Quotes Error: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@app.post("/api/delete_quote")
def delete_quote(req: DeleteQuoteRequest, current_user: dict = Depends(require_current_user)):
    try:
        conn = get_db_connection()
        cursor = conn.cursor()

        user_row = find_customer_by_email(cursor, current_user["email"])
        if not user_row:
            conn.close()
            raise HTTPException(status_code=404, detail="Customer not found.")

        customer_id = user_row[0]

        cursor.execute(
            """
            DELETE FROM dbo.SavedQuotes
            WHERE QuoteID = %s AND AccountID = %s
            """,
            (req.quote_id, customer_id),
        )

        conn.commit()
        conn.close()
        return {"success": True}
    except HTTPException:
        raise
    except Exception as e:
        print(f"Delete Quote Error: {e}")
        raise HTTPException(status_code=500, detail=str(e))


class EnquiryRequest(BaseModel):
    is_logged_in: bool = False
    customer_id: Optional[str] = None
    first_name: str = ""
    last_name: str = ""
    email: str
    phone: str = ""
    address: str = ""
    cap_code: str
    vehicle_type: str = "car"
    make: str = ""
    model: str = ""
    derivative: str = ""
    term: int = 48
    mileage: int = 5000
    initial_months: int = 12
    initial_amount: str = ""
    monthly_price: str = ""
    vat_status: str = "inc VAT"
    agreed_terms: bool = True


@app.post("/api/enquire")
def submit_enquiry(req: EnquiryRequest):
    if not req.agreed_terms:
        raise HTTPException(status_code=400, detail="You must agree to the terms and conditions.")

    timestamp_uk = datetime.now(ZoneInfo("Europe/London")).strftime("%d %b %Y at %H:%M:%S %Z")

    customer_number = "Guest (Not signed in)"
    first_name = req.first_name.strip()
    last_name = req.last_name.strip()
    phone = req.phone.strip()
    address = req.address.strip()
    email = req.email.strip()

    conn = None
    try:
        conn = get_db_connection()
        cursor = conn.cursor()

        if req.is_logged_in and email:
            row = find_customer_by_email(cursor, email)
            if row:
                customer_number = str(row[0])
                first_name = row[1] or first_name
                last_name = row[2] or last_name
                decrypted_email = decrypt_pii(row[3])
                decrypted_phone = decrypt_pii(row[4])
                decrypted_address = decrypt_pii(row[5])
                email = decrypted_email or email
                phone = decrypted_phone or phone
                address = decrypted_address or address

        conn.close()
        conn = None

        html = f"""
        <h2>New Vehicle Lease Enquiry</h2>
        <p><strong>Received:</strong> {timestamp_uk}</p>
        <h3>Customer Details</h3>
        <ul>
          <li><strong>Customer Number:</strong> {customer_number}</li>
          <li><strong>Name:</strong> {first_name} {last_name}</li>
          <li><strong>Email:</strong> {email}</li>
          <li><strong>Phone:</strong> {phone}</li>
          <li><strong>Address:</strong> {address}</li>
        </ul>
        <h3>Vehicle &amp; Deal Summary</h3>
        <ul>
          <li><strong>Vehicle:</strong> {req.make} {req.model} — {req.derivative}</li>
          <li><strong>Type / CAP Code:</strong> {req.vehicle_type.upper()} / {req.cap_code}</li>
          <li><strong>Monthly Rental:</strong> {req.monthly_price}/mo ({req.vat_status})</li>
          <li><strong>Initial Rental:</strong> {req.initial_months} months ({req.initial_amount})</li>
          <li><strong>Contract Term:</strong> {req.term} months</li>
          <li><strong>Annual Mileage:</strong> {req.mileage:,} miles/yr</li>
        </ul>
        """

        send_email(
            to=ENQUIRIES_TO,
            subject=f"New Enquiry: {req.make} {req.model} ({req.monthly_price}/mo {req.vat_status})",
            html=html,
            reply_to=email if email else None,
        )
        return {"success": True, "message": "Enquiry received.", "timestamp": timestamp_uk}

    except HTTPException:
        raise
    except Exception as e:
        if conn:
            conn.close()
        print(f"Enquiry error: {e}")
        raise HTTPException(status_code=500, detail="Could not send enquiry. Please try again.")


class ForgotPasswordRequest(BaseModel):
    email: str


@app.post("/api/forgot-password")
def forgot_password(req: ForgotPasswordRequest):
    generic_msg = {"success": True, "message": "If an account exists for that email, a reset link has been sent."}
    email = req.email.strip()
    if not email:
        return generic_msg

    conn = None
    try:
        conn = get_db_connection()
        cursor = conn.cursor()

        row = find_customer_by_email(cursor, email)
        if not row:
            conn.close()
            return generic_msg

        customer_id = row[0]
        recipient_email = decrypt_pii(row[3]) or email
        raw_token = secrets.token_urlsafe(32)
        token_hash = hash_reset_token(raw_token)
        expires_at = datetime.now(timezone.utc).replace(tzinfo=None) + timedelta(minutes=30)

        cursor.execute(
            """
            UPDATE dbo.PasswordResets
            SET Used = 1
            WHERE CAST(AccountID AS VARCHAR(36)) = %s AND Used = 0
            """,
            (customer_id,),
        )

        cursor.execute(
            """
            INSERT INTO dbo.PasswordResets (AccountID, TokenHash, ExpiresAt, Used)
            VALUES (CAST(%s AS UNIQUEIDENTIFIER), %s, %s, 0)
            """,
            (customer_id, token_hash, expires_at),
        )
        conn.commit()
        conn.close()
        conn = None

        base_url = FRONTEND_URL.rstrip("/")
        if not base_url.startswith(("http://", "https://")):
            base_url = f"https://{base_url}"

        reset_link = f"{base_url}/reset-password.html?token={raw_token}"
        html = f"""
        <h2>Reset Your Leasio Password</h2>
        <p>We received a request to reset the password for your Leasio account.</p>
        <p>
          <a href="{reset_link}" style="color: #2563eb; font-weight: 600; text-decoration: underline;">
            Click here to set a new password
          </a>
        </p>
        <br>
        <p>This link expires in 30 minutes. If you did not request a reset, you can safely ignore this email.</p>
        """
        plain_text = (
            "Reset Your Leasio Password\n\n"
            "We received a request to reset the password for your Leasio account.\n\n"
            f"Reset your password: {reset_link}\n\n"
            "This link expires in 30 minutes. If you did not request a reset, you can safely ignore this email."
        )

        send_email(
            to=recipient_email,
            subject="Reset your Leasio password",
            html=html,
            text=plain_text,
        )
        return generic_msg

    except Exception as e:
        if conn:
            conn.close()
        print(f"Forgot password error: {e}")
        raise HTTPException(status_code=500, detail="Could not process password reset request.")


class ResetPasswordRequest(BaseModel):
    token: str
    new_password: str


@app.post("/api/reset-password")
def reset_password(req: ResetPasswordRequest):
    if not req.token or len(req.new_password) < 8:
        raise HTTPException(status_code=400, detail="Invalid token or password must be at least 8 characters.")

    token_hash = hash_reset_token(req.token.strip())
    now_utc = datetime.now(timezone.utc)

    conn = None
    try:
        conn = get_db_connection()
        cursor = conn.cursor()

        cursor.execute(
            """
            SELECT TokenID, CAST(AccountID AS VARCHAR(36)), ExpiresAt, Used
            FROM dbo.PasswordResets
            WHERE TokenHash = %s
            """,
            (token_hash,),
        )
        token_row = cursor.fetchone()

        if not token_row:
            conn.close()
            raise HTTPException(status_code=400, detail="Invalid or expired password reset link.")

        token_id, customer_id, expires_at, used = token_row[0], token_row[1], token_row[2], bool(token_row[3])

        if used:
            conn.close()
            raise HTTPException(status_code=400, detail="This password reset link has already been used.")

        if expires_at.tzinfo is None:
            expires_at = expires_at.replace(tzinfo=timezone.utc)

        if now_utc > expires_at:
            conn.close()
            raise HTTPException(status_code=400, detail="This password reset link has expired.")

        new_hash = bcrypt.hashpw(req.new_password.encode("utf-8"), bcrypt.gensalt()).decode("utf-8")

        cursor.execute(
            """
            UPDATE dbo.Accounts
            SET PasswordHash = %s
            WHERE CAST(AccountID AS VARCHAR(36)) = %s
            """,
            (new_hash, customer_id),
        )

        cursor.execute(
            """
            UPDATE dbo.PasswordResets
            SET Used = 1
            WHERE TokenID = %s
            """,
            (token_id,),
        )

        conn.commit()
        conn.close()
        return {"success": True, "message": "Password updated successfully."}

    except HTTPException:
        raise
    except Exception as e:
        if conn:
            conn.close()
        print(f"Reset password error: {e}")
        raise HTTPException(status_code=500, detail="Could not reset password.")

class UpdateAccountRequest(BaseModel):
    current_email: Optional[str] = None
    email: Optional[str] = None
    phone: Optional[str] = None
    address: Optional[str] = None
    first_name: Optional[str] = None
    last_name: Optional[str] = None
    current_password: Optional[str] = None
    new_password: Optional[str] = None


@app.get("/api/account")
def get_account_details(email: Optional[str] = None, current_user: dict = Depends(require_current_user)):
    conn = None
    try:
        conn = get_db_connection()
        cursor = conn.cursor()

        row = find_customer_by_email(cursor, current_user["email"])
        if not row:
            conn.close()
            raise HTTPException(status_code=404, detail="Customer not found.")

        resolved_email = normalize_email(decrypt_pii(row[3]) or current_user["email"])

        has_saved_order_details = False
        try:
            cursor.execute(
                """
                SELECT TOP 1 d.StreetAddress, d.PostCode, d.EmploymentType, d.AccountNum, d.SortCode
                FROM dbo.Customers c
                INNER JOIN dbo.CustomerDetails d ON c.CustomerID = d.CustomerID
                WHERE LOWER(LTRIM(RTRIM(c.Email))) = %s
                """,
                (resolved_email,),
            )
            d_row = cursor.fetchone()
            if d_row and all(bool(col) for col in d_row):
                has_saved_order_details = True
        except Exception:
            has_saved_order_details = False

        conn.close()
        conn = None

        return {
            "success": True,
            "has_saved_order_details": has_saved_order_details,
            "user": {
                "customer_id": str(row[0]),
                "first_name": row[1] or "",
                "last_name": row[2] or "",
                "email": decrypt_pii(row[3]) or current_user["email"],
                "phone": decrypt_pii(row[4]) or "",
                "address": decrypt_pii(row[5]) or "",
            },
        }
    except HTTPException:
        raise
    except Exception as e:
        if conn:
            conn.close()
        print(f"Get Account Error: {e}")
        raise HTTPException(status_code=500, detail="Could not load account details.")


@app.post("/api/update_account")
def update_account_details(req: UpdateAccountRequest, current_user: dict = Depends(require_current_user)):
    conn = None
    try:
        conn = get_db_connection()
        cursor = conn.cursor()

        user_row = find_customer_by_email(cursor, current_user["email"])
        if not user_row:
            conn.close()
            raise HTTPException(status_code=404, detail="Customer not found.")

        customer_id = str(user_row[0])
        existing_first = user_row[1] or ""
        existing_last = user_row[2] or ""
        existing_email = decrypt_pii(user_row[3])
        existing_phone = decrypt_pii(user_row[4])
        existing_address = decrypt_pii(user_row[5])
        stored_hash = user_row[6]

        # If changing password, verify current_password first
        if req.new_password:
            if len(req.new_password) < 8:
                conn.close()
                raise HTTPException(status_code=400, detail="New password must be at least 8 characters.")
            if not req.current_password:
                conn.close()
                raise HTTPException(status_code=400, detail="Please enter your current password to set a new one.")

            stored_hash_bytes = (
                stored_hash if isinstance(stored_hash, bytes) else str(stored_hash).encode("utf-8")
            )
            if not bcrypt.checkpw(req.current_password.encode("utf-8"), stored_hash_bytes):
                conn.close()
                raise HTTPException(status_code=401, detail="Current password is incorrect.")

        next_first = req.first_name.strip() if req.first_name is not None else existing_first
        next_last = req.last_name.strip() if req.last_name is not None else existing_last
        next_email = req.email.strip() if req.email is not None else existing_email
        next_phone = req.phone.strip() if req.phone is not None else existing_phone
        next_address = req.address.strip() if req.address is not None else existing_address

        if not next_email:
            conn.close()
            raise HTTPException(status_code=400, detail="Email address is required.")

        target_email_norm = normalize_email(next_email)
        target_phone_clean = next_phone.strip()

        # Prevent duplicate email or phone across other accounts
        cursor.execute(
            """
            SELECT CAST(AccountID AS VARCHAR(36)), EmailEncrypted, PhoneEncrypted
            FROM dbo.Accounts
            WHERE CAST(AccountID AS VARCHAR(36)) <> %s
            """,
            (customer_id,),
        )
        for other in cursor.fetchall():
            other_email = normalize_email(decrypt_pii(other[1]))
            other_phone = decrypt_pii(other[2]).strip()
            if target_email_norm and other_email == target_email_norm:
                conn.close()
                raise HTTPException(status_code=400, detail="Another account already uses this email address.")
            if target_phone_clean and other_phone == target_phone_clean:
                conn.close()
                raise HTTPException(status_code=400, detail="Another account already uses this phone number.")

        enc_email = encrypt_pii(next_email)
        enc_phone = encrypt_pii(next_phone)
        enc_address = encrypt_pii(next_address)

        if req.new_password:
            new_hash = bcrypt.hashpw(req.new_password.encode("utf-8"), bcrypt.gensalt()).decode("utf-8")
            cursor.execute(
                """
                UPDATE dbo.Accounts
                SET FirstName = %s,
                    LastName = %s,
                    EmailEncrypted = CONVERT(VARBINARY(MAX), %s),
                    PhoneEncrypted = CONVERT(VARBINARY(MAX), %s),
                    AddressEncrypted = CONVERT(VARBINARY(MAX), %s),
                    PasswordHash = %s
                WHERE CAST(AccountID AS VARCHAR(36)) = %s
                """,
                (next_first, next_last, enc_email, enc_phone, enc_address, new_hash, customer_id),
            )
        else:
            cursor.execute(
                """
                UPDATE dbo.Accounts
                SET FirstName = %s,
                    LastName = %s,
                    EmailEncrypted = CONVERT(VARBINARY(MAX), %s),
                    PhoneEncrypted = CONVERT(VARBINARY(MAX), %s),
                    AddressEncrypted = CONVERT(VARBINARY(MAX), %s)
                WHERE CAST(AccountID AS VARCHAR(36)) = %s
                """,
                (next_first, next_last, enc_email, enc_phone, enc_address, customer_id),
            )

        conn.commit()
        conn.close()
        conn = None

        refreshed_token = create_access_token(customer_id, next_email)

        return {
            "success": True,
            "message": "Account details updated.",
            "access_token": refreshed_token,
            "token_type": "bearer",
            "user": {
                "customer_id": customer_id,
                "first_name": next_first,
                "last_name": next_last,
                "email": next_email,
                "phone": next_phone,
                "address": next_address,
            },
        }

    except HTTPException:
        raise
    except Exception as e:
        if conn:
            conn.close()
        print(f"Update Account Error: {e}")
        raise HTTPException(status_code=500, detail="Could not update account details.")

HUBSPOT_DEAL_PIPELINE_ID = os.getenv("HUBSPOT_DEAL_PIPELINE_ID", "default").strip()
HUBSPOT_DEAL_STAGE_PERSONAL_INFO = (
    os.getenv("HUBSPOT_DEAL_STAGE_PERSONAL_INFO", "appointmentscheduled").strip() or "appointmentscheduled"
)
HUBSPOT_DEAL_STAGE_EMPLOYMENT_INFO = (
    os.getenv("HUBSPOT_DEAL_STAGE_EMPLOYMENT_INFO", "presentationscheduled").strip() or "presentationscheduled"
)
HUBSPOT_DEAL_STAGE_BANK_DETAILS = (
    os.getenv("HUBSPOT_DEAL_STAGE_BANK_DETAILS", "decisionmakerboughtin").strip() or "decisionmakerboughtin"
)
HUBSPOT_DEAL_STAGE_PROCESSING_FEE = (
    os.getenv("HUBSPOT_DEAL_STAGE_PROCESSING_FEE", "6675071212").strip() or "6675071212"
)
HUBSPOT_DEAL_STAGE_PENDING = (
    os.getenv("HUBSPOT_DEAL_STAGE_PENDING", HUBSPOT_DEAL_STAGE_PROCESSING_FEE).strip()
    or HUBSPOT_DEAL_STAGE_PROCESSING_FEE
)
HUBSPOT_DEAL_STAGE_PAID = os.getenv("HUBSPOT_DEAL_STAGE_PAID", "").strip()
INCLUDE_RAW_BANK_IN_HUBSPOT = os.getenv("INCLUDE_RAW_BANK_IN_HUBSPOT", "false").strip().lower() == "true"

# Maps order.html `current_step` to the HubSpot Deal stage just completed:
#   Step 1 submitted (current_step=2) -> Personal Information
#   Step 2 submitted (current_step=3) -> Employment Information
#   Step 3 submitted (current_step=4) -> Bank Details
#   Stripe Checkout clicked           -> Processing Fee (6675071212)
#   Stripe Webhook (paid)             -> Fee Paid (HUBSPOT_DEAL_STAGE_PAID)
STEP_TO_HUBSPOT_STAGE = {
    1: HUBSPOT_DEAL_STAGE_PERSONAL_INFO,
    2: HUBSPOT_DEAL_STAGE_PERSONAL_INFO,
    3: HUBSPOT_DEAL_STAGE_EMPLOYMENT_INFO,
    4: HUBSPOT_DEAL_STAGE_BANK_DETAILS,
}


def update_hubspot_deal_stage(order_number: str, dealstage_id: str) -> bool:
    """Finds an existing HubSpot deal by order_number and updates its dealstage."""
    if not HUBSPOT_ACCESS_TOKEN or not order_number or not dealstage_id:
        return False

    deal_id = _find_hubspot_deal_id(order_number.strip())
    if not deal_id:
        print(f"HubSpot dealstage update skipped: no deal found for {order_number}")
        return False

    resp = requests.patch(
        f"https://api.hubapi.com/crm/v3/objects/deals/{deal_id}",
        headers={**_hs_headers(), "Content-Type": "application/json"},
        json={"properties": {"dealstage": dealstage_id}},
        timeout=15,
    )
    if not resp.ok:
        print(f"HubSpot dealstage update failed ({resp.status_code}): {resp.text}")
        return False
    return True


def upsert_hubspot_contact(email_norm: str, properties: dict) -> str | None:
    """Creates or updates a HubSpot Contact by email and returns the Contact ID."""
    if not HUBSPOT_ACCESS_TOKEN or not email_norm:
        return None

    clean_props = {
        k: str(v).strip()
        for k, v in properties.items()
        if v is not None and str(v).strip() != ""
    }
    clean_props["email"] = email_norm

    headers = {**_hs_headers(), "Content-Type": "application/json"}
    contact_id = _find_hubspot_contact_id(email_norm)

    if contact_id:
        resp = requests.patch(
            f"https://api.hubapi.com/crm/v3/objects/contacts/{contact_id}",
            headers=headers,
            json={"properties": clean_props},
            timeout=15,
        )
        if not resp.ok:
            print(f"HubSpot contact update failed ({resp.status_code}): {resp.text}")
        return contact_id

    resp = requests.post(
        "https://api.hubapi.com/crm/v3/objects/contacts",
        headers=headers,
        json={"properties": clean_props},
        timeout=15,
    )
    if resp.ok:
        return str((resp.json() or {}).get("id") or "")
    print(f"HubSpot contact create failed ({resp.status_code}): {resp.text}")
    return None


def upsert_hubspot_deal(order_number: str, deal_properties: dict, contact_id: str | None = None) -> str | None:
    """Creates a Deal associated with the Contact (associationTypeId=3) or updates the existing Deal."""
    if not HUBSPOT_ACCESS_TOKEN or not order_number:
        return None

    order_prop = HUBSPOT_DEAL_ORDER_PROPERTY or "order_number"
    clean_props = {
        k: str(v).strip()
        for k, v in deal_properties.items()
        if v is not None and str(v).strip() != ""
    }
    clean_props[order_prop] = order_number.strip()

    headers = {**_hs_headers(), "Content-Type": "application/json"}
    existing_deal_id = _find_hubspot_deal_id(order_number)

    if existing_deal_id:
        resp = requests.patch(
            f"https://api.hubapi.com/crm/v3/objects/deals/{existing_deal_id}",
            headers=headers,
            json={"properties": clean_props},
            timeout=15,
        )
        if not resp.ok:
            print(f"HubSpot deal update failed ({resp.status_code}): {resp.text}")
        return existing_deal_id

    body: dict = {"properties": clean_props}
    if contact_id:
        # HUBSPOT_DEFINED associationTypeId 3 = Deal -> Contact
        body["associations"] = [
            {
                "to": {"id": str(contact_id)},
                "types": [{"associationCategory": "HUBSPOT_DEFINED", "associationTypeId": 3}],
            }
        ]

    resp = requests.post(
        "https://api.hubapi.com/crm/v3/objects/deals",
        headers=headers,
        json=body,
        timeout=15,
    )
    if resp.ok:
        return str((resp.json() or {}).get("id") or "")
    print(f"HubSpot deal create failed ({resp.status_code}): {resp.text}")
    return None


def attach_hubspot_order_note(contact_id: str | None, deal_id: str | None, html_body: str) -> None:
    """Attaches a structured finance-handoff Note to the HubSpot Contact and Deal."""
    if not HUBSPOT_ACCESS_TOKEN or (not contact_id and not deal_id):
        return

    associations = []
    if contact_id:
        associations.append({
            "to": {"id": str(contact_id)},
            "types": [{"associationCategory": "HUBSPOT_DEFINED", "associationTypeId": 202}],
        })
    if deal_id:
        associations.append({
            "to": {"id": str(deal_id)},
            "types": [{"associationCategory": "HUBSPOT_DEFINED", "associationTypeId": 214}],
        })

    resp = requests.post(
        "https://api.hubapi.com/crm/v3/objects/notes",
        headers={**_hs_headers(), "Content-Type": "application/json"},
        json={
            "properties": {
                "hs_timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "hs_note_body": html_body,
            },
            "associations": associations,
        },
        timeout=15,
    )
    if not resp.ok:
        print(f"HubSpot order note failed ({resp.status_code}): {resp.text}")


def sync_order_to_hubspot(payload: dict) -> dict:
    """Syncs Contact + Deal (+ Finance Handoff Note when paid) to HubSpot CRM v3."""
    if not HUBSPOT_ACCESS_TOKEN:
        return {"synced": False, "reason": "HUBSPOT_ACCESS_TOKEN not configured"}

    email_norm = normalize_email(payload.get("email", ""))
    order_number = (payload.get("order_number") or "").strip()
    payment_status = (payload.get("payment_status") or "pending_payment").strip().lower()
    if not email_norm or not order_number:
        return {"synced": False, "reason": "Missing email or order_number"}

    # Pull full decrypted customer profile from Azure SQL (covers both new & returning Quick Orders)
    finance_data = None
    conn = None
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        finance_data = build_finance_provider_payload(cursor, email_norm, order_number)
    except Exception as db_err:
        print(f"HubSpot sync profile lookup warning for {order_number}: {db_err}")
    finally:
        if conn:
            conn.close()

    # 1. Build Contact properties (matches your existing HubSpot property names from forward_step_to_hubspot)
    contact_props = {
        "firstname": payload.get("first_name", ""),
        "lastname": payload.get("last_name", ""),
        "order_number": order_number,
        "cap_code": payload.get("cap_code", ""),
        "vehicle_name": payload.get("vehicle_name", ""),
        "customer_type": payload.get("customer_type", "Personal"),
        "term": payload.get("term", ""),
        "mileage": payload.get("mileage", ""),
        "initial": payload.get("initial_months", ""),
        "monthly": payload.get("monthly_price_gbp", ""),
    }

    if finance_data:
        app_info = finance_data["applicant"]
        addr_info = finance_data["address"]
        emp_info = finance_data["employment"]
        bank_info = finance_data["bank_and_billing"]

        contact_props.update({
            "title": app_info.get("title"),
            "firstname": app_info.get("first_name") or contact_props["firstname"],
            "lastname": app_info.get("last_name") or contact_props["lastname"],
            "phone": app_info.get("phone"),
            "dob": app_info.get("date_of_birth"),
            "house_namenumber": addr_info.get("house_name"),
            "address": addr_info.get("street"),
            "city": addr_info.get("city"),
            "state": addr_info.get("county"),
            "post_code": addr_info.get("postcode"),
            "years_at_address": addr_info.get("years_at_address"),
            "months_at_address": addr_info.get("months_at_address"),
            "employment_contract": emp_info.get("type"),
            "employment_role": emp_info.get("role"),
            "employment_sub_role": emp_info.get("sub_role"),
            "university_degree": emp_info.get("degree"),
            "graduation_date": emp_info.get("graduation_year"),
            "annual_income": emp_info.get("annual_income_gbp"),
        })

        prev_lines = []
        for idx, pa in enumerate(addr_info.get("previous_addresses") or [], start=1):
            parts = [pa.get("house_name"), pa.get("street"), pa.get("city"), pa.get("county"), pa.get("postcode")]
            line = ", ".join(p for p in parts if p)
            if line:
                prev_lines.append(f"{idx}. {line} ({pa.get('years_at_address', 0)}y {pa.get('months_at_address', 0)}m)")
        if prev_lines:
            contact_props["previous_addresses"] = "\n".join(prev_lines)

        if INCLUDE_RAW_BANK_IN_HUBSPOT:
            contact_props.update({
                "account_holder_name": bank_info.get("account_name"),
                "account_number": bank_info.get("account_number"),
                "sort_code": bank_info.get("sort_code"),
            })

    contact_id = upsert_hubspot_contact(email_norm, contact_props)

    # 2. Upsert Deal associated with the Contact
    is_paid = payment_status == "paid"
    if is_paid:
        stage_id = HUBSPOT_DEAL_STAGE_PAID
    elif payload.get("dealstage"):
        stage_id = str(payload["dealstage"]).strip()
    elif payload.get("use_saved_details"):
        stage_id = HUBSPOT_DEAL_STAGE_PROCESSING_FEE
    else:
        step_val = int(payload.get("current_step") or 2)
        stage_id = STEP_TO_HUBSPOT_STAGE.get(step_val, HUBSPOT_DEAL_STAGE_PERSONAL_INFO)
    vehicle_name = payload.get("vehicle_name") or "Selected Vehicle"

    deal_props = {
        "dealname": f"{order_number} — {vehicle_name}",
        "pipeline": HUBSPOT_DEAL_PIPELINE_ID or "default",
        "amount": payload.get("charged_fee_gbp") if is_paid else payload.get("total_initial_gbp", 350.0),
        "cap_code": payload.get("cap_code", ""),
        "vehicle_name": vehicle_name,
        "vehicle_type": payload.get("vehicle_type", "car"),
        "customer_type": payload.get("customer_type", "Personal"),
        "term": payload.get("term", ""),
        "mileage": payload.get("mileage", ""),
        "initial_months": payload.get("initial_months", ""),
        "monthly": payload.get("monthly_price_gbp", ""),
        "payment_status": payment_status,
    }
    if stage_id:
        deal_props["dealstage"] = stage_id

    deal_id = upsert_hubspot_deal(order_number, deal_props, contact_id=contact_id)

    # 3. On payment, attach a clean Finance Handoff Summary Note & mark dbo.Orders.HubSpotSynced = 1
    if is_paid and deal_id:
        bank_summary = "Stored encrypted in Azure SQL"
        if finance_data:
            b = finance_data["bank_and_billing"]
            b_match = lookup_uk_bank_from_sort_code(b.get("sort_code", ""))
            b_name = b_match["name"] if b_match else "UK Bank"
            b_last3 = mask_last3(b.get("account_number", ""))
            b_init = mask_initials(b.get("account_name", ""))
            bank_summary = f"{b_name} {b_last3} ({b_init}) — full bank details stored encrypted in Azure SQL"

        note_html = (
            f"<strong>Order Paid (£350 Fee Received) — Ready for Finance Submission</strong><br>"
            f"Order: {order_number}<br>"
            f"Vehicle: {vehicle_name} (CAP: {payload.get('cap_code', '')})<br>"
            f"Terms: {payload.get('term', '')}m | {payload.get('mileage', '')} mi/yr | "
            f"{payload.get('initial_months', '')}m initial | £{payload.get('monthly_price_gbp', '')}/mo ({payload.get('vat_status', '')})<br>"
            f"Bank: {bank_summary}"
        )
        attach_hubspot_order_note(contact_id, deal_id, note_html)

        sync_conn = None
        try:
            sync_conn = get_db_connection()
            sync_cur = sync_conn.cursor()
            sync_cur.execute(
                "UPDATE dbo.Orders SET HubSpotSynced = 1 WHERE OrderNumber = %s",
                (order_number,),
            )
            sync_conn.commit()
        except Exception as flag_err:
            print(f"Could not set HubSpotSynced=1 for {order_number}: {flag_err}")
        finally:
            if sync_conn:
                sync_conn.close()

    return {"synced": bool(contact_id or deal_id), "contact_id": contact_id, "deal_id": deal_id}


class OrderCreateRequest(BaseModel):
    cap_code: str
    vehicle_name: str
    vehicle_type: str = "car"
    customer_type: str = "Personal"
    term: int | None = None
    mileage: int | None = None
    initial_months: int = 1
    monthly_price_gbp: float
    total_initial_gbp: float
    vat_status: str = "inc VAT"
    colour: str | None = "Standard"
    maintenance: str | None = "Not included"
    extras: str | None = "None selected"
    first_name: str = ""
    last_name: str = ""
    email: str = ""
    phone: str = ""
    address: str = ""
    current_step: int = 2
    verification_token: Optional[str] = None
    use_saved_details: bool = False
    updated_years_at_add: Optional[int] = None
    updated_months_at_add: Optional[int] = None


stripe.api_key = os.getenv("STRIPE_SECRET_KEY")


class CheckoutRequest(BaseModel):
    order_number: str = ""
    cap_code: str
    vehicle_name: str
    email: str = ""
    amount_gbp: float = 350.0
    customer_type: str = "Personal"
    term: int | None = None
    mileage: int | None = None
    initial_months: int | None = None
    monthly_price_gbp: float | None = None


@app.post("/api/create-checkout-session")
def create_checkout_session(data: CheckoutRequest):
    if not stripe.api_key:
        raise HTTPException(status_code=500, detail="STRIPE_SECRET_KEY is not configured")

    FIXED_FEE_GBP = 350.00
    monthly_rate = data.monthly_price_gbp
    quoted_initial_rental = None
    resolved_order_number = (data.order_number or "").strip()

    conn = None
    try:
        conn = get_db_connection()
        cursor = conn.cursor()

        # If order_number wasn't passed by the client, look up the most recent order for this email & CAP code
        if not resolved_order_number and data.email:
            target_email = normalize_email(data.email)
            cursor.execute(
                """
                SELECT TOP 1 OrderNumber, EmailEncrypted
                FROM dbo.Orders
                WHERE OrderNumber LIKE 'ORD-%'
                  AND (%s = '' OR CAP_Code = %s)
                ORDER BY OrderID DESC
                """,
                ((data.cap_code or "").strip(), (data.cap_code or "").strip()),
            )
            for o_row in cursor.fetchall():
                if o_row[0] and normalize_email(decrypt_pii(o_row[1])) == target_email:
                    resolved_order_number = o_row[0].strip()
                    break

        if data.cap_code and data.term and data.mileage and data.initial_months:
            cursor.execute(
                "SELECT dbo.RentalWithFees(%s, %s, %s, %s)",
                (data.cap_code.strip(), int(data.term), int(data.mileage), int(data.initial_months)),
            )
            row = cursor.fetchone()
            if row and row[0] is not None:
                monthly_inc_vat = float(row[0])
                is_business = data.customer_type.strip().lower() == "business"
                monthly_rate = round((monthly_inc_vat / 1.2) if is_business else monthly_inc_vat, 2)
                quoted_initial_rental = round(monthly_rate * int(data.initial_months), 2)

        conn.close()
        conn = None
    except Exception as exc:
        if conn:
            conn.close()
        print(f"Checkout DB lookup warning: {exc}")

    try:
        session = stripe.checkout.Session.create(
            mode="payment",
            customer_email=data.email or None,
            line_items=[
                {
                    "price_data": {
                        "currency": "gbp",
                        "product_data": {
                            "name": f"Order Fee (£350) — {data.vehicle_name}",
                            "description": (
                                f"CAP: {data.cap_code} | {data.customer_type}"
                                + (f" | {data.initial_months}m initial" if data.initial_months else "")
                                + (f" | {data.term}m term" if data.term else "")
                                + (f" | {data.mileage:,} mi/yr" if data.mileage else "")
                            ),
                        },
                        "unit_amount": int(round(FIXED_FEE_GBP * 100)),
                    },
                    "quantity": 1,
                }
            ],
            metadata={
                "order_number": resolved_order_number,
                "cap_code": data.cap_code,
                "vehicle_name": data.vehicle_name,
                "customer_type": data.customer_type,
                "term": str(data.term or ""),
                "mileage": str(data.mileage or ""),
                "initial_months": str(data.initial_months or ""),
                "monthly_price_gbp": str(monthly_rate if monthly_rate is not None else ""),
                "quoted_initial_rental_gbp": str(quoted_initial_rental if quoted_initial_rental is not None else ""),
            },
            success_url="https://leasio.co.uk/order?payment=success",
            cancel_url="https://leasio.co.uk/order?payment=cancelled",
        )

        # Save StripeSessionId onto the order if we have a real ORD-... order number
        if resolved_order_number and getattr(session, "id", None):
            s_conn = None
            try:
                s_conn = get_db_connection()
                s_cur = s_conn.cursor()
                s_cur.execute(
                    "UPDATE dbo.Orders SET StripeSessionId = %s, LastActivityAt = SYSDATETIME() WHERE OrderNumber = %s",
                    (session.id, resolved_order_number),
                )
                s_conn.commit()
            except Exception as s_exc:
                print(f"Could not save StripeSessionId for {resolved_order_number}: {s_exc}")
            finally:
                if s_conn:
                    s_conn.close()

        if resolved_order_number:
            try:
                update_hubspot_deal_stage(resolved_order_number, HUBSPOT_DEAL_STAGE_PROCESSING_FEE)
            except Exception as hs_exc:
                print(f"HubSpot Processing Fee stage update warning ({resolved_order_number}): {hs_exc}")

        return {"checkout_url": session.url}
    except Exception as exc:
        raise HTTPException(status_code=500, detail=str(exc))

@app.post("/api/stripe-webhook")
async def stripe_webhook(request: Request):
    webhook_secret = os.getenv("STRIPE_WEBHOOK_SECRET", "").strip()
    payload = await request.body()
    sig_header = request.headers.get("stripe-signature", "")

    if not webhook_secret:
        raise HTTPException(status_code=500, detail="STRIPE_WEBHOOK_SECRET is not configured")

    try:
        event = stripe.Webhook.construct_event(payload, sig_header, webhook_secret)
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Invalid webhook signature: {exc}")

    if event["type"] == "checkout.session.completed":
        raw_session = event["data"]["object"]
        session = raw_session.to_dict() if hasattr(raw_session, "to_dict") else dict(raw_session)
        metadata = session.get("metadata") or {}
        order_number = (metadata.get("order_number") or "").strip()
        session_id = session.get("id", "")
        customer_details = session.get("customer_details") or {}
        customer_email = (
            customer_details.get("email")
            or session.get("customer_email")
            or metadata.get("email")
            or ""
        ).strip()

        conn = None
        try:
            conn = get_db_connection()
            cursor = conn.cursor()

            if order_number:
                cursor.execute(
                    """
                    UPDATE dbo.Orders
                    SET PaymentStatus = 'paid',
                        StripeSessionId = %s,
                        PaidAt = SYSDATETIME()
                    WHERE OrderNumber = %s
                    """,
                    (session_id, order_number),
                )
            elif session_id:
                cursor.execute(
                    """
                    SELECT TOP 1 OrderNumber
                    FROM dbo.Orders
                    WHERE StripeSessionId = %s
                    ORDER BY OrderID DESC
                    """,
                    (session_id,),
                )
                matched_order = cursor.fetchone()
                if matched_order and matched_order[0]:
                    order_number = matched_order[0].strip()
                cursor.execute(
                    """
                    UPDATE dbo.Orders
                    SET PaymentStatus = 'paid',
                        PaidAt = SYSDATETIME()
                    WHERE StripeSessionId = %s
                    """,
                    (session_id,),
                )

            conn.commit()
            conn.close()
            conn = None

            if not order_number:
                print(f"Stripe webhook warning: missing order_number for session {session_id}; skipping HubSpot deal creation.")
            elif customer_email:
                quoted_initial_raw = metadata.get("quoted_initial_rental_gbp")
                monthly_raw = metadata.get("monthly_price_gbp")
                sync_order_to_hubspot({
                    "order_number": order_number,
                    "cap_code": metadata.get("cap_code", ""),
                    "vehicle_name": metadata.get("vehicle_name", ""),
                    "customer_type": metadata.get("customer_type", "Personal"),
                    "term": metadata.get("term") or "",
                    "mileage": metadata.get("mileage") or "",
                    "initial_months": metadata.get("initial_months") or "",
                    "monthly_price_gbp": float(monthly_raw) if monthly_raw else 0.0,
                    "quoted_initial_rental_gbp": float(quoted_initial_raw) if quoted_initial_raw else 0.0,
                    "charged_fee_gbp": round((session.get("amount_total") or 0) / 100, 2),
                    "total_initial_gbp": float(quoted_initial_raw) if quoted_initial_raw else round((session.get("amount_total") or 0) / 100, 2),
                    "vat_status": "+VAT" if (metadata.get("customer_type", "").lower() == "business") else "inc VAT",
                    "email": customer_email,
                    "payment_status": "paid",
                })
        except Exception as exc:
            if conn:
                conn.close()
            print(f"Stripe webhook DB/HubSpot error: {exc}")
            raise HTTPException(status_code=500, detail="Webhook processing error")

    return {"received": True}

def generate_order_number() -> str:
    # Generates a random 9-digit number (000000000 to 999999999)
    return f"ORD-{secrets.randbelow(1_000_000_000):09d}"

class OrderStepUpdateRequest(BaseModel):
    order_number: str
    email: str
    current_step: int


@app.post("/api/update_order_step")
def update_order_step(req: OrderStepUpdateRequest):
    order_num = (req.order_number or "").strip()
    target_email = normalize_email(req.email)
    next_step = max(2, min(4, int(req.current_step or 2)))

    if not order_num:
        raise HTTPException(status_code=400, detail="order_number is required.")

    conn = None
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute(
            """
            SELECT OrderID, EmailEncrypted, CurrentStep
            FROM dbo.Orders
            WHERE OrderNumber = %s
            """,
            (order_num,),
        )
        row = cursor.fetchone()
        if not row:
            conn.close()
            raise HTTPException(status_code=404, detail="Order not found.")

        if target_email and normalize_email(decrypt_pii(row[1])) != target_email:
            conn.close()
            raise HTTPException(status_code=403, detail="Email does not match this order.")

        existing_step = int(row[2]) if row[2] is not None else 2
        final_step = max(existing_step, next_step)

        cursor.execute(
            """
            UPDATE dbo.Orders
            SET CurrentStep = %s,
                LastActivityAt = SYSDATETIME()
            WHERE OrderID = %s
            """,
            (final_step, row[0]),
        )
        conn.commit()
        conn.close()
        conn = None

        next_stage = STEP_TO_HUBSPOT_STAGE.get(final_step)
        if next_stage:
            try:
                update_hubspot_deal_stage(order_num, next_stage)
            except Exception as hs_err:
                print(f"HubSpot step stage update warning ({order_num}, step {final_step}): {hs_err}")

        return {"success": True, "order_number": order_num, "current_step": final_step}
    except HTTPException:
        raise
    except Exception as e:
        if conn:
            conn.close()
        print(f"Update Order Step Error: {e}")
        raise HTTPException(status_code=500, detail=str(e))

@app.get("/api/get_orders")
def get_orders(email: Optional[str] = None, current_user: dict = Depends(require_current_user)):
    target_email = current_user["email"]
    if not target_email:
        return []

    conn = None
    try:
        conn = get_db_connection()
        cursor = conn.cursor()

        cursor.execute(
            """
            SELECT
                OrderID,
                OrderNumber,
                CAP_Code,
                VehicleName,
                VehicleType,
                CustomerType,
                LeaseTerm,
                AnnualMileage,
                InitialMonths,
                MonthlyPriceGBP,
                TotalInitialGBP,
                VatStatus,
                Colour,
                Maintenance,
                Extras,
                FirstName,
                LastName,
                EmailEncrypted,
                PaymentStatus,
                PaidAt,
                CurrentStep
            FROM dbo.Orders
            ORDER BY OrderID DESC
            """
        )

        rows = cursor.fetchall()
        conn.close()
        conn = None

        orders = []
        for r in rows:
            row_email = normalize_email(decrypt_pii(r[17]))
            if row_email != target_email:
                continue

            payment_status = (r[18] or "pending_payment").strip().lower()
            # 0/6 when placed and unpaid, 1/6 when £350 processing fee is paid.
            # Stages 2..6 will be connected later when details are sent to the finance provider.
            progress_step = 1 if payment_status == "paid" else 0

            orders.append({
                "OrderID": r[0],
                "OrderNumber": (r[1] or "").strip(),
                "CAP_Code": (r[2] or "").strip(),
                "VehicleName": r[3] or "Selected Vehicle",
                "VehicleType": (r[4] or "car").strip(),
                "CustomerType": (r[5] or "Personal").strip(),
                "LeaseTerm": r[6],
                "AnnualMileage": r[7],
                "InitialMonths": r[8],
                "MonthlyPriceGBP": float(r[9]) if r[9] is not None else 0.0,
                "TotalInitialGBP": float(r[10]) if r[10] is not None else 0.0,
                "VatStatus": (r[11] or "inc VAT").strip(),
                "Colour": r[12] or "Standard",
                "Maintenance": r[13] or "Not included",
                "Extras": r[14] or "None selected",
                "FirstName": r[15] or "",
                "LastName": r[16] or "",
                "PaymentStatus": payment_status,
                "PaidAt": r[19].isoformat() if r[19] else None,
                "CurrentStep": int(r[20]) if r[20] is not None else 4,
                "ProgressStep": progress_step,
                "TotalSteps": 6,
            })

        return orders
    except Exception as e:
        if conn:
            conn.close()
        print(f"Get Orders Error: {e}")
        raise HTTPException(status_code=500, detail=str(e))

MAX_DOC_BYTES = 10 * 1024 * 1024  # 10 MB limit
ALLOWED_DOC_TYPES = {
    "application/pdf",
    "image/jpeg",
    "image/png",
    "image/webp",
}


def ensure_payment_receipt_for_order(
    cursor,
    email_norm: str,
    order_number: str,
    vehicle_name: str,
    paid_at_str: str,
    customer_id=None,
):
    """Creates a downloadable £350 processing fee receipt record once if not already present."""
    cursor.execute(
        """
        SELECT COUNT(1)
        FROM dbo.CustomerDocuments
        WHERE CustomerEmail = %s AND OrderNumber = %s AND Category = 'receipt'
        """,
        (email_norm, order_number),
    )
    existing_count = cursor.fetchone()[0]
    if existing_count and existing_count > 0:
        return

    if not customer_id:
        cursor.execute(
            "SELECT TOP 1 CAST(CustomerID AS VARCHAR(36)) FROM dbo.Customers WHERE LOWER(LTRIM(RTRIM(Email))) = %s",
            (email_norm,),
        )
        cust_row = cursor.fetchone()
        if cust_row:
            customer_id = cust_row[0]

    if not customer_id:
        return

    receipt_text = (
        "LEASIO — ORDER PROCESSING FEE RECEIPT\n"
        "====================================\n"
        f"Order Reference : {order_number}\n"
        f"Customer Email  : {email_norm}\n"
        f"Vehicle         : {vehicle_name}\n"
        f"Description     : Order Processing Fee\n"
        f"Amount Paid     : GBP 350.00\n"
        f"Payment Status  : PAID\n"
        f"Paid Timestamp  : {paid_at_str or 'Recorded'}\n"
    ).encode("utf-8")

    cursor.execute(
        """
        INSERT INTO dbo.CustomerDocuments (
            CustomerID, CustomerEmail, OrderNumber, Category, DocumentType, FileName, ContentType, FileData
        )
        VALUES (%s, %s, %s, 'receipt', 'Payment Receipt (£350)', %s, 'text/plain; charset=utf-8', %s)
        """,
        (
            customer_id,
            email_norm,
            order_number,
            f"Leasio-Receipt-{order_number}.txt",
            pymssql.Binary(receipt_text),
        ),
    )


@app.post("/api/upload_document")
async def upload_document(
    email: str = Form(""),
    doc_type: str = Form("Finance Proof"),
    order_number: str = Form(""),
    file: UploadFile = File(...),
    current_user: dict = Depends(require_current_user),
):
    email_norm = current_user["email"]
    if not email_norm:
        raise HTTPException(status_code=400, detail="Customer email is required.")

    content_type = (file.content_type or "application/octet-stream").lower()
    if content_type not in ALLOWED_DOC_TYPES:
        raise HTTPException(status_code=400, detail="Unsupported file type. Please upload PDF, JPG, PNG, or WEBP.")

    raw_bytes = await file.read()
    if not raw_bytes:
        raise HTTPException(status_code=400, detail="Uploaded file is empty.")
    if len(raw_bytes) > MAX_DOC_BYTES:
        raise HTTPException(status_code=400, detail="File exceeds the 10 MB size limit.")

    safe_name = re.sub(r"[^A-Za-z0-9._-]", "_", (file.filename or "document").strip())[:240] or "document"
    clean_order = (order_number or "").strip()[:25] or None
    clean_type = (doc_type or "Finance Proof").strip()[:100]

    conn = None
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute(
            """
            INSERT INTO dbo.CustomerDocuments (
                CustomerEmail, OrderNumber, Category, DocumentType, FileName, ContentType, FileData
            )
            OUTPUT INSERTED.DocumentID, INSERTED.UploadedAt
            VALUES (%s, %s, 'finance_proof', %s, %s, %s, %s)
            """,
            (
                email_norm,
                clean_order,
                clean_type,
                safe_name,
                content_type,
                pymssql.Binary(raw_bytes),
            ),
        )
        inserted = cursor.fetchone()
        conn.commit()
        conn.close()
        hubspot_result = {"synced": False}
        try:
            hubspot_result = sync_document_to_hubspot(
                email_norm=email_norm,
                order_number=clean_order,
                doc_type=clean_type,
                file_name=safe_name,
                content_type=content_type,
                file_bytes=raw_bytes,
            )
        except Exception as hs_exc:
            print(f"HubSpot Document Sync Error: {hs_exc}")

        return {
            "success": True,
            "document_id": inserted[0] if inserted else None,
            "file_name": safe_name,
            "uploaded_at": inserted[1].isoformat() if inserted and inserted[1] else None,
            "hubspot": hubspot_result,
        }
        
    except Exception as e:
        if conn:
            conn.close()
        print(f"Upload Document Error: {e}")
        raise HTTPException(status_code=500, detail=f"Could not upload document: {str(e)}")


@app.get("/api/get_documents")
def get_documents(email: Optional[str] = None, current_user: dict = Depends(require_current_user)):
    email_norm = current_user["email"]
    if not email_norm:
        return []

    conn = None
    try:
        conn = get_db_connection()
        cursor = conn.cursor()

        cursor.execute(
            "SELECT TOP 1 CAST(CustomerID AS VARCHAR(36)) FROM dbo.Customers WHERE LOWER(LTRIM(RTRIM(Email))) = %s",
            (email_norm,),
        )
        cust_row = cursor.fetchone()
        customer_id = cust_row[0] if cust_row else None

        # Auto-generate a receipt row for any paid order belonging to this customer
        cursor.execute(
            """
            SELECT OrderNumber, VehicleName, EmailEncrypted, PaidAt
            FROM dbo.Orders
            WHERE LOWER(LTRIM(RTRIM(PaymentStatus))) = 'paid'
            """
        )
        paid_rows = cursor.fetchall()
        for pr in paid_rows:
            if normalize_email(decrypt_pii(pr[2])) == email_norm and pr[0]:
                paid_str = pr[3].isoformat() if pr[3] else ""
                ensure_payment_receipt_for_order(
                    cursor,
                    email_norm,
                    pr[0].strip(),
                    pr[1] or "Lease Vehicle",
                    paid_str,
                    customer_id=customer_id,
                )
        conn.commit()

        cursor.execute(
            """
            SELECT
                DocumentID,
                OrderNumber,
                Category,
                DocumentType,
                FileName,
                ContentType,
                DATALENGTH(FileData) AS FileSizeBytes,
                UploadedAt
            FROM dbo.CustomerDocuments
            WHERE CustomerEmail = %s
            ORDER BY UploadedAt DESC, DocumentID DESC
            """,
            (email_norm,),
        )

        rows = cursor.fetchall()
        conn.close()
        conn = None

        return [
            {
                "DocumentID": r[0],
                "OrderNumber": (r[1] or "").strip(),
                "Category": (r[2] or "finance_proof").strip(),
                "DocumentType": r[3] or "Document",
                "FileName": r[4] or "document",
                "ContentType": r[5] or "application/octet-stream",
                "FileSizeBytes": int(r[6] or 0),
                "UploadedAt": r[7].isoformat() if r[7] else None,
            }
            for r in rows
        ]
    except Exception as e:
        if conn:
            conn.close()
        print(f"Get Documents Error: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/api/download_document/{doc_id}")
def download_document(doc_id: int, email: Optional[str] = None, current_user: dict = Depends(require_current_user)):
    email_norm = current_user["email"]
    if not email_norm:
        raise HTTPException(status_code=400, detail="Email is required.")

    conn = None
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute(
            """
            SELECT FileName, ContentType, FileData
            FROM dbo.CustomerDocuments
            WHERE DocumentID = %s AND CustomerEmail = %s
            """,
            (int(doc_id), email_norm),
        )
        row = cursor.fetchone()
        conn.close()
        conn = None

        if not row:
            raise HTTPException(status_code=404, detail="Document not found.")

        file_name = row[0] or "document"
        content_type = row[1] or "application/octet-stream"
        file_bytes = bytes(row[2]) if row[2] is not None else b""

        return Response(
            content=file_bytes,
            media_type=content_type,
            headers={"Content-Disposition": f'attachment; filename="{file_name}"'},
        )
    except HTTPException:
        raise
    except Exception as e:
        if conn:
            conn.close()
        print(f"Download Document Error: {e}")
        raise HTTPException(status_code=500, detail=str(e))

class DeleteDocumentRequest(BaseModel):
    email: Optional[str] = None
    document_id: int


@app.get("/api/admin/documents")
def admin_list_documents(
    email: str = Query(""),
    order_number: str = Query(""),
    _: None = Depends(require_admin),
):
    email_filter = normalize_email(email)
    order_filter = (order_number or "").strip()

    conn = None
    try:
        conn = get_db_connection()
        cursor = conn.cursor()

        query = """
            SELECT
                DocumentID,
                CustomerEmail,
                OrderNumber,
                Category,
                DocumentType,
                FileName,
                ContentType,
                DATALENGTH(FileData) AS FileSizeBytes,
                UploadedAt
            FROM dbo.CustomerDocuments
            WHERE 1 = 1
        """
        params = []

        if email_filter:
            query += " AND LOWER(LTRIM(RTRIM(CustomerEmail))) = %s"
            params.append(email_filter)

        if order_filter:
            query += " AND LTRIM(RTRIM(OrderNumber)) = %s"
            params.append(order_filter)

        query += " ORDER BY UploadedAt DESC, DocumentID DESC"

        cursor.execute(query, tuple(params))
        rows = cursor.fetchall()
        conn.close()
        conn = None

        return [
            {
                "DocumentID": r[0],
                "CustomerEmail": (r[1] or "").strip(),
                "OrderNumber": (r[2] or "").strip(),
                "Category": (r[3] or "").strip(),
                "DocumentType": r[4] or "Document",
                "FileName": r[5] or "document",
                "ContentType": r[6] or "application/octet-stream",
                "FileSizeBytes": int(r[7] or 0),
                "UploadedAt": r[8].isoformat() if r[8] else None,
            }
            for r in rows
        ]
    except Exception as e:
        if conn:
            conn.close()
        print(f"Admin List Documents Error: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/api/admin/download_document/{doc_id}")
def admin_download_document(
    doc_id: int,
    inline: bool = Query(False),
    _: None = Depends(require_admin),
):
    conn = None
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute(
            """
            SELECT FileName, ContentType, FileData
            FROM dbo.CustomerDocuments
            WHERE DocumentID = %s
            """,
            (int(doc_id),),
        )
        row = cursor.fetchone()
        conn.close()
        conn = None

        if not row:
            raise HTTPException(status_code=404, detail="Document not found.")

        file_name = row[0] or "document"
        content_type = row[1] or "application/octet-stream"
        file_bytes = bytes(row[2]) if row[2] is not None else b""
        disposition = "inline" if inline else "attachment"

        return Response(
            content=file_bytes,
            media_type=content_type,
            headers={"Content-Disposition": f'{disposition}; filename="{file_name}"'},
        )
    except HTTPException:
        raise
    except Exception as e:
        if conn:
            conn.close()
        print(f"Admin Download Document Error: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@app.post("/api/delete_document")
def delete_document(req: DeleteDocumentRequest, current_user: dict = Depends(require_current_user)):
    email_norm = current_user["email"]
    if not email_norm or not req.document_id:
        raise HTTPException(status_code=400, detail="Email and document_id are required.")

    conn = None
    try:
        conn = get_db_connection()
        cursor = conn.cursor()

        cursor.execute(
            """
            SELECT Category
            FROM dbo.CustomerDocuments
            WHERE DocumentID = %s AND CustomerEmail = %s
            """,
            (int(req.document_id), email_norm),
        )
        row = cursor.fetchone()
        if not row:
            conn.close()
            raise HTTPException(status_code=404, detail="Document not found.")

        category = (row[0] or "").strip().lower()
        if category in {"receipt", "invoice"}:
            conn.close()
            raise HTTPException(status_code=400, detail="Payment receipts and invoices cannot be removed.")

        cursor.execute(
            """
            DELETE FROM dbo.CustomerDocuments
            WHERE DocumentID = %s AND CustomerEmail = %s
            """,
            (int(req.document_id), email_norm),
        )
        conn.commit()
        conn.close()
        conn = None

        return {"success": True, "deleted_id": int(req.document_id)}
    except HTTPException:
        raise
    except Exception as e:
        if conn:
            conn.close()
        print(f"Delete Document Error: {e}")
        raise HTTPException(status_code=500, detail=str(e))

HUBSPOT_ACCESS_TOKEN = os.getenv("HUBSPOT_ACCESS_TOKEN", "").strip()
HUBSPOT_DEAL_ORDER_PROPERTY = os.getenv("HUBSPOT_DEAL_ORDER_PROPERTY", "order_number").strip() or "order_number"


def _hs_headers() -> dict:
    return {
        "Authorization": f"Bearer {HUBSPOT_ACCESS_TOKEN}",
    }


def _find_hubspot_contact_id(email_norm: str) -> str | None:
    if not HUBSPOT_ACCESS_TOKEN or not email_norm:
        return None
    resp = requests.post(
        "https://api.hubapi.com/crm/v3/objects/contacts/search",
        headers={**_hs_headers(), "Content-Type": "application/json"},
        json={
            "filterGroups": [
                {
                    "filters": [
                        {
                            "propertyName": "email",
                            "operator": "EQ",
                            "value": email_norm,
                        }
                    ]
                }
            ],
            "limit": 1,
        },
        timeout=15,
    )
    if not resp.ok:
        print(f"HubSpot contact lookup failed ({resp.status_code}): {resp.text}")
        return None
    results = (resp.json() or {}).get("results") or []
    return str(results[0]["id"]) if results else None


def _find_hubspot_deal_id(order_number: str) -> str | None:
    if not HUBSPOT_ACCESS_TOKEN or not order_number or not HUBSPOT_DEAL_ORDER_PROPERTY:
        return None
    resp = requests.post(
        "https://api.hubapi.com/crm/v3/objects/deals/search",
        headers={**_hs_headers(), "Content-Type": "application/json"},
        json={
            "filterGroups": [
                {
                    "filters": [
                        {
                            "propertyName": HUBSPOT_DEAL_ORDER_PROPERTY,
                            "operator": "EQ",
                            "value": order_number.strip(),
                        }
                    ]
                }
            ],
            "limit": 1,
        },
        timeout=15,
    )
    if not resp.ok:
        return None
    results = (resp.json() or {}).get("results") or []
    return str(results[0]["id"]) if results else None


def sync_document_to_hubspot(
    *,
    email_norm: str,
    order_number: str | None,
    doc_type: str,
    file_name: str,
    content_type: str,
    file_bytes: bytes,
) -> dict:
    """Uploads a customer document to HubSpot Files and attaches a Note to the Contact (and Deal if matched)."""
    if not HUBSPOT_ACCESS_TOKEN:
        return {"synced": False, "reason": "HUBSPOT_ACCESS_TOKEN not configured"}

    # 1. Upload file to HubSpot Files tool (PRIVATE so PII/KYC docs aren't publicly indexed)
    options = {
        "access": "PRIVATE",
        "overwrite": False,
        "duplicateValidationStrategy": "NONE",
        "duplicateValidationScope": "ENTIRE_PORTAL",
    }
    upload_resp = requests.post(
        "https://api.hubapi.com/files/v3/files",
        headers=_hs_headers(),
        files={"file": (file_name, file_bytes, content_type)},
        data={
            "options": json.dumps(options),
            "folderPath": "leasio-finance-proofs",
        },
        timeout=30,
    )
    if not upload_resp.ok:
        raise RuntimeError(f"HubSpot file upload failed ({upload_resp.status_code}): {upload_resp.text}")

    file_data = upload_resp.json() or {}
    hs_file_id = str(file_data.get("id") or "")
    hs_file_url = file_data.get("url") or ""

    # 2. Create a Note on HubSpot so finance/sales staff immediately see the upload on the customer timeline
    note_lines = [
        f"Customer Document Uploaded: {doc_type}",
        f"File Name: {file_name}",
        f"Customer Email: {email_norm}",
    ]
    if order_number:
        note_lines.append(f"Related Order: {order_number}")
    if hs_file_url:
        note_lines.append(f"HubSpot File URL: {hs_file_url}")
    if hs_file_id:
        note_lines.append(f"HubSpot File ID: {hs_file_id}")

    associations = []
    contact_id = _find_hubspot_contact_id(email_norm)
    if contact_id:
        # HubSpot default association type 202 = Note to Contact
        associations.append({
            "to": {"id": contact_id},
            "types": [{"associationCategory": "HUBSPOT_DEFINED", "associationTypeId": 202}],
        })

    deal_id = _find_hubspot_deal_id(order_number or "")
    if deal_id:
        # HubSpot default association type 214 = Note to Deal
        associations.append({
            "to": {"id": deal_id},
            "types": [{"associationCategory": "HUBSPOT_DEFINED", "associationTypeId": 214}],
        })

    note_payload = {
        "properties": {
            "hs_timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "hs_note_body": "<br>".join(note_lines),
        }
    }
    if associations:
        note_payload["associations"] = associations

    note_resp = requests.post(
        "https://api.hubapi.com/crm/v3/objects/notes",
        headers={**_hs_headers(), "Content-Type": "application/json"},
        json=note_payload,
        timeout=15,
    )
    if not note_resp.ok:
        raise RuntimeError(f"HubSpot note creation failed ({note_resp.status_code}): {note_resp.text}")

    note_id = str((note_resp.json() or {}).get("id") or "")
    return {
        "synced": True,
        "hubspot_file_id": hs_file_id,
        "hubspot_note_id": note_id,
        "contact_associated": bool(contact_id),
        "deal_associated": bool(deal_id),
    }

HUBSPOT_PORTAL_ID = "149894181"
HUBSPOT_STEP_FORM_IDS = {
    1: "dd69ffa0-23f8-49a5-bfb2-031c6ccde66b",  # Order Form
    2: "75ea36ba-96ea-4da0-bac9-e1dd0729c6a6",  # Employment Details
    3: "795366a9-031c-4f8e-b6d1-84bcacaef91b",  # Payment / Bank Details
}
HUBSPOT_MARKETING_SUBSCRIPTION_ID = 4322019656

class PreviousAddressItem(BaseModel):
    house_name: Optional[str] = None
    street_address: Optional[str] = None
    city: Optional[str] = None
    county: Optional[str] = None
    post_code: Optional[str] = None
    years_at_add: Optional[int] = 0
    months_at_add: Optional[int] = 0

class CustomerStepSyncRequest(BaseModel):
    step: int = 1
    email: str
    customer_id: Optional[str] = None
    verification_token: Optional[str] = None
    page_uri: Optional[str] = "https://leasio.co.uk/order"

    # Optional quote metadata (attached on Step 1)
    cap_code: Optional[str] = None
    vehicle_name: Optional[str] = None
    customer_type: Optional[str] = None
    term: Optional[str] = None
    mileage: Optional[str] = None
    initial: Optional[str] = None
    monthly: Optional[str] = None
    order_number: Optional[str] = None

    # dbo.Customers (Step 1)
    title: Optional[str] = None
    first_name: Optional[str] = None
    last_name: Optional[str] = None
    phone: Optional[str] = None
    marketing: Optional[bool] = None
    consent_processing: Optional[bool] = True

    # dbo.CustomerDetails (Step 1: Personal & Address)
    date_of_birth: Optional[str] = None
    house_name: Optional[str] = None
    street_address: Optional[str] = None
    city: Optional[str] = None
    county: Optional[str] = None
    post_code: Optional[str] = None
    years_at_add: Optional[int] = None
    months_at_add: Optional[int] = None
    previous_addresses: Optional[list[PreviousAddressItem]] = None

    # dbo.CustomerDetails (Step 2: Employment & Income)
    employment_type: Optional[str] = None
    emp_role: Optional[str] = None
    emp_sub_role: Optional[str] = None
    degree: Optional[str] = None
    graduation_date: Optional[int] = None
    annual_income: Optional[int] = None

    # dbo.CustomerDetails (Step 3: Bank & Billing)
    account_name: Optional[str] = None
    account_num: Optional[str] = None
    sort_code: Optional[str] = None
    billing_house_name: Optional[str] = None
    billing_street_address: Optional[str] = None
    billing_city: Optional[str] = None
    billing_county: Optional[str] = None
    billing_post_code: Optional[str] = None

def _format_previous_addresses_for_hubspot(items: Optional[list[PreviousAddressItem]]) -> Optional[str]:
    if not items:
        return None
    lines = []
    for idx, addr in enumerate(items, start=1):
        parts = [
            _clean_str(addr.house_name, 50),
            _clean_str(addr.street_address, 100),
            _clean_str(addr.city, 50),
            _clean_str(addr.county, 50),
            _clean_str(addr.post_code, 12),
        ]
        line = ", ".join(p for p in parts if p)
        yrs = _clean_int(addr.years_at_add, 0, 99) or 0
        mos = _clean_int(addr.months_at_add, 0, 11) or 0
        if line:
            lines.append(f"{idx}. {line} ({yrs}y {mos}m)")
    return "\n".join(lines) if lines else None

def forward_step_to_hubspot(req: CustomerStepSyncRequest, email_norm: str) -> dict:
    """Forwards a completed order step to HubSpot EU1 Forms API v3."""
    form_id = HUBSPOT_STEP_FORM_IDS.get(req.step)
    if not form_id:
        return {"synced": False, "reason": f"Unknown step {req.step}"}

    def add_field(fields_list: list, hs_name: str, value):
        if value is not None and str(value).strip() != "":
            fields_list.append({"name": hs_name, "value": str(value).strip()})

    fields = [{"name": "email", "value": email_norm}]

    if req.step == 1:
        add_field(fields, "title", req.title)
        add_field(fields, "firstname", req.first_name)
        add_field(fields, "lastname", req.last_name)
        add_field(fields, "phone", req.phone)
        add_field(fields, "dob", _clean_date(req.date_of_birth))
        add_field(fields, "house_namenumber", req.house_name)
        add_field(fields, "address", req.street_address)
        add_field(fields, "city", req.city)
        add_field(fields, "state", req.county)
        add_field(fields, "post_code", req.post_code)
        add_field(fields, "years_at_address", req.years_at_add)
        add_field(fields, "months_at_address", req.months_at_add)
        add_field(fields, "previous_addresses", _format_previous_addresses_for_hubspot(req.previous_addresses))
        # Hidden quote fields
        add_field(fields, "cap_code", req.cap_code)
        add_field(fields, "vehicle_name", req.vehicle_name)
        add_field(fields, "customer_type", req.customer_type)
        add_field(fields, "term", req.term)
        add_field(fields, "mileage", req.mileage)
        add_field(fields, "initial", req.initial)
        add_field(fields, "monthly", req.monthly)
        add_field(fields, "order_number", req.order_number)

    elif req.step == 2:
        add_field(fields, "employment_contract", req.employment_type)
        add_field(fields, "employment_role", req.emp_role)
        add_field(fields, "employment_sub_role", req.emp_sub_role)
        add_field(fields, "university_degree", req.degree)
        add_field(fields, "graduation_date", req.graduation_date)
        add_field(fields, "annual_income", req.annual_income)

    elif req.step == 3:
        add_field(fields, "account_holder_name", req.account_name)
        add_field(fields, "account_number", re.sub(r"\D", "", req.account_num) if req.account_num else None)
        add_field(fields, "sort_code", req.sort_code)
        add_field(fields, "house_namenumber", req.billing_house_name)
        add_field(fields, "address", req.billing_street_address)
        add_field(fields, "city", req.billing_city)
        add_field(fields, "uk_county", req.billing_county)
        add_field(fields, "post_code", req.billing_post_code)

    payload = {
        "fields": fields,
        "context": {
            "pageUri": req.page_uri or "https://leasio.co.uk/order",
            "pageName": f"Order Vehicle - Step {req.step}",
        },
    }

    if req.step == 1:
        payload["legalConsentOptions"] = {
            "consent": {
                "consentToProcess": bool(req.consent_processing),
                "text": "I agree to allow Leasio to store and process my personal data.",
                "communications": [
                    {
                        "value": bool(req.marketing),
                        "subscriptionTypeId": HUBSPOT_MARKETING_SUBSCRIPTION_ID,
                        "text": "I agree to receive marketing communications from Leasio.",
                    }
                ],
            }
        }

    url = f"https://api-eu1.hsforms.com/submissions/v3/integration/submit/{HUBSPOT_PORTAL_ID}/{form_id}"
    resp = requests.post(url, json=payload, timeout=15)
    if not resp.ok:
        print(f"HubSpot Forms API error (step {req.step}, {resp.status_code}): {resp.text}")
        return {"synced": False, "status_code": resp.status_code, "error": resp.text}

    return {"synced": True}


def _clean_str(val: Optional[str], max_len: int) -> Optional[str]:
    if val is None:
        return None
    s = str(val).strip()
    return s[:max_len] if s else None


def _clean_int(val, min_val: int, max_val: int) -> Optional[int]:
    if val is None or str(val).strip() == "":
        return None
    digits = re.sub(r"[^0-9-]", "", str(val))
    if not digits or digits == "-":
        return None
    num = int(digits)
    return max(min_val, min(max_val, num))


def _clean_date(val: Optional[str]) -> Optional[str]:
    if not val or not str(val).strip():
        return None
    s = str(val).strip()
    for fmt in ("%Y-%m-%d", "%d/%m/%Y", "%m/%d/%Y", "%d-%m-%Y"):
        try:
            return datetime.strptime(s, fmt).strftime("%Y-%m-%d")
        except ValueError:
            continue
    return None


@app.post("/api/sync_customer_order_step")
def sync_customer_order_step(
    req: CustomerStepSyncRequest,
    authorization: Optional[str] = Header(None),
):
    email_norm = normalize_email(req.email)
    if not email_norm:
        raise HTTPException(status_code=400, detail="Email is required.")

    conn = None
    try:
        conn = get_db_connection()
        cursor = conn.cursor()

        # 1. Look up existing customer by CustomerID or Email
        customer_id = None
        if req.customer_id:
            cursor.execute(
                "SELECT CAST(CustomerID AS VARCHAR(36)) FROM dbo.Customers WHERE CAST(CustomerID AS VARCHAR(36)) = %s",
                (req.customer_id.strip(),),
            )
            row = cursor.fetchone()
            if row:
                customer_id = row[0]

        if not customer_id:
            cursor.execute(
                "SELECT CAST(CustomerID AS VARCHAR(36)) FROM dbo.Customers WHERE LOWER(LTRIM(RTRIM(Email))) = %s",
                (email_norm,),
            )
            row = cursor.fetchone()
            if row:
                customer_id = row[0]

        # Prevent unauthenticated overwrites of existing customer records
        if customer_id:
            email_hash = hash_value(email_norm)
            is_verified = verify_verification_token(req.verification_token, customer_id, email_hash)
            if not is_verified and authorization and authorization.lower().startswith("bearer "):
                try:
                    jwt_user = verify_access_token(authorization.split(" ", 1)[1].strip())
                    if jwt_user.get("email") == email_norm:
                        is_verified = True
                except HTTPException:
                    pass
            if not is_verified:
                conn.close()
                raise HTTPException(
                    status_code=403,
                    detail="Email verification is required before updating existing customer details.",
                )

        title = _clean_str(req.title, 10)
        first_name = _clean_str(req.first_name, 100)
        last_name = _clean_str(req.last_name, 100)
        phone_clean = _clean_str(req.phone, 25)
        enc_phone = encrypt_optional_pii(phone_clean)
        marketing_bit = (1 if req.marketing else 0) if req.marketing is not None else None

        # 2. Insert or update dbo.Customers
        if not customer_id:
            customer_id = str(uuid.uuid4())
            cursor.execute(
                """
                INSERT INTO dbo.Customers (CustomerID, Title, FirstName, LastName, Email, Phone, Marketing)
                VALUES (
                    CAST(%s AS UNIQUEIDENTIFIER),
                    %s, %s, %s, %s,
                    CONVERT(VARBINARY(MAX), %s),
                    %s
                )
                """,
                (customer_id, title, first_name, last_name, email_norm, enc_phone, marketing_bit or 0),
            )
        else:
            cust_updates = []
            cust_params = []
            for col, val, is_bin in (
                ("Title", title, False),
                ("FirstName", first_name, False),
                ("LastName", last_name, False),
                ("Phone", enc_phone, True),
                ("Marketing", marketing_bit, False),
            ):
                if val is not None:
                    cust_updates.append(f"{col} = CONVERT(VARBINARY(MAX), %s)" if is_bin else f"{col} = %s")
                    cust_params.append(val)

            if cust_updates:
                cust_params.append(customer_id)
                cursor.execute(
                    f"UPDATE dbo.Customers SET {', '.join(cust_updates)} WHERE CAST(CustomerID AS VARCHAR(36)) = %s",
                    tuple(cust_params),
                )


        # 3. Ensure a dbo.CustomerDetails row exists for this CustomerID
        cursor.execute(
            "SELECT 1 FROM dbo.CustomerDetails WHERE CAST(CustomerID AS VARCHAR(36)) = %s",
            (customer_id,),
        )
        if not cursor.fetchone():
            cursor.execute(
                "INSERT INTO dbo.CustomerDetails (CustomerID) VALUES (CAST(%s AS UNIQUEIDENTIFIER))",
                (customer_id,),
            )

        # 4. Update only the dbo.CustomerDetails columns supplied in this step
        # Normalize sensitive fields before encrypting
        dob_clean = _clean_date(req.date_of_birth)
        income_clean = _clean_int(req.annual_income, 0, 2_000_000_000)
        acct_num_clean = _clean_str(re.sub(r"\D", "", req.account_num), 20) if req.account_num else None
        sort_code_clean = _clean_str(re.sub(r"\D", "", req.sort_code), 10) if req.sort_code else None

        detail_fields = [
            ("DateOfBirth", encrypt_optional_pii(dob_clean), True),
            ("HouseName", encrypt_optional_pii(_clean_str(req.house_name, 50)), True),
            ("StreetAddress", encrypt_optional_pii(_clean_str(req.street_address, 100)), True),
            ("City", encrypt_optional_pii(_clean_str(req.city, 50)), True),
            ("County", encrypt_optional_pii(_clean_str(req.county, 50)), True),
            ("PostCode", encrypt_optional_pii(_clean_str(req.post_code, 12)), True),
            ("YearsAtAdd", _clean_int(req.years_at_add, 0, 255), False),
            ("MonthsAtAdd", _clean_int(req.months_at_add, 0, 255), False),
            ("EmploymentType", _clean_str(req.employment_type, 50), False),
            ("EmpRole", _clean_str(req.emp_role, 50), False),
            ("EmpSubRole", _clean_str(req.emp_sub_role, 100), False),
            ("Degree", _clean_str(req.degree, 100), False),
            ("GraduationDate", _clean_int(req.graduation_date, 1900, 2100), False),
            ("AnnualIncome", encrypt_optional_pii(str(income_clean)) if income_clean is not None else None, True),
            ("AccountName", encrypt_optional_pii(_clean_str(req.account_name, 100)), True),
            ("AccountNum", encrypt_optional_pii(acct_num_clean), True),
            ("SortCode", encrypt_optional_pii(sort_code_clean), True),
            ("BillingHouseName", encrypt_optional_pii(_clean_str(req.billing_house_name, 50)), True),
            ("BillingStreetAddress", encrypt_optional_pii(_clean_str(req.billing_street_address, 100)), True),
            ("BillingCity", encrypt_optional_pii(_clean_str(req.billing_city, 50)), True),
            ("BillingCounty", encrypt_optional_pii(_clean_str(req.billing_county, 50)), True),
            ("BillingPostCode", encrypt_optional_pii(_clean_str(req.billing_post_code, 12)), True),
        ]

        detail_updates = []
        detail_params = []
        for col, val, is_bin in detail_fields:
            if val is not None:
                detail_updates.append(f"{col} = CONVERT(VARBINARY(MAX), %s)" if is_bin else f"{col} = %s")
                detail_params.append(val)


        if detail_updates:
            detail_updates.append("UpdatedAt = SYSDATETIME()")
            detail_params.append(customer_id)
            cursor.execute(
                f"UPDATE dbo.CustomerDetails SET {', '.join(detail_updates)} WHERE CAST(CustomerID AS VARCHAR(36)) = %s",
                tuple(detail_params),
            )

                # 5. Replace previous addresses when Step 1 is submitted
        if req.step == 1:
            cursor.execute(
                "DELETE FROM dbo.CustomerPreviousAddresses WHERE CAST(CustomerID AS VARCHAR(36)) = %s",
                (customer_id,),
            )
            for idx, addr in enumerate(req.previous_addresses or [], start=1):
                house_enc = encrypt_optional_pii(_clean_str(addr.house_name, 50))
                street_enc = encrypt_optional_pii(_clean_str(addr.street_address, 100))
                city_enc = encrypt_optional_pii(_clean_str(addr.city, 50))
                county_enc = encrypt_optional_pii(_clean_str(addr.county, 50))
                postcode_enc = encrypt_optional_pii(_clean_str(addr.post_code, 12))
                yrs_val = _clean_int(addr.years_at_add, 0, 99) or 0
                mos_val = _clean_int(addr.months_at_add, 0, 11) or 0

                if not any((house_enc, street_enc, city_enc, postcode_enc)):
                    continue

                cursor.execute(
                    """
                    INSERT INTO dbo.CustomerPreviousAddresses (
                        CustomerID, SequenceOrder,
                        HouseName, StreetAddress, City, County, PostCode,
                        YearsAtAdd, MonthsAtAdd
                    )
                    VALUES (
                        CAST(%s AS UNIQUEIDENTIFIER), %s,
                        CONVERT(VARBINARY(MAX), %s),
                        CONVERT(VARBINARY(MAX), %s),
                        CONVERT(VARBINARY(MAX), %s),
                        CONVERT(VARBINARY(MAX), %s),
                        CONVERT(VARBINARY(MAX), %s),
                        %s, %s
                    )
                    """,
                    (
                        customer_id,
                        idx,
                        house_enc,
                        street_enc,
                        city_enc,
                        county_enc,
                        postcode_enc,
                        yrs_val,
                        mos_val,
                    ),
                )

        conn.commit()
        conn.close()
        conn = None

        hubspot_result = {"synced": False}
        try:
            hubspot_result = forward_step_to_hubspot(req, email_norm)
        except Exception as hs_err:
            print(f"HubSpot forward exception (step {req.step}): {hs_err}")

        return {"success": True, "customer_id": customer_id, "hubspot": hubspot_result}

    except HTTPException:
        raise
    except Exception as e:
        if conn:
            try:
                conn.rollback()
            except Exception:
                pass
            conn.close()
        print(f"Sync Customer Order Step Error: {e}")
        raise HTTPException(status_code=500, detail=f"Could not sync customer step: {str(e)}")

HASH_SECRET = (os.getenv("EMAIL_HASH_SECRET", "").strip() or JWT_SECRET or "change-me").encode("utf-8")


def hash_value(value: str) -> str:
    normalised = (value or "").strip().lower().encode("utf-8")
    return hmac.new(HASH_SECRET, normalised, hashlib.sha256).hexdigest()


def issue_otp(cursor, email_hash: str) -> str:
    """Invalidate prior unused codes for this email and create a fresh 6-digit OTP."""
    code = f"{secrets.randbelow(1_000_000):06d}"
    code_hash = hash_value(code)
    expires_at = datetime.now(timezone.utc).replace(tzinfo=None) + timedelta(minutes=10)

    cursor.execute(
        "UPDATE dbo.EmailVerificationCodes SET Used = 1 WHERE EmailHash = %s AND Used = 0",
        (email_hash,),
    )
    cursor.execute(
        """
        INSERT INTO dbo.EmailVerificationCodes (EmailHash, CodeHash, ExpiresAt)
        VALUES (%s, %s, %s)
        """,
        (email_hash, code_hash, expires_at),
    )
    return code


def send_otp_email(to_email: str, code: str) -> None:
    """Sends the 6-digit OTP via Resend, falling back to console logging in local dev."""
    html = f"""
    <h2>Your Leasio Verification Code</h2>
    <p>Please enter the 6-digit code below to confirm your returning customer details:</p>
    <p style="font-size: 28px; font-weight: 800; letter-spacing: 6px; color: #00859b; margin: 16px 0;">
      {code}
    </p>
    <p>This code expires in 10 minutes. If you did not start an order with Leasio, you can safely ignore this email.</p>
    """
    plain = (
        f"Your Leasio verification code is: {code}\n\n"
        "This code expires in 10 minutes. If you did not start an order with Leasio, you can safely ignore this email."
    )
    if EMAIL_API_KEY:
        send_email(
            to=to_email,
            subject=f"{code} is your Leasio verification code",
            html=html,
            text=plain,
        )
    else:
        print(f"[Leasio OTP] Verification code for {to_email}: {code}")


def create_verification_token(customer_id: str, email_hash: str, ttl_seconds: int = 900) -> str:
    """Create a 15-minute HMAC-signed token bound to UUID customer_id and email_hash."""
    cid = str(customer_id).strip().lower()
    expires_ts = int(time.time()) + ttl_seconds
    payload = f"{cid}.{email_hash}.{expires_ts}"
    sig = hmac.new(HASH_SECRET, payload.encode("utf-8"), hashlib.sha256).hexdigest()
    return f"{cid}.{expires_ts}.{sig}"


def verify_verification_token(token: Optional[str], customer_id: str, email_hash: str) -> bool:
    if not token:
        return False
    parts = token.strip().split(".")
    if len(parts) != 3:
        return False
    tok_cid, tok_exp, tok_sig = parts
    try:
        if tok_cid.lower() != str(customer_id).strip().lower() or int(time.time()) > int(tok_exp):
            return False
    except ValueError:
        return False
    expected_payload = f"{tok_cid.lower()}.{email_hash}.{tok_exp}"
    expected_sig = hmac.new(HASH_SECRET, expected_payload.encode("utf-8"), hashlib.sha256).hexdigest()
    return hmac.compare_digest(tok_sig, expected_sig)


UK_EXACT_SORT_CODES = {
    "040003": {"name": "Monzo", "domain": "monzo.com"},
    "040004": {"name": "Monzo", "domain": "monzo.com"},
    "040005": {"name": "Monzo", "domain": "monzo.com"},
    "040075": {"name": "Revolut", "domain": "revolut.com"},
    "042909": {"name": "Revolut", "domain": "revolut.com"},
    "040026": {"name": "Kroo", "domain": "kroo.com"},
    "040060": {"name": "Chase UK", "domain": "chase.co.uk"},
    "608407": {"name": "Chase UK", "domain": "chase.co.uk"},
    "608371": {"name": "Starling Bank", "domain": "starlingbank.com"},
    "230580": {"name": "Metro Bank", "domain": "metrobankonline.co.uk"},
    "231470": {"name": "Wise", "domain": "wise.com"},
    "404784": {"name": "first direct", "domain": "firstdirect.com"},
    "405178": {"name": "M&S Bank", "domain": "bank.marksandspencer.com"},
    "165810": {"name": "Triodos Bank", "domain": "triodos.co.uk"},
    "089299": {"name": "Co-op Bank", "domain": "co-operativebank.co.uk"},
    "089286": {"name": "Smile", "domain": "smile.co.uk"},
    "040016": {"name": "Atom Bank", "domain": "atombank.co.uk"},
}

UK_SORT_CODE_PREFIXES = [
    ({"01", "50", "51", "52", "53", "54", "55", "56", "57", "58", "59", "60", "61", "62", "63", "64", "65", "66"}, "NatWest", "natwest.com"),
    ({"05", "82"}, "Virgin Money", "uk.virginmoney.com"),
    ({"07"}, "Nationwide", "nationwide.co.uk"),
    ({"08"}, "Co-op Bank", "co-operativebank.co.uk"),
    ({"09", "70", "72"}, "Santander", "santander.co.uk"),
    ({"10", "30", "31", "32", "33", "34", "35", "36", "37", "38", "39"}, "Lloyds Bank", "lloydsbank.com"),
    ({"11"}, "Halifax", "halifax.co.uk"),
    ({"12", "80", "81"}, "Bank of Scotland", "bankofscotland.co.uk"),
    ({"15", "16", "17", "83"}, "RBS", "rbs.co.uk"),
    ({"18"}, "Coutts", "coutts.com"),
    ({"20", "21", "22", "23", "24", "25", "26", "27", "28", "29"}, "Barclays", "barclays.co.uk"),
    ({"40", "41", "42", "43", "44", "45", "46", "47", "48", "49"}, "HSBC", "hsbc.co.uk"),
    ({"77", "87"}, "TSB", "tsb.co.uk"),
    ({"90"}, "Bank of Ireland", "bankofirelanduk.com"),
    ({"93"}, "AIB", "aibni.co.uk"),
    ({"95"}, "Danske Bank", "danskebank.co.uk"),
    ({"98"}, "Ulster Bank", "ulsterbank.co.uk"),
]


def lookup_uk_bank_from_sort_code(raw_sort_code: str) -> Optional[dict]:
    digits = re.sub(r"\D", "", raw_sort_code or "")[:6]
    if len(digits) < 2:
        return None
    if len(digits) == 6 and digits in UK_EXACT_SORT_CODES:
        return UK_EXACT_SORT_CODES[digits]
    p2 = digits[:2]
    for prefixes, bank_name, domain in UK_SORT_CODE_PREFIXES:
        if p2 in prefixes:
            return {"name": bank_name, "domain": domain}
    return None


@app.get("/api/sort_code_lookup")
def sort_code_lookup(sort_code: str = Query("")):
    bank = lookup_uk_bank_from_sort_code(sort_code)
    if not bank:
        return {"found": False, "bank_name": "", "domain": ""}
    return {"found": True, "bank_name": bank["name"], "domain": bank["domain"]}


def mask_address(raw_address: str) -> str:
    """Return a short, readable preview (e.g. town & postcode) without exposing full PII."""
    parts = [p.strip() for p in (raw_address or "").split(",") if p.strip()]
    if len(parts) >= 2:
        return f"..., {', '.join(parts[-2:])}"
    return parts[0] if parts else "Saved address on file"


def mask_initials(raw_text: str) -> str:
    """Converts a full name into masked initials like 'A... A...'."""
    words = [w.strip() for w in re.split(r"\s+", (raw_text or "").strip()) if w.strip()]
    if not words:
        return ""
    return " ".join(f"{w[0].upper()}..." for w in words)


def mask_name(first_name: str, last_name: str, title: str = "") -> str:
    initials = mask_initials(f"{first_name or ''} {last_name or ''}")
    if not initials:
        return "Saved customer"
    t = (title or "").strip()
    return f"{t} {initials}" if t else initials


def mask_phone(raw_phone: str) -> str:
    digits = re.sub(r"\D", "", raw_phone or "")
    if len(digits) < 3:
        return "Saved phone on file"
    return f"•••• •••{digits[-3:]}"


def mask_last3(raw_val: str) -> str:
    digits = re.sub(r"\D", "", raw_val or "")
    if len(digits) < 3:
        return ""
    return f"•••••{digits[-3:]}"


def mask_dob(raw_dob: str) -> str:
    s = (raw_dob or "").strip()
    if not s:
        return ""
    year_match = re.search(r"\b(19|20)\d{2}\b", s)
    if year_match:
        return f"••/••/{year_match.group(0)}"
    return "On file"


def mask_income(raw_income: str) -> str:
    digits = re.sub(r"\D", "", str(raw_income or ""))
    if not digits:
        return ""
    val = int(digits)
    if val >= 10000:
        return f"£{str(val)[:-3]},••• / yr"
    if val >= 1000:
        return f"£{str(val)[0]},••• / yr"
    return "On file"


def format_duration_text(years: int, months: int) -> str:
    y = max(0, int(years or 0))
    m = max(0, int(months or 0))
    parts = []
    if y > 0:
        parts.append(f"{y} yr" if y == 1 else f"{y} yrs")
    if m > 0 or not parts:
        parts.append(f"{m} mo" if m == 1 else f"{m} mos")
    return " ".join(parts)


def compute_adjusted_address_duration(saved_years, saved_months, reference_dt) -> dict:
    """Adds whole calendar months elapsed since reference_dt to a returning customer's current address duration."""
    base_y = max(0, int(saved_years or 0))
    base_m = max(0, min(11, int(saved_months or 0)))
    base_total = base_y * 12 + base_m

    elapsed = 0
    if isinstance(reference_dt, datetime):
        ref = reference_dt.replace(tzinfo=None) if reference_dt.tzinfo else reference_dt
        now_dt = datetime.now(timezone.utc).replace(tzinfo=None)
        if now_dt > ref:
            raw_months = (now_dt.year - ref.year) * 12 + (now_dt.month - ref.month)
            if now_dt.day < ref.day:
                raw_months -= 1
            elapsed = max(0, raw_months)

    adj_total = base_total + elapsed
    adj_y = adj_total // 12
    adj_m = adj_total % 12
    return {
        "saved_years": base_y,
        "saved_months": base_m,
        "saved_total_months": base_total,
        "elapsed_months": elapsed,
        "adjusted_years": adj_y,
        "adjusted_months": adj_m,
        "adjusted_total_months": adj_total,
        "saved_label": format_duration_text(base_y, base_m),
        "adjusted_label": format_duration_text(adj_y, adj_m),
    }


def get_customer_reference_dt(cursor, customer_id: str, updated_at):
    """Uses CustomerDetails.UpdatedAt, falling back to the customer's most recent order timestamp."""
    if isinstance(updated_at, datetime):
        return updated_at
    try:
        cursor.execute(
            """
            SELECT TOP 1 CreatedAt
            FROM dbo.Orders
            WHERE CAST(CustomerID AS VARCHAR(36)) = %s
            ORDER BY CreatedAt DESC
            """,
            (customer_id,),
        )
        o_row = cursor.fetchone()
        if o_row and isinstance(o_row[0], datetime):
            return o_row[0]
    except Exception:
        pass
    return None


class SendCodeRequest(BaseModel):
    email: str


class VerifyCodeRequest(BaseModel):
    email: str
    verification_code: str


@app.post("/api/orders/send-code")
def send_order_verification_code(req: SendCodeRequest):
    conn = None
    try:
        email = normalize_email(req.email)
        if not email or "@" not in email:
            raise HTTPException(status_code=400, detail="Please enter a valid email address.")
        email_hash = hash_value(email)

        conn = get_db_connection()
        cursor = conn.cursor()

        # Basic rate-limit: max 5 OTP requests per email per 15 minutes
        cursor.execute(
            """
            SELECT COUNT(1)
            FROM dbo.EmailVerificationCodes
            WHERE EmailHash = %s
              AND CreatedAt >= DATEADD(minute, -15, SYSDATETIME())
            """,
            (email_hash,),
        )
        recent_count = cursor.fetchone()[0] or 0
        if recent_count >= 5:
            conn.close()
            raise HTTPException(
                status_code=429,
                detail="Too many verification codes requested. Please wait 15 minutes and try again.",
            )

        cursor.execute(
            "SELECT TOP 1 CAST(CustomerID AS VARCHAR(36)) FROM dbo.Customers WHERE LOWER(LTRIM(RTRIM(Email))) = %s",
            (email,),
        )
        if cursor.fetchone():
            code = issue_otp(cursor, email_hash)
            conn.commit()
            send_otp_email(email, code)

        conn.close()
        return {
            "success": True,
            "message": "If we have previous order details for this email, a 6-digit verification code has been sent.",
        }
    except HTTPException:
        raise
    except Exception as e:
        if conn:
            conn.close()
        raise HTTPException(status_code=500, detail=f"Could not send verification code: {str(e)}")


def build_saved_details_preview(cursor, customer_id: str) -> dict:
    """Builds a privacy-safe masked preview of all 4 sections from dbo.Customers + dbo.CustomerDetails."""
    cursor.execute(
        """
        SELECT TOP 1 Title, FirstName, LastName, Phone
        FROM dbo.Customers
        WHERE CAST(CustomerID AS VARCHAR(36)) = %s
        """,
        (customer_id,),
    )
    cust_row = cursor.fetchone()
    saved_title = (cust_row[0] or "") if cust_row else ""
    saved_first = (cust_row[1] or "") if cust_row else ""
    saved_last = (cust_row[2] or "") if cust_row else ""
    saved_phone_bin = cust_row[3] if cust_row else None

    cursor.execute(
        """
        SELECT
            DateOfBirth,
            HouseName, StreetAddress, City, County, PostCode,
            YearsAtAdd, MonthsAtAdd,
            EmploymentType, EmpRole, EmpSubRole, Degree, GraduationDate, AnnualIncome,
            AccountName, AccountNum, SortCode,
            BillingHouseName, BillingStreetAddress, BillingCity, BillingPostCode,
            UpdatedAt
        FROM dbo.CustomerDetails
        WHERE CAST(CustomerID AS VARCHAR(36)) = %s
        """,
        (customer_id,),
    )
    details_row = cursor.fetchone()

    cursor.execute(
        """
        SELECT HouseName, StreetAddress, City, PostCode, YearsAtAdd, MonthsAtAdd
        FROM dbo.CustomerPreviousAddresses
        WHERE CAST(CustomerID AS VARCHAR(36)) = %s
        ORDER BY SequenceOrder ASC
        """,
        (customer_id,),
    )
    prev_rows = cursor.fetchall() or []

    name_preview = mask_name(saved_first, saved_last, saved_title)
    phone_preview = mask_phone(decrypt_pii(saved_phone_bin)) if saved_phone_bin else ""
    dob_preview = ""
    address_preview = "Not set"
    billing_preview = ""
    employment_preview = ""
    income_preview = ""
    bank_name = ""
    bank_domain = ""
    account_last3 = ""
    account_holder_initials = ""
    bank_preview = ""
    has_complete_details = False

    duration_info = compute_adjusted_address_duration(0, 0, None)
    previous_addresses_preview = []
    previous_addresses_total_months = 0
    previous_addresses_cleared_note = ""

    if details_row:
        dob_s = decrypt_pii(details_row[0])
        house_s = decrypt_pii(details_row[1])
        street_s = decrypt_pii(details_row[2])
        city_s = decrypt_pii(details_row[3])
        postcode_s = decrypt_pii(details_row[5])
        saved_years = details_row[6]
        saved_months = details_row[7]

        emp_type_s = (details_row[8] or "").strip()
        emp_role_s = (details_row[9] or "").strip()
        emp_sub_role_s = (details_row[10] or "").strip()
        degree_s = (details_row[11] or "").strip()
        grad_year = details_row[12]
        income_s = decrypt_pii(details_row[13])

        acct_name_s = decrypt_pii(details_row[14])
        acct_num_s = decrypt_pii(details_row[15])
        sort_code_s = decrypt_pii(details_row[16])

        bill_house_s = decrypt_pii(details_row[17])
        bill_street_s = decrypt_pii(details_row[18])
        bill_city_s = decrypt_pii(details_row[19])
        bill_postcode_s = decrypt_pii(details_row[20])
        updated_at = details_row[21]

        dob_preview = mask_dob(dob_s)

        joined_addr = ", ".join(p for p in (house_s, street_s, city_s, postcode_s) if p)
        if joined_addr:
            address_preview = mask_address(joined_addr)

        ref_dt = get_customer_reference_dt(cursor, customer_id, updated_at)
        duration_info = compute_adjusted_address_duration(saved_years, saved_months, ref_dt)

        for pr in prev_rows:
            p_addr = ", ".join(
                p for p in (decrypt_pii(pr[0]), decrypt_pii(pr[1]), decrypt_pii(pr[2]), decrypt_pii(pr[3])) if p
            )
            p_yrs = max(0, int(pr[4] or 0))
            p_mos = max(0, min(11, int(pr[5] or 0)))
            previous_addresses_total_months += p_yrs * 12 + p_mos
            previous_addresses_preview.append({
                "address": mask_address(p_addr) if p_addr else "Saved previous address",
                "duration": format_duration_text(p_yrs, p_mos),
            })

        if duration_info["adjusted_total_months"] >= 36 and len(previous_addresses_preview) > 0:
            previous_addresses_cleared_note = (
                "3+ years now covered at your current address — previous addresses are no longer required."
            )
            previous_addresses_preview = []

        if emp_type_s:
            if emp_type_s.lower() == "student":
                stud_bits = [emp_type_s]
                if degree_s:
                    stud_bits.append(degree_s)
                if grad_year:
                    stud_bits.append(f"Graduating in {grad_year}")
                employment_preview = " · ".join(stud_bits)
            else:
                emp_bits = [emp_type_s]
                if emp_role_s:
                    role_txt = f"{emp_role_s} ({emp_sub_role_s})" if emp_sub_role_s else emp_role_s
                    emp_bits.append(role_txt)
                employment_preview = " · ".join(emp_bits)

        income_preview = mask_income(income_s)

        bank_match = lookup_uk_bank_from_sort_code(sort_code_s)
        if bank_match:
            bank_name = bank_match["name"]
            bank_domain = bank_match["domain"]
        elif sort_code_s:
            bank_name = "UK Bank Account"

        account_last3 = mask_last3(acct_num_s)
        account_holder_initials = mask_initials(acct_name_s)

        bank_parts = []
        if bank_name:
            bank_parts.append(bank_name)
        if account_last3:
            bank_parts.append(f"ending {account_last3}")
        bank_preview = " ".join(bank_parts)

        joined_bill = ", ".join(p for p in (bill_house_s, bill_street_s, bill_city_s, bill_postcode_s) if p)
        if joined_bill:
            same_postcode = (
                postcode_s and bill_postcode_s
                and postcode_s.replace(" ", "").upper() == bill_postcode_s.replace(" ", "").upper()
                and street_s.strip().lower() == bill_street_s.strip().lower()
            )
            billing_preview = "Same as home address" if same_postcode else mask_address(joined_bill)

        has_complete_details = bool(
            street_s and postcode_s and emp_type_s and acct_name_s and acct_num_s and sort_code_s
        )

    return {
        "has_complete_details": has_complete_details,
        "name_preview": name_preview,
        "phone_preview": phone_preview,
        "address_preview": address_preview,
        "bank_preview": bank_preview,
        "preview": {
            "name": name_preview,
            "phone": phone_preview,
            "dob": dob_preview,
            "address": address_preview,
            "time_at_address": duration_info["adjusted_label"],
            "saved_time_at_address": duration_info["saved_label"],
            "elapsed_months": duration_info["elapsed_months"],
            "adjusted_years": duration_info["adjusted_years"],
            "adjusted_months": duration_info["adjusted_months"],
            "previous_addresses": previous_addresses_preview,
            "previous_addresses_total_months": previous_addresses_total_months,
            "previous_addresses_cleared_note": previous_addresses_cleared_note,
            "employment": employment_preview,
            "income": income_preview,
            "bank_name": bank_name,
            "bank_domain": bank_domain,
            "account_last3": account_last3,
            "account_holder_initials": account_holder_initials,
            "billing_address": billing_preview,
        },
    }


class UpdateSavedSectionRequest(BaseModel):
    email: str
    verification_token: str
    section: str  # "personal" | "address" | "employment" | "bank"

    # Personal
    title: Optional[str] = None
    first_name: Optional[str] = None
    last_name: Optional[str] = None
    phone: Optional[str] = None
    date_of_birth: Optional[str] = None

    # Address
    house_name: Optional[str] = None
    street_address: Optional[str] = None
    city: Optional[str] = None
    county: Optional[str] = None
    post_code: Optional[str] = None
    years_at_add: Optional[int] = None
    months_at_add: Optional[int] = None
    previous_addresses: Optional[list[PreviousAddressItem]] = None

    # Employment
    employment_type: Optional[str] = None
    emp_role: Optional[str] = None
    emp_sub_role: Optional[str] = None
    degree: Optional[str] = None
    graduation_date: Optional[int] = None
    annual_income: Optional[int] = None

    # Bank & Billing
    account_name: Optional[str] = None
    account_num: Optional[str] = None
    sort_code: Optional[str] = None
    billing_house_name: Optional[str] = None
    billing_street_address: Optional[str] = None
    billing_city: Optional[str] = None
    billing_county: Optional[str] = None
    billing_post_code: Optional[str] = None


@app.post("/api/orders/update-saved-section")
def update_saved_section(req: UpdateSavedSectionRequest):
    section = (req.section or "").strip().lower()
    if section not in {"personal", "address", "employment", "bank"}:
        raise HTTPException(status_code=400, detail="Invalid section. Must be personal, address, employment, or bank.")

    email_clean = normalize_email(req.email)
    if not email_clean:
        raise HTTPException(status_code=400, detail="Email is required.")
    email_hash = hash_value(email_clean)

    conn = None
    try:
        conn = get_db_connection()
        cursor = conn.cursor()

        cursor.execute(
            "SELECT TOP 1 CAST(CustomerID AS VARCHAR(36)) FROM dbo.Customers WHERE LOWER(LTRIM(RTRIM(Email))) = %s",
            (email_clean,),
        )
        cust_row = cursor.fetchone()
        if not cust_row:
            conn.close()
            raise HTTPException(status_code=404, detail="Customer record not found.")

        customer_id = cust_row[0]

        if not verify_verification_token(req.verification_token, customer_id, email_hash):
            conn.close()
            raise HTTPException(
                status_code=403,
                detail="Your verification session expired. Please request a new 6-digit code.",
            )

        # Ensure CustomerDetails row exists
        cursor.execute(
            "SELECT 1 FROM dbo.CustomerDetails WHERE CAST(CustomerID AS VARCHAR(36)) = %s",
            (customer_id,),
        )
        if not cursor.fetchone():
            cursor.execute(
                "INSERT INTO dbo.CustomerDetails (CustomerID) VALUES (CAST(%s AS UNIQUEIDENTIFIER))",
                (customer_id,),
            )

        if section == "personal":
            cust_updates = []
            cust_params = []
            for col, val, is_bin in (
                ("Title", _clean_str(req.title, 10), False),
                ("FirstName", _clean_str(req.first_name, 100), False),
                ("LastName", _clean_str(req.last_name, 100), False),
                ("Phone", encrypt_optional_pii(_clean_str(req.phone, 25)), True),
            ):
                if val is not None:
                    cust_updates.append(f"{col} = CONVERT(VARBINARY(MAX), %s)" if is_bin else f"{col} = %s")
                    cust_params.append(val)

            if cust_updates:
                cust_params.append(customer_id)
                cursor.execute(
                    f"UPDATE dbo.Customers SET {', '.join(cust_updates)} WHERE CAST(CustomerID AS VARCHAR(36)) = %s",
                    tuple(cust_params),
                )

            dob_clean = _clean_date(req.date_of_birth)
            if dob_clean:
                cursor.execute(
                    """
                    UPDATE dbo.CustomerDetails
                    SET DateOfBirth = CONVERT(VARBINARY(MAX), %s)
                    WHERE CAST(CustomerID AS VARCHAR(36)) = %s
                    """,
                    (encrypt_pii(dob_clean), customer_id),
                )

        elif section == "address":
            yrs = _clean_int(req.years_at_add, 0, 99)
            mos = _clean_int(req.months_at_add, 0, 11)
            if yrs is None or mos is None:
                conn.close()
                raise HTTPException(status_code=400, detail="Please enter years and months at your current address.")

            prev_items = req.previous_addresses or []
            total_months = yrs * 12 + mos + sum(
                ((_clean_int(a.years_at_add, 0, 99) or 0) * 12 + (_clean_int(a.months_at_add, 0, 11) or 0))
                for a in prev_items
            )
            if total_months < 36:
                conn.close()
                raise HTTPException(
                    status_code=400,
                    detail="Please provide at least 3 years of address history.",
                )

            addr_fields = [
                ("HouseName", encrypt_optional_pii(_clean_str(req.house_name, 50)), True),
                ("StreetAddress", encrypt_optional_pii(_clean_str(req.street_address, 100)), True),
                ("City", encrypt_optional_pii(_clean_str(req.city, 50)), True),
                ("County", encrypt_optional_pii(_clean_str(req.county, 50)), True),
                ("PostCode", encrypt_optional_pii(_clean_str((req.post_code or "").upper(), 12)), True),
                ("YearsAtAdd", yrs, False),
                ("MonthsAtAdd", mos, False),
            ]
            updates = []
            params = []
            for col, val, is_bin in addr_fields:
                if val is not None:
                    updates.append(f"{col} = CONVERT(VARBINARY(MAX), %s)" if is_bin else f"{col} = %s")
                    params.append(val)
            updates.append("UpdatedAt = SYSDATETIME()")
            params.append(customer_id)
            cursor.execute(
                f"UPDATE dbo.CustomerDetails SET {', '.join(updates)} WHERE CAST(CustomerID AS VARCHAR(36)) = %s",
                tuple(params),
            )

            cursor.execute(
                "DELETE FROM dbo.CustomerPreviousAddresses WHERE CAST(CustomerID AS VARCHAR(36)) = %s",
                (customer_id,),
            )
            if yrs * 12 + mos < 36:
                for idx, addr in enumerate(prev_items, start=1):
                    house_enc = encrypt_optional_pii(_clean_str(addr.house_name, 50))
                    street_enc = encrypt_optional_pii(_clean_str(addr.street_address, 100))
                    city_enc = encrypt_optional_pii(_clean_str(addr.city, 50))
                    county_enc = encrypt_optional_pii(_clean_str(addr.county, 50))
                    postcode_enc = encrypt_optional_pii(_clean_str((addr.post_code or "").upper(), 12))
                    yrs_val = _clean_int(addr.years_at_add, 0, 99) or 0
                    mos_val = _clean_int(addr.months_at_add, 0, 11) or 0
                    if not any((house_enc, street_enc, city_enc, postcode_enc)):
                        continue
                    cursor.execute(
                        """
                        INSERT INTO dbo.CustomerPreviousAddresses (
                            CustomerID, SequenceOrder,
                            HouseName, StreetAddress, City, County, PostCode,
                            YearsAtAdd, MonthsAtAdd
                        )
                        VALUES (
                            CAST(%s AS UNIQUEIDENTIFIER), %s,
                            CONVERT(VARBINARY(MAX), %s),
                            CONVERT(VARBINARY(MAX), %s),
                            CONVERT(VARBINARY(MAX), %s),
                            CONVERT(VARBINARY(MAX), %s),
                            CONVERT(VARBINARY(MAX), %s),
                            %s, %s
                        )
                        """,
                        (customer_id, idx, house_enc, street_enc, city_enc, county_enc, postcode_enc, yrs_val, mos_val),
                    )

        elif section == "employment":
            emp_type = _clean_str(req.employment_type, 50)
            if not emp_type:
                conn.close()
                raise HTTPException(status_code=400, detail="Employment type is required.")

            emp_low = emp_type.lower()
            is_employed = emp_low in {"full-time", "part-time", "self-employed"}
            is_student = emp_low == "student"

            emp_role = _clean_str(req.emp_role, 50) if is_employed else None
            emp_sub_role = _clean_str(req.emp_sub_role, 100) if is_employed else None
            degree = _clean_str(req.degree, 100) if is_student else None
            grad_date = _clean_int(req.graduation_date, 1900, 2100) if is_student else None
            income_clean = _clean_int(req.annual_income, 0, 2_000_000_000)

            cursor.execute(
                """
                UPDATE dbo.CustomerDetails
                SET EmploymentType = %s,
                    EmpRole = %s,
                    EmpSubRole = %s,
                    Degree = %s,
                    GraduationDate = %s,
                    AnnualIncome = CASE WHEN %s IS NOT NULL THEN CONVERT(VARBINARY(MAX), %s) ELSE AnnualIncome END
                WHERE CAST(CustomerID AS VARCHAR(36)) = %s
                """,
                (
                    emp_type,
                    emp_role,
                    emp_sub_role,
                    degree,
                    grad_date,
                    str(income_clean) if income_clean is not None else None,
                    encrypt_pii(str(income_clean)) if income_clean is not None else None,
                    customer_id,
                ),
            )

        elif section == "bank":
            acct_name = _clean_str(req.account_name, 100)
            acct_num_clean = _clean_str(re.sub(r"\D", "", req.account_num or ""), 20)
            sort_code_clean = _clean_str(re.sub(r"\D", "", req.sort_code or ""), 10)
            if not acct_name or not acct_num_clean or len(acct_num_clean) < 8 or not sort_code_clean or len(sort_code_clean) != 6:
                conn.close()
                raise HTTPException(
                    status_code=400,
                    detail="Please enter a valid account holder name, 8-10 digit account number, and 6-digit sort code.",
                )

            bank_fields = [
                ("AccountName", encrypt_optional_pii(acct_name), True),
                ("AccountNum", encrypt_optional_pii(acct_num_clean), True),
                ("SortCode", encrypt_optional_pii(sort_code_clean), True),
                ("BillingHouseName", encrypt_optional_pii(_clean_str(req.billing_house_name, 50)), True),
                ("BillingStreetAddress", encrypt_optional_pii(_clean_str(req.billing_street_address, 100)), True),
                ("BillingCity", encrypt_optional_pii(_clean_str(req.billing_city, 50)), True),
                ("BillingCounty", encrypt_optional_pii(_clean_str(req.billing_county, 50)), True),
                ("BillingPostCode", encrypt_optional_pii(_clean_str((req.billing_post_code or "").upper(), 12)), True),
            ]
            updates = []
            params = []
            for col, val, is_bin in bank_fields:
                if val is not None:
                    updates.append(f"{col} = CONVERT(VARBINARY(MAX), %s)" if is_bin else f"{col} = %s")
                    params.append(val)
            if updates:
                params.append(customer_id)
                cursor.execute(
                    f"UPDATE dbo.CustomerDetails SET {', '.join(updates)} WHERE CAST(CustomerID AS VARCHAR(36)) = %s",
                    tuple(params),
                )

        # Build refreshed masked preview for immediate return to "Confirm your saved details"
        preview_payload = build_saved_details_preview(cursor, customer_id)

        conn.commit()
        conn.close()
        conn = None

        return {
            "success": True,
            "section": section,
            "customer_id": customer_id,
            **preview_payload,
        }
    except HTTPException:
        raise
    except Exception as e:
        if conn:
            try:
                conn.rollback()
            except Exception:
                pass
            conn.close()
        print(f"Update Saved Section Error ({section}): {e}")
        raise HTTPException(status_code=500, detail=f"Could not update {section} details: {str(e)}")


@app.post("/api/orders/verify-code")
def verify_order_code(req: VerifyCodeRequest):
    conn = None
    try:
        email_clean = normalize_email(req.email)
        email_hash = hash_value(email_clean)
        submitted_code = (req.verification_code or "").strip()

        if len(submitted_code) != 6 or not submitted_code.isdigit():
            raise HTTPException(status_code=400, detail="Please enter a valid 6-digit code.")

        conn = get_db_connection()
        cursor = conn.cursor()

        cursor.execute(
            """
            SELECT TOP 1 CAST(CustomerID AS VARCHAR(36))
            FROM dbo.Customers
            WHERE LOWER(LTRIM(RTRIM(Email))) = %s
            """,
            (email_clean,),
        )
        cust_row = cursor.fetchone()
        if not cust_row:
            conn.close()
            raise HTTPException(status_code=400, detail="Invalid or expired verification code.")

        customer_id = cust_row[0]

        cursor.execute(
            """
            SELECT TOP 1 CodeID, CodeHash, ExpiresAt, Attempts
            FROM dbo.EmailVerificationCodes
            WHERE EmailHash = %s AND Used = 0
            ORDER BY CreatedAt DESC
            """,
            (email_hash,),
        )
        otp_row = cursor.fetchone()
        if not otp_row:
            conn.close()
            raise HTTPException(status_code=400, detail="Verification code expired. Please request a new code.")

        code_id, stored_hash, expires_at, attempts = otp_row
        now_utc = datetime.now(timezone.utc).replace(tzinfo=None)

        if attempts >= 5 or now_utc > expires_at:
            cursor.execute("UPDATE dbo.EmailVerificationCodes SET Used = 1 WHERE CodeID = %s", (code_id,))
            conn.commit()
            conn.close()
            raise HTTPException(status_code=400, detail="Verification code expired. Please request a new code.")

        if not hmac.compare_digest(stored_hash, hash_value(submitted_code)):
            cursor.execute(
                "UPDATE dbo.EmailVerificationCodes SET Attempts = Attempts + 1 WHERE CodeID = %s",
                (code_id,),
            )
            conn.commit()
            conn.close()
            raise HTTPException(status_code=400, detail="Invalid 6-digit code. Please try again.")

        cursor.execute("UPDATE dbo.EmailVerificationCodes SET Used = 1 WHERE CodeID = %s", (code_id,))

        preview_payload = build_saved_details_preview(cursor, customer_id)

        conn.commit()
        conn.close()

        token = create_verification_token(customer_id, email_hash)
        return {
            "success": True,
            "customer_id": customer_id,
            "verification_token": token,
            **preview_payload,
        }
    except HTTPException:
        raise
    except Exception as e:
        if conn:
            conn.close()
        raise HTTPException(status_code=500, detail=f"Verification failed: {str(e)}")


@app.post("/api/orders")
def create_order(req: OrderCreateRequest):
    conn = None
    try:
        email_clean = normalize_email(req.email)
        if not email_clean:
            raise HTTPException(status_code=400, detail="Email is required.")
        email_hash = hash_value(email_clean)

        conn = get_db_connection()
        cursor = conn.cursor()

        # 1. Check if this email already belongs to an existing customer
        cursor.execute(
            """
            SELECT TOP 1 CAST(CustomerID AS VARCHAR(36)), FirstName, LastName, Phone
            FROM dbo.Customers
            WHERE LOWER(LTRIM(RTRIM(Email))) = %s
            """,
            (email_clean,),
        )
        existing_customer = cursor.fetchone()

        order_first_name = (req.first_name or "").strip()[:100] or "Guest"
        order_last_name = (req.last_name or "").strip()[:100] or "Customer"
        order_phone_enc = encrypt_pii(req.phone)
        order_address_enc = encrypt_pii(req.address)
        order_step = int(req.current_step or 2)
        issued_token = None

        if existing_customer:
            customer_id, saved_first, saved_last, saved_phone_bin = existing_customer

            # Require a valid 15-minute verification token from /api/orders/verify-code
            if not verify_verification_token(req.verification_token, customer_id, email_hash):
                code = issue_otp(cursor, email_hash)
                conn.commit()
                conn.close()
                send_otp_email(email_clean, code)
                return {
                    "success": False,
                    "requires_verification": True,
                    "message": "We've emailed a 6-digit verification code to confirm your details.",
                }

            issued_token = req.verification_token

            if req.use_saved_details:
                # Populate order snapshot securely from backend dbo.Customers + dbo.CustomerDetails
                if saved_first:
                    order_first_name = saved_first.strip()[:100]
                if saved_last:
                    order_last_name = saved_last.strip()[:100]
                if saved_phone_bin:
                    order_phone_enc = saved_phone_bin

                cursor.execute(
                    """
                    SELECT
                        HouseName, StreetAddress, City, PostCode,
                        EmploymentType, AccountNum, SortCode,
                        YearsAtAdd, MonthsAtAdd, UpdatedAt
                    FROM dbo.CustomerDetails
                    WHERE CAST(CustomerID AS VARCHAR(36)) = %s
                    """,
                    (customer_id,),
                )
                d_row = cursor.fetchone()
                if not d_row or not d_row[1] or not d_row[3] or not d_row[4] or not d_row[5] or not d_row[6]:
                    conn.close()
                    raise HTTPException(
                        status_code=400,
                        detail="Your saved profile is incomplete. Please update your details to continue.",
                    )

                saved_addr = ", ".join(p for p in (decrypt_pii(c) for c in d_row[:4]) if p)
                if saved_addr:
                    order_address_enc = encrypt_pii(saved_addr)

                # Account for elapsed time at the returning customer's current address
                ref_dt = get_customer_reference_dt(cursor, customer_id, d_row[9])
                dur_info = compute_adjusted_address_duration(d_row[7], d_row[8], ref_dt)

                user_overrode_duration = (
                    req.updated_years_at_add is not None or req.updated_months_at_add is not None
                )
                if user_overrode_duration:
                    final_years = max(0, min(99, int(req.updated_years_at_add or 0)))
                    final_months = max(0, min(11, int(req.updated_months_at_add or 0)))
                else:
                    final_years = dur_info["adjusted_years"]
                    final_months = dur_info["adjusted_months"]

                final_current_months = final_years * 12 + final_months

                # Verify full 3-year address history requirement (current + saved previous addresses)
                if final_current_months < 36:
                    cursor.execute(
                        """
                        SELECT ISNULL(SUM(ISNULL(YearsAtAdd, 0) * 12 + ISNULL(MonthsAtAdd, 0)), 0)
                        FROM dbo.CustomerPreviousAddresses
                        WHERE CAST(CustomerID AS VARCHAR(36)) = %s
                        """,
                        (customer_id,),
                    )
                    prev_total_months = int((cursor.fetchone() or [0])[0] or 0)
                    if final_current_months + prev_total_months < 36:
                        conn.close()
                        raise HTTPException(
                            status_code=400,
                            detail="Your address history is under 3 years. Please click 'Update my details instead' to add your previous address.",
                        )

                # Persist updated time at current address when time has elapsed or the customer adjusted it
                if user_overrode_duration or dur_info["elapsed_months"] > 0:
                    cursor.execute(
                        """
                        UPDATE dbo.CustomerDetails
                        SET YearsAtAdd = %s,
                            MonthsAtAdd = %s,
                            UpdatedAt = SYSDATETIME()
                        WHERE CAST(CustomerID AS VARCHAR(36)) = %s
                        """,
                        (final_years, final_months, customer_id),
                    )
                    # Once 3+ years are reached at the current address, outdated previous addresses are no longer required
                    if final_current_months >= 36:
                        cursor.execute(
                            "DELETE FROM dbo.CustomerPreviousAddresses WHERE CAST(CustomerID AS VARCHAR(36)) = %s",
                            (customer_id,),
                        )

                order_step = 4  # Ready for Stripe payment
        else:
            # 2. Brand-new customer -> create unique CustomerID (sync_customer_order_step fills details next)
            customer_id = str(uuid.uuid4())
            cursor.execute(
                """
                INSERT INTO dbo.Customers (CustomerID, FirstName, LastName, Email, Phone, Marketing)
                VALUES (
                    CAST(%s AS UNIQUEIDENTIFIER),
                    %s, %s, %s,
                    CONVERT(VARBINARY(MAX), %s),
                    0
                )
                """,
                (
                    customer_id,
                    order_first_name,
                    order_last_name,
                    email_clean,
                    order_phone_enc,
                ),
            )
            # Mint a verification token so this new customer can complete Steps 1-3 via /api/sync_customer_order_step
            issued_token = create_verification_token(customer_id, email_hash)

        # 3. Insert the Order with a random 6-digit public OrderNumber (OrderID remains internal sequential)
        row = None
        for _ in range(10):
            order_number = generate_order_number()
            cursor.execute("SAVE TRANSACTION before_order_insert")
            try:
                cursor.execute(
                    """
                    INSERT INTO dbo.Orders (
                        CustomerID,
                        OrderNumber,
                        CAP_Code,
                        VehicleName,
                        VehicleType,
                        CustomerType,
                        LeaseTerm,
                        AnnualMileage,
                        InitialMonths,
                        MonthlyPriceGBP,
                        TotalInitialGBP,
                        VatStatus,
                        Colour,
                        Maintenance,
                        Extras,
                        FirstName,
                        LastName,
                        EmailEncrypted,
                        PhoneEncrypted,
                        AddressEncrypted,
                        PaymentStatus,
                        CurrentStep
                    )
                    OUTPUT INSERTED.OrderID, INSERTED.OrderNumber
                    VALUES (
                        CAST(%s AS UNIQUEIDENTIFIER),
                        %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s,
                        CONVERT(VARBINARY(MAX), %s),
                        CONVERT(VARBINARY(MAX), %s),
                        CONVERT(VARBINARY(MAX), %s),
                        'pending_payment',
                        %s
                    )
                    """,
                    (
                        customer_id,
                        order_number,
                        req.cap_code.strip(),
                        req.vehicle_name.strip() or "Selected Vehicle",
                        (req.vehicle_type or "car").strip()[:20],
                        (req.customer_type or "Personal").strip()[:20],
                        req.term,
                        req.mileage,
                        int(req.initial_months or 1),
                        float(req.monthly_price_gbp or 0),
                        float(req.total_initial_gbp or 0),
                        (req.vat_status or "inc VAT").strip()[:20],
                        req.colour,
                        req.maintenance,
                        req.extras,
                        order_first_name,
                        order_last_name,
                        encrypt_pii(email_clean),
                        order_phone_enc,
                        order_address_enc,
                        order_step,
                    ),
                )
                row = cursor.fetchone()
                break
            except pymssql.IntegrityError:
                cursor.execute("ROLLBACK TRANSACTION before_order_insert")
                continue

        if not row:
            conn.rollback()
            conn.close()
            raise HTTPException(status_code=500, detail="Could not generate a unique order number.")


        conn.commit()
        conn.close()
        conn = None

        # Sync Contact + Pending Deal to HubSpot without blocking order creation if HubSpot is slow
        try:
            sync_order_to_hubspot({
                "order_number": row[1],
                "cap_code": req.cap_code.strip(),
                "vehicle_name": req.vehicle_name.strip() or "Selected Vehicle",
                "vehicle_type": (req.vehicle_type or "car").strip()[:20],
                "customer_type": (req.customer_type or "Personal").strip()[:20],
                "term": req.term or "",
                "mileage": req.mileage or "",
                "initial_months": int(req.initial_months or 1),
                "monthly_price_gbp": float(req.monthly_price_gbp or 0),
                "total_initial_gbp": float(req.total_initial_gbp or 0),
                "vat_status": (req.vat_status or "inc VAT").strip()[:20],
                "first_name": order_first_name,
                "last_name": order_last_name,
                "email": email_clean,
                "payment_status": "pending_payment",
                "current_step": order_step,
                "use_saved_details": bool(req.use_saved_details),
            })
        except Exception as hs_err:
            print(f"HubSpot initial order sync warning ({row[1]}): {hs_err}")

        return {
            "success": True,
            "order_id": row[0],
            "order_number": row[1],
            "customer_id": customer_id,
            "first_name": order_first_name,
            "last_name": order_last_name,
            "verification_token": issued_token,
        }
    except HTTPException:
        raise
    except Exception as e:
        if conn:
            conn.rollback()
            conn.close()
        print(f"Create Order Error: {e}")
        raise HTTPException(status_code=500, detail=f"Could not create order: {str(e)}")


def build_finance_provider_payload(cursor, customer_email: str, order_number: str) -> dict:
    """Decrypts customer & financial details in memory solely for outbound finance submission."""
    email_norm = normalize_email(customer_email)
    cursor.execute(
        """
        SELECT
            c.Title, c.FirstName, c.LastName, c.Email, c.Phone,
            d.DateOfBirth, d.HouseName, d.StreetAddress, d.City, d.County, d.PostCode,
            d.YearsAtAdd, d.MonthsAtAdd,
            d.EmploymentType, d.EmpRole, d.EmpSubRole, d.Degree, d.GraduationDate, d.AnnualIncome,
            d.AccountName, d.AccountNum, d.SortCode,
            d.BillingHouseName, d.BillingStreetAddress, d.BillingCity, d.BillingCounty, d.BillingPostCode
        FROM dbo.Customers c
        INNER JOIN dbo.CustomerDetails d ON c.CustomerID = d.CustomerID
        WHERE LOWER(LTRIM(RTRIM(c.Email))) = %s
        """,
        (email_norm,),
    )
    row = cursor.fetchone()
    if not row:
        raise ValueError("Customer details not found for finance application.")

    cursor.execute(
        """
        SELECT
            pa.HouseName, pa.StreetAddress, pa.City, pa.County, pa.PostCode,
            pa.YearsAtAdd, pa.MonthsAtAdd
        FROM dbo.CustomerPreviousAddresses pa
        INNER JOIN dbo.Customers c ON pa.CustomerID = c.CustomerID
        WHERE LOWER(LTRIM(RTRIM(c.Email))) = %s
        ORDER BY pa.SequenceOrder ASC
        """,
        (email_norm,),
    )
    prev_rows = cursor.fetchall()
    previous_addresses = [
        {
            "house_name": decrypt_pii(pr[0]),
            "street": decrypt_pii(pr[1]),
            "city": decrypt_pii(pr[2]),
            "county": decrypt_pii(pr[3]),
            "postcode": decrypt_pii(pr[4]),
            "years_at_address": pr[5],
            "months_at_address": pr[6],
        }
        for pr in prev_rows
    ]

    return {
        "order_number": order_number,
        "applicant": {
            "title": row[0] or "",
            "first_name": row[1] or "",
            "last_name": row[2] or "",
            "email": row[3] or "",
            "phone": decrypt_pii(row[4]),
            "date_of_birth": decrypt_pii(row[5]),
        },
        "address": {
            "house_name": decrypt_pii(row[6]),
            "street": decrypt_pii(row[7]),
            "city": decrypt_pii(row[8]),
            "county": decrypt_pii(row[9]),
            "postcode": decrypt_pii(row[10]),
            "years_at_address": row[11],
            "months_at_address": row[12],
            "previous_addresses": previous_addresses,
        },
        "employment": {
            "type": row[13] or "",
            "role": row[14] or "",
            "sub_role": row[15] or "",
            "degree": row[16] or "",
            "graduation_year": row[17],
            "annual_income_gbp": int(decrypt_pii(row[18]) or 0),
        },
        "bank_and_billing": {
            "account_name": decrypt_pii(row[19]),
            "account_number": decrypt_pii(row[20]),
            "sort_code": decrypt_pii(row[21]),
            "billing_house_name": decrypt_pii(row[22]),
            "billing_street": decrypt_pii(row[23]),
            "billing_city": decrypt_pii(row[24]),
            "billing_county": decrypt_pii(row[25]),
            "billing_postcode": decrypt_pii(row[26]),
        },
    }

@app.post("/api/admin/send-abandoned-order-emails")
def trigger_abandoned_order_emails(_: None = Depends(require_admin)):
    return process_abandoned_order_emails()
