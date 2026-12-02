import base64
import binascii
import datetime
import hashlib
import logging
import re
from urllib.parse import urlparse

import requests
from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from django.core.cache import cache
from django.utils.crypto import constant_time_compare

from .conf import get_allowed_topic_arns, normalize_topic_arns

logger = logging.getLogger(__name__)

SNS_HOST_RE = re.compile(r"^sns\.[a-z0-9-]+\.amazonaws\.com$")
SNS_HTTP_TIMEOUT = 5.0
CERT_CACHE_TTL = 60 * 60 * 24

NOTIFICATION_SIGNING_FIELDS = (
    "Message",
    "MessageId",
    "Subject",
    "Timestamp",
    "TopicArn",
    "Type",
)
CONFIRMATION_SIGNING_FIELDS = (
    "Message",
    "MessageId",
    "SubscribeURL",
    "Timestamp",
    "Token",
    "TopicArn",
    "Type",
)
SIGNATURE_VERSION_HASHES = {
    "1": hashes.SHA1(),
    "2": hashes.SHA256(),
}


class SNSMessageError(Exception):
    """Raised when an SNS request body is structurally invalid (HTTP 400)."""


class SNSVerificationError(SNSMessageError):
    """Raised when SNS authenticity or topic verification fails (HTTP 403)."""


class SNSUnavailableError(Exception):
    """The signing certificate could not be fetched right now (HTTP 503).

    SNS does not retry most 4xx responses, so a transient network failure must
    not look like a forged message, or the bounce would be lost.
    """


def _has_invalid_url_chars(url):
    return any(ord(ch) <= 0x20 or ord(ch) == 0x7F for ch in url)


def is_valid_sns_url(url, *, require_pem=False):
    if not isinstance(url, str) or not url or _has_invalid_url_chars(url):
        return False
    try:
        url.encode("utf-8")
        parsed = urlparse(url)
        port = parsed.port
    except (UnicodeEncodeError, ValueError):
        return False
    if parsed.scheme != "https":
        return False
    if parsed.username is not None or parsed.password is not None or port is not None:
        return False
    if not parsed.hostname or not SNS_HOST_RE.fullmatch(parsed.hostname):
        return False
    if require_pem and not parsed.path.endswith(".pem"):
        return False
    return True


def build_canonical_string(message):
    message_type = message.get("Type")
    if message_type == "Notification":
        fields = NOTIFICATION_SIGNING_FIELDS
        optional_fields = {"Subject"}
    elif message_type in ("SubscriptionConfirmation", "UnsubscribeConfirmation"):
        fields = CONFIRMATION_SIGNING_FIELDS
        optional_fields = set()
    else:
        raise SNSMessageError(f"Unsupported SNS message type: {message_type!r}")

    parts = []
    for field in fields:
        if field in optional_fields and message.get(field) is None:
            continue
        value = message.get(field)
        if not isinstance(value, str):
            raise SNSMessageError(f"Missing or invalid SNS field: {field}")
        parts.append(f"{field}\n{value}\n")
    return "".join(parts)


def _cert_cache_key(cert_url):
    digest = hashlib.sha256(cert_url.encode("utf-8")).hexdigest()
    return f"django_ses_feedback:sns_cert:{digest}"


def _is_certificate_currently_valid(cert):
    now = datetime.datetime.now(datetime.timezone.utc)
    not_before = getattr(cert, "not_valid_before_utc", None)
    if not_before is None:
        not_before = cert.not_valid_before.replace(tzinfo=datetime.timezone.utc)
    not_after = getattr(cert, "not_valid_after_utc", None)
    if not_after is None:
        not_after = cert.not_valid_after.replace(tzinfo=datetime.timezone.utc)
    return not_before <= now <= not_after


def fetch_signing_certificate(cert_url):
    if not is_valid_sns_url(cert_url, require_pem=True):
        raise SNSVerificationError("Invalid SigningCertURL.")

    cache_key = _cert_cache_key(cert_url)
    pem_bytes = cache.get(cache_key)
    if pem_bytes is not None:
        try:
            cert = x509.load_pem_x509_certificate(pem_bytes)
            if _is_certificate_currently_valid(cert):
                return cert
        except ValueError:
            pass
        cache.delete(cache_key)

    try:
        response = requests.get(
            cert_url,
            timeout=SNS_HTTP_TIMEOUT,
            allow_redirects=False,
        )
        if 300 <= response.status_code < 400:
            raise SNSVerificationError("SNS signing certificate URL redirected.")
        response.raise_for_status()
    except requests.exceptions.InvalidURL as exc:
        raise SNSVerificationError("Invalid SigningCertURL.") from exc
    except requests.exceptions.RequestException as exc:
        logger.warning("Failed to fetch SNS signing certificate: %s", exc)
        raise SNSUnavailableError("Unable to fetch SNS signing certificate.") from exc

    try:
        cert = x509.load_pem_x509_certificate(response.content)
    except ValueError as exc:
        logger.warning("Failed to parse SNS signing certificate: %s", exc)
        raise SNSVerificationError("Unable to parse SNS signing certificate.") from exc

    if not _is_certificate_currently_valid(cert):
        raise SNSVerificationError("SNS signing certificate is not currently valid.")

    cache.set(cache_key, response.content, timeout=CERT_CACHE_TTL)
    return cert


def _topic_arn_allowed(message_topic_arn, allowed_topic_arns):
    if not isinstance(message_topic_arn, str) or not message_topic_arn:
        return False
    matched = False
    for allowed_arn in allowed_topic_arns:
        if constant_time_compare(message_topic_arn, allowed_arn):
            matched = True
    return matched


def verify_sns_message(message, allowed_topic_arns=None):
    if not isinstance(message, dict):
        raise SNSMessageError("SNS payload must be a JSON object.")

    topic_arns = (
        get_allowed_topic_arns()
        if allowed_topic_arns is None
        else normalize_topic_arns(allowed_topic_arns)
    )
    if not topic_arns:
        raise SNSVerificationError("SES_FEEDBACK_TOPIC_ARNS is not configured.")

    if not _topic_arn_allowed(message.get("TopicArn"), topic_arns):
        raise SNSVerificationError("SNS TopicArn is not in allowed topics.")

    canonical_string = build_canonical_string(message)
    try:
        canonical_bytes = canonical_string.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise SNSMessageError("SNS message contains invalid Unicode.") from exc

    signature_version = message.get("SignatureVersion")
    if not isinstance(signature_version, str):
        raise SNSVerificationError("Missing or invalid SignatureVersion.")
    hash_algorithm = SIGNATURE_VERSION_HASHES.get(signature_version)
    if hash_algorithm is None:
        raise SNSVerificationError(
            f"Unsupported SignatureVersion: {signature_version!r}"
        )

    signature_b64 = message.get("Signature")
    if not isinstance(signature_b64, str) or not signature_b64:
        raise SNSVerificationError("Missing or invalid Signature.")
    try:
        signature_bytes = base64.b64decode(signature_b64, validate=True)
    except (ValueError, binascii.Error) as exc:
        raise SNSVerificationError("Signature is not valid base64.") from exc

    cert = fetch_signing_certificate(message.get("SigningCertURL"))
    public_key = cert.public_key()
    if not isinstance(public_key, rsa.RSAPublicKey):
        raise SNSVerificationError("Signing certificate must contain an RSA key.")

    try:
        public_key.verify(
            signature_bytes,
            canonical_bytes,
            padding.PKCS1v15(),
            hash_algorithm,
        )
    except InvalidSignature as exc:
        raise SNSVerificationError("SNS message signature is invalid.") from exc


def confirm_subscription(subscribe_url):
    if not is_valid_sns_url(subscribe_url, require_pem=False):
        raise SNSVerificationError("Invalid SubscribeURL.")

    try:
        response = requests.get(
            subscribe_url,
            timeout=SNS_HTTP_TIMEOUT,
            allow_redirects=False,
        )
    except requests.exceptions.InvalidURL as exc:
        raise SNSVerificationError("Invalid SubscribeURL.") from exc
    if 300 <= response.status_code < 400:
        raise SNSVerificationError("SNS SubscribeURL redirected.")
    response.raise_for_status()
    logger.info(
        "Confirmed SNS subscription via %s (status %s)",
        urlparse(subscribe_url).hostname,
        response.status_code,
    )
