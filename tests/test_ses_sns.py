import base64
import datetime
import json
import logging
from io import StringIO
from unittest.mock import MagicMock, patch

import requests
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.x509.oid import NameOID
from django.contrib.admin.sites import AdminSite
from django.core.cache import cache
from django.core.management import call_command
from django.test import RequestFactory
from django.urls import reverse

from django_ses_feedback.admin import EmailSuppressionAdmin
from django_ses_feedback.models import EmailSuppression
from django_ses_feedback.services import suppress_address
from django_ses_feedback.signals import address_suppressed

WEBHOOK_SECRET = "test-ses-sns-secret-value"
TOPIC_ARN = "arn:aws:sns:eu-west-1:123456789012:ses-feedback-primary"
SECOND_TOPIC_ARN = "arn:aws:sns:eu-west-1:123456789012:ses-feedback-secondary"
CERT_URL = (
    "https://sns.eu-west-1.amazonaws.com/"
    "SimpleNotificationService-00000000000000000000000000000001.pem"
)
SUBSCRIBE_URL = (
    "https://sns.eu-west-1.amazonaws.com/"
    "?Action=ConfirmSubscription&TopicArn="
    "arn:aws:sns:eu-west-1:123456789012:ses-feedback-primary&Token=secret-token-abc123"
)


def _build_rsa_cert(private_key, *, not_before, not_after):
    subject = issuer = x509.Name(
        [x509.NameAttribute(NameOID.COMMON_NAME, "sns.eu-west-1.amazonaws.com")]
    )
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(private_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before)
        .not_valid_after(not_after)
        .sign(private_key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.PEM)


@pytest.fixture(scope="module")
def rsa_keypair():
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = datetime.datetime.now(datetime.timezone.utc)
    cert_pem = _build_rsa_cert(
        private_key,
        not_before=now - datetime.timedelta(days=1),
        not_after=now + datetime.timedelta(days=1),
    )
    return private_key, cert_pem


@pytest.fixture(autouse=True)
def ses_feedback_settings(settings):
    cache.clear()
    settings.SES_FEEDBACK_WEBHOOK_SECRET = WEBHOOK_SECRET
    settings.SES_FEEDBACK_TOPIC_ARNS = [TOPIC_ARN]
    yield
    cache.clear()


@pytest.fixture
def captured_suppressions():
    events = []

    def receiver(sender, email, reason, suppression, **kwargs):
        events.append(
            {
                "sender": sender,
                "email": email,
                "reason": reason,
                "suppression": suppression,
            }
        )

    address_suppressed.connect(receiver)
    try:
        yield events
    finally:
        address_suppressed.disconnect(receiver)


def webhook_path(secret=WEBHOOK_SECRET):
    return reverse("django_ses_feedback:notifications", kwargs={"secret": secret})


def _independent_canonical_string(message):
    """Build AWS SNS signing string independently of production code."""
    if message["Type"] == "Notification":
        keys = ("Message", "MessageId", "Subject", "Timestamp", "TopicArn", "Type")
        return "".join(
            f"{k}\n{message[k]}\n"
            for k in keys
            if k != "Subject" or message.get("Subject") is not None
        )
    keys = (
        "Message",
        "MessageId",
        "SubscribeURL",
        "Timestamp",
        "Token",
        "TopicArn",
        "Type",
    )
    return "".join(f"{k}\n{message[k]}\n" for k in keys)


def sign_sns_payload(private_key, payload, *, signature_version="2"):
    message = dict(payload)
    message["SignatureVersion"] = signature_version
    canonical = _independent_canonical_string(message)
    hash_alg = hashes.SHA1() if signature_version == "1" else hashes.SHA256()
    sig = private_key.sign(canonical.encode("utf-8"), padding.PKCS1v15(), hash_alg)
    message["Signature"] = base64.b64encode(sig).decode("ascii")
    return message


def make_notification(
    private_key,
    ses_body,
    *,
    message_id="sns-msg-1",
    topic_arn=TOPIC_ARN,
    cert_url=CERT_URL,
    signature_version="2",
    subject=None,
):
    payload = {
        "Type": "Notification",
        "MessageId": message_id,
        "TopicArn": topic_arn,
        "Message": json.dumps(ses_body) if isinstance(ses_body, dict) else ses_body,
        "Timestamp": "2026-11-27T12:00:00.000Z",
        "SigningCertURL": cert_url,
    }
    if subject is not None:
        payload["Subject"] = subject
    return sign_sns_payload(private_key, payload, signature_version=signature_version)


def make_confirmation(
    private_key,
    *,
    message_type="SubscriptionConfirmation",
    subscribe_url=SUBSCRIBE_URL,
    message_id="sns-sub-1",
    topic_arn=TOPIC_ARN,
    cert_url=CERT_URL,
    signature_version="1",
):
    payload = {
        "Type": message_type,
        "MessageId": message_id,
        "Token": "confirm-token-123",
        "TopicArn": topic_arn,
        "Message": "You have chosen to subscribe to the topic.",
        "SubscribeURL": subscribe_url,
        "Timestamp": "2026-11-27T12:00:00.000Z",
        "SigningCertURL": cert_url,
    }
    return sign_sns_payload(private_key, payload, signature_version=signature_version)


def bounce_body(
    emails,
    *,
    bounce_type="Permanent",
    feedback_id="fb-bounce-1",
    type_key="notificationType",
):
    bounce = {
        "bounceType": bounce_type,
        "bounceSubType": "General",
        "bouncedRecipients": [{"emailAddress": addr} for addr in emails],
    }
    if feedback_id is not None:
        bounce["feedbackId"] = feedback_id
    return {
        type_key: "Bounce",
        "bounce": bounce,
        "mail": {"messageId": "ses-mail-1"},
    }


def complaint_body(
    emails,
    *,
    feedback_id="fb-complaint-1",
    feedback_type="abuse",
    type_key="notificationType",
):
    complaint = {
        "complaintFeedbackType": feedback_type,
        "complainedRecipients": [{"emailAddress": addr} for addr in emails],
    }
    if feedback_id is not None:
        complaint["feedbackId"] = feedback_id
    return {
        type_key: "Complaint",
        "complaint": complaint,
        "mail": {"messageId": "ses-mail-2"},
    }


def mock_http_response(content, status_code=200):
    response = MagicMock()
    response.content = content
    response.status_code = status_code
    response.raise_for_status.return_value = None
    return response


def post_sns(client, payload, *, secret=WEBHOOK_SECRET):
    # Amazon SNS sends JSON payloads with text/plain Content-Type.
    body = json.dumps(payload) if isinstance(payload, dict) else payload
    return client.post(
        webhook_path(secret),
        data=body,
        content_type="text/plain; charset=UTF-8",
    )


@pytest.mark.django_db
@pytest.mark.parametrize(
    ("signature_version", "subject"),
    [("1", None), ("2", None), ("2", "Amazon SES Email Event Notification")],
)
def test_permanent_bounce_records_suppression_and_emits_signal(
    client, rsa_keypair, captured_suppressions, signature_version, subject
):
    private_key, cert_pem = rsa_keypair
    payload = make_notification(
        private_key,
        bounce_body(["  Bounced@Example.com  "]),
        message_id=f"msg-bounce-{signature_version}-{subject}",
        signature_version=signature_version,
        subject=subject,
    )
    csrf_client = client.__class__(enforce_csrf_checks=True)

    with patch(
        "django_ses_feedback.sns.requests.get", return_value=mock_http_response(cert_pem)
    ) as get_mock:
        response = post_sns(csrf_client, payload)

    assert response.status_code == 200
    get_mock.assert_called_once()

    suppression = EmailSuppression.objects.get(email="bounced@example.com")
    assert suppression.reason == EmailSuppression.Reason.BOUNCE
    assert suppression.source == "ses"
    assert suppression.sns_message_id == payload["MessageId"]
    assert suppression.feedback_id == "fb-bounce-1"
    assert suppression.raw_notification["notificationType"] == "Bounce"
    assert str(suppression) == "bounced@example.com (bounce, ses)"

    assert len(captured_suppressions) == 1
    assert captured_suppressions[0] == {
        "sender": EmailSuppression,
        "email": "bounced@example.com",
        "reason": EmailSuppression.Reason.BOUNCE,
        "suppression": suppression,
    }


@pytest.mark.django_db
@pytest.mark.parametrize("bounce_type", ["Transient", "Undetermined"])
def test_non_permanent_bounce_is_ignored(
    client, rsa_keypair, captured_suppressions, bounce_type
):
    private_key, cert_pem = rsa_keypair
    payload = make_notification(
        private_key,
        bounce_body(["soft@example.com"], bounce_type=bounce_type),
        message_id=f"msg-{bounce_type.lower()}",
    )

    with patch(
        "django_ses_feedback.sns.requests.get", return_value=mock_http_response(cert_pem)
    ):
        response = post_sns(client, payload)

    assert response.status_code == 200
    assert not EmailSuppression.objects.exists()
    assert captured_suppressions == []


@pytest.mark.django_db
def test_complaint_records_suppression_and_emits_signal(
    client, rsa_keypair, captured_suppressions
):
    private_key, cert_pem = rsa_keypair
    payload = make_notification(
        private_key,
        complaint_body(["Complainer@Example.com"]),
        message_id="msg-complaint-1",
    )

    with patch(
        "django_ses_feedback.sns.requests.get", return_value=mock_http_response(cert_pem)
    ):
        response = post_sns(client, payload)

    assert response.status_code == 200
    suppression = EmailSuppression.objects.get(email="complainer@example.com")
    assert suppression.reason == EmailSuppression.Reason.COMPLAINT
    assert suppression.feedback_id == "fb-complaint-1"

    assert len(captured_suppressions) == 1
    assert captured_suppressions[0]["email"] == "complainer@example.com"
    assert captured_suppressions[0]["reason"] == EmailSuppression.Reason.COMPLAINT
    assert captured_suppressions[0]["suppression"] == suppression


@pytest.mark.django_db
def test_not_spam_complaint_is_ignored(client, rsa_keypair, captured_suppressions):
    private_key, cert_pem = rsa_keypair
    payload = make_notification(
        private_key,
        complaint_body(["reader@example.com"], feedback_type="not-spam"),
        message_id="msg-not-spam",
    )

    with patch(
        "django_ses_feedback.sns.requests.get", return_value=mock_http_response(cert_pem)
    ):
        response = post_sns(client, payload)

    assert response.status_code == 200
    assert not EmailSuppression.objects.exists()
    assert captured_suppressions == []


@pytest.mark.django_db
def test_configuration_set_event_type_and_multiple_recipients(
    client, rsa_keypair, captured_suppressions
):
    private_key, cert_pem = rsa_keypair
    payload = make_notification(
        private_key,
        bounce_body(
            ["first@example.com", "SECOND@example.com"],
            feedback_id=None,
            type_key="eventType",
        ),
        message_id="msg-event-type",
    )

    with patch(
        "django_ses_feedback.sns.requests.get", return_value=mock_http_response(cert_pem)
    ):
        response = post_sns(client, payload)

    assert response.status_code == 200
    records = {
        obj.email: obj
        for obj in EmailSuppression.objects.filter(sns_message_id="msg-event-type")
    }
    assert set(records) == {"first@example.com", "second@example.com"}
    # Falls back to mail.messageId when feedbackId is absent.
    assert records["first@example.com"].feedback_id == "ses-mail-1"
    assert [e["email"] for e in captured_suppressions] == [
        "first@example.com",
        "second@example.com",
    ]


@pytest.mark.django_db
def test_delivery_notification_is_ignored(client, rsa_keypair, captured_suppressions):
    private_key, cert_pem = rsa_keypair
    payload = make_notification(
        private_key,
        {
            "notificationType": "Delivery",
            "delivery": {"recipients": ["delivered@example.com"]},
            "mail": {"messageId": "ses-delivery-1"},
        },
        message_id="msg-delivery-1",
    )

    with patch(
        "django_ses_feedback.sns.requests.get", return_value=mock_http_response(cert_pem)
    ):
        response = post_sns(client, payload)

    assert response.status_code == 200
    assert not EmailSuppression.objects.exists()
    assert captured_suppressions == []


@pytest.mark.django_db
def test_multiple_allowed_topic_arns(client, settings, rsa_keypair, captured_suppressions):
    settings.SES_FEEDBACK_TOPIC_ARNS = [TOPIC_ARN, SECOND_TOPIC_ARN]
    private_key, cert_pem = rsa_keypair
    payload = make_notification(
        private_key,
        bounce_body(["second-topic@example.com"]),
        message_id="msg-second-topic",
        topic_arn=SECOND_TOPIC_ARN,
    )

    with patch(
        "django_ses_feedback.sns.requests.get", return_value=mock_http_response(cert_pem)
    ):
        response = post_sns(client, payload)

    assert response.status_code == 200
    assert EmailSuppression.objects.filter(email="second-topic@example.com").exists()
    assert len(captured_suppressions) == 1


@pytest.mark.django_db
def test_bad_signature_is_rejected(client, rsa_keypair, captured_suppressions):
    private_key, cert_pem = rsa_keypair
    payload = make_notification(private_key, bounce_body(["victim@example.com"]))
    # Tamper with Message after signing.
    payload["Message"] = json.dumps(bounce_body(["tampered@example.com"]))

    with patch(
        "django_ses_feedback.sns.requests.get", return_value=mock_http_response(cert_pem)
    ):
        response = post_sns(client, payload)

    assert response.status_code == 403
    assert not EmailSuppression.objects.exists()
    assert captured_suppressions == []


@pytest.mark.django_db
def test_wrong_topic_arn_is_rejected_without_fetching_cert(client, rsa_keypair):
    private_key, _ = rsa_keypair
    payload = make_notification(
        private_key,
        bounce_body(["reader@example.com"]),
        topic_arn="arn:aws:sns:eu-west-1:999999999999:other-topic",
    )

    with patch("django_ses_feedback.sns.requests.get") as get_mock:
        response = post_sns(client, payload)

    assert response.status_code == 403
    get_mock.assert_not_called()
    assert not EmailSuppression.objects.exists()


@pytest.mark.django_db
@pytest.mark.parametrize("empty_value", [[], (), ""])
def test_empty_topic_arns_setting_rejects_requests(
    client, settings, rsa_keypair, empty_value
):
    settings.SES_FEEDBACK_TOPIC_ARNS = empty_value
    private_key, _ = rsa_keypair
    payload = make_notification(private_key, bounce_body(["reader@example.com"]))

    with patch("django_ses_feedback.sns.requests.get") as get_mock:
        response = post_sns(client, payload)

    assert response.status_code == 403
    get_mock.assert_not_called()


@pytest.mark.django_db
@pytest.mark.parametrize(
    "bad_cert_url",
    [
        "http://sns.eu-west-1.amazonaws.com/SimpleNotificationService-1.pem",
        "https://evil.example.com/SimpleNotificationService-1.pem",
        "https://sns.eu-west-1.amazonaws.com.evil.com/cert.pem",
        "https://sqs.eu-west-1.amazonaws.com/cert.pem",
        "https://sns.eu-west-1.amazonaws.com/cert.txt",
        "https://sns.eu-west-1.amazonaws.com:8443/cert.pem",
        "https://user@sns.eu-west-1.amazonaws.com/cert.pem",
        "https://sns.eu-west-1.amazonaws.com/\x00.pem",
        "https://sns.eu-west-1.amazonaws.com/\r\n.pem",
    ],
)
def test_non_aws_or_malformed_signing_cert_url_rejected_and_not_fetched(
    client, rsa_keypair, bad_cert_url
):
    private_key, _ = rsa_keypair
    payload = make_notification(
        private_key,
        bounce_body(["reader@example.com"]),
        cert_url=bad_cert_url,
    )

    with patch("django_ses_feedback.sns.requests.get") as get_mock:
        response = post_sns(client, payload)

    assert response.status_code == 403
    get_mock.assert_not_called()


@pytest.mark.django_db
def test_wrong_or_empty_path_secret_returns_404(client, settings, rsa_keypair):
    private_key, _ = rsa_keypair
    payload = make_notification(private_key, bounce_body(["reader@example.com"]))

    with patch("django_ses_feedback.sns.requests.get") as get_mock:
        assert post_sns(client, payload, secret="wrong-secret").status_code == 404
        settings.SES_FEEDBACK_WEBHOOK_SECRET = ""
        assert post_sns(client, payload, secret=WEBHOOK_SECRET).status_code == 404

    get_mock.assert_not_called()


@pytest.mark.django_db
def test_get_method_is_not_allowed(client):
    assert client.get(webhook_path()).status_code == 405


@pytest.mark.django_db
def test_subscription_confirmation_fetches_aws_subscribe_url(
    client, rsa_keypair, caplog
):
    private_key, cert_pem = rsa_keypair
    payload = make_confirmation(private_key, subscribe_url=SUBSCRIBE_URL)

    def fake_get(url, **kwargs):
        if url == CERT_URL:
            return mock_http_response(cert_pem)
        if url == SUBSCRIBE_URL:
            return mock_http_response(b"<ConfirmSubscriptionResponse/>")
        raise AssertionError(f"Unexpected URL fetched: {url}")

    with caplog.at_level(logging.INFO, logger="django_ses_feedback.sns"):
        with patch(
            "django_ses_feedback.sns.requests.get", side_effect=fake_get
        ) as get_mock:
            response = post_sns(client, payload)

    assert response.status_code == 200
    assert [call.args[0] for call in get_mock.call_args_list] == [
        CERT_URL,
        SUBSCRIBE_URL,
    ]
    assert "Confirmed SNS subscription" in caplog.text
    assert "secret-token-abc123" not in caplog.text


@pytest.mark.django_db
@pytest.mark.parametrize(
    "bad_subscribe_url",
    [
        "https://evil.example.com/confirm?Token=123",
        "http://sns.eu-west-1.amazonaws.com/?Action=ConfirmSubscription",
        "https://sns.eu-west-1.amazonaws.com.evil.com/?Action=ConfirmSubscription",
    ],
)
def test_subscription_confirmation_rejects_non_aws_subscribe_url(
    client, rsa_keypair, bad_subscribe_url
):
    private_key, cert_pem = rsa_keypair
    payload = make_confirmation(private_key, subscribe_url=bad_subscribe_url)

    def fake_get(url, **kwargs):
        if url == CERT_URL:
            return mock_http_response(cert_pem)
        raise AssertionError(f"SubscribeURL should not have been fetched: {url}")

    with patch("django_ses_feedback.sns.requests.get", side_effect=fake_get) as get_mock:
        response = post_sns(client, payload)

    assert response.status_code == 403
    assert [call.args[0] for call in get_mock.call_args_list] == [CERT_URL]


@pytest.mark.django_db
def test_unsubscribe_confirmation_returns_200(client, rsa_keypair):
    private_key, cert_pem = rsa_keypair
    payload = make_confirmation(
        private_key, message_type="UnsubscribeConfirmation", message_id="sns-unsub-1"
    )

    with patch(
        "django_ses_feedback.sns.requests.get", return_value=mock_http_response(cert_pem)
    ) as get_mock:
        response = post_sns(client, payload)

    assert response.status_code == 200
    assert [call.args[0] for call in get_mock.call_args_list] == [CERT_URL]


@pytest.mark.django_db
def test_duplicate_sns_message_id_is_idempotent_uses_cached_cert_and_does_not_reemit_signal(
    client, rsa_keypair, captured_suppressions
):
    private_key, cert_pem = rsa_keypair
    payload = make_notification(
        private_key,
        bounce_body(["dup@example.com"]),
        message_id="sns-duplicate-id",
    )

    with patch(
        "django_ses_feedback.sns.requests.get", return_value=mock_http_response(cert_pem)
    ) as get_mock:
        first = post_sns(client, payload)
        second = post_sns(client, payload)

    assert first.status_code == 200
    assert second.status_code == 200
    # Second request hit the Django cache for the signing certificate.
    get_mock.assert_called_once()
    assert (
        EmailSuppression.objects.filter(sns_message_id="sns-duplicate-id").count() == 1
    )
    assert len(captured_suppressions) == 1


@pytest.mark.django_db
def test_receiver_error_rolls_back_suppression_so_retry_succeeds(client, rsa_keypair):
    private_key, cert_pem = rsa_keypair
    attempts = {"count": 0}

    def flaky_receiver(sender, email, reason, suppression, **kwargs):
        attempts["count"] += 1
        if attempts["count"] == 1:
            raise RuntimeError("transient db error")

    address_suppressed.connect(flaky_receiver)
    try:
        payload = make_notification(
            private_key,
            bounce_body(["retry@example.com"]),
            message_id="sns-retry-msg",
        )
        with patch(
            "django_ses_feedback.sns.requests.get",
            return_value=mock_http_response(cert_pem),
        ):
            with pytest.raises(RuntimeError, match="transient db error"):
                post_sns(client, payload)
            assert not EmailSuppression.objects.filter(
                email="retry@example.com"
            ).exists()

            # Retry succeeds and records the suppression cleanly.
            response = post_sns(client, payload)
            assert response.status_code == 200
            assert (
                EmailSuppression.objects.filter(email="retry@example.com").count() == 1
            )
            assert attempts["count"] == 2
    finally:
        address_suppressed.disconnect(flaky_receiver)


@pytest.mark.django_db
@pytest.mark.parametrize(
    "raw_body",
    [
        "not json",
        "[]",
        "{}",
        "[" * 2000 + "]" * 2000,
        "1" * 5000,
        json.dumps({"Type": "Unknown", "TopicArn": TOPIC_ARN}),
        json.dumps({"Type": "Notification", "TopicArn": TOPIC_ARN}),
        '{"Type":"Notification","TopicArn":"'
        + TOPIC_ARN
        + '","Message":"\\ud800","MessageId":"m1","Timestamp":"2026-11-27T12:00:00Z"}',
    ],
)
def test_malformed_requests_return_400_or_403_never_500(client, raw_body):
    with patch("django_ses_feedback.sns.requests.get") as get_mock:
        response = post_sns(client, raw_body)

    assert response.status_code in (400, 403)
    get_mock.assert_not_called()


@pytest.mark.django_db
def test_invalid_inner_ses_json_returns_400(client, rsa_keypair):
    private_key, cert_pem = rsa_keypair
    payload = make_notification(
        private_key, "this is not valid json", message_id="msg-bad-inner-json"
    )

    with patch(
        "django_ses_feedback.sns.requests.get", return_value=mock_http_response(cert_pem)
    ):
        response = post_sns(client, payload)

    assert response.status_code == 400


@pytest.mark.django_db
def test_cert_fetch_network_error_returns_503_so_sns_retries(client, rsa_keypair):
    """SNS drops most 4xx responses; a transient failure must not lose the bounce."""
    private_key, _ = rsa_keypair
    payload = make_notification(private_key, bounce_body(["reader@example.com"]))

    with patch(
        "django_ses_feedback.sns.requests.get",
        side_effect=requests.exceptions.ConnectTimeout("timed out"),
    ):
        response = post_sns(client, payload)

    assert response.status_code == 503
    assert not EmailSuppression.objects.exists()


@pytest.mark.django_db
def test_redirecting_cert_or_subscribe_url_is_rejected(client, rsa_keypair):
    private_key, cert_pem = rsa_keypair
    bounce_payload = make_notification(private_key, bounce_body(["reader@example.com"]))
    with patch(
        "django_ses_feedback.sns.requests.get",
        return_value=mock_http_response(b"", status_code=302),
    ):
        assert post_sns(client, bounce_payload).status_code == 403

    confirm_payload = make_confirmation(private_key, subscribe_url=SUBSCRIBE_URL)

    def fake_get(url, **kwargs):
        return (
            mock_http_response(cert_pem)
            if url == CERT_URL
            else mock_http_response(b"", status_code=302)
        )

    with patch("django_ses_feedback.sns.requests.get", side_effect=fake_get):
        assert post_sns(client, confirm_payload).status_code == 403


@pytest.mark.django_db
@pytest.mark.parametrize(
    ("aws_status", "body", "expected"),
    [
        (404, b"<Error><Code>InvalidParameter</Code></Error>", 400),
        (400, b"<Error><Code>ThrottlingException</Code></Error>", 502),
        (429, b"Too Many Requests", 502),
        (503, b"Service Unavailable", 502),
    ],
)
def test_subscription_confirmation_error_classification_and_token_redaction(
    client, rsa_keypair, caplog, aws_status, body, expected
):
    """Expired tokens fail fast (400); throttling and 5xx stay retryable (502) without leaking the token."""
    private_key, cert_pem = rsa_keypair
    payload = make_confirmation(private_key, subscribe_url=SUBSCRIBE_URL)
    refused = requests.Response()
    refused.status_code = aws_status
    refused._content = body
    refused.url = SUBSCRIBE_URL

    def fake_get(url, **kwargs):
        return mock_http_response(cert_pem) if url == CERT_URL else refused

    with caplog.at_level(logging.ERROR, logger="django_ses_feedback.views"):
        with patch("django_ses_feedback.sns.requests.get", side_effect=fake_get):
            response = post_sns(client, payload)

    assert response.status_code == expected
    assert "secret-token-abc123" not in caplog.text


@pytest.mark.django_db
def test_unparseable_cert_is_rejected_as_forged(client, rsa_keypair):
    private_key, _ = rsa_keypair
    payload = make_notification(private_key, bounce_body(["reader@example.com"]))

    with patch(
        "django_ses_feedback.sns.requests.get",
        return_value=mock_http_response(b"not a cert"),
    ):
        response = post_sns(client, payload)

    assert response.status_code == 403


@pytest.mark.django_db
def test_expired_signing_certificate_is_rejected(client, rsa_keypair):
    private_key, _ = rsa_keypair
    now = datetime.datetime.now(datetime.timezone.utc)
    expired_pem = _build_rsa_cert(
        private_key,
        not_before=now - datetime.timedelta(days=10),
        not_after=now - datetime.timedelta(days=1),
    )
    payload = make_notification(private_key, bounce_body(["reader@example.com"]))

    with patch(
        "django_ses_feedback.sns.requests.get",
        return_value=mock_http_response(expired_pem),
    ):
        response = post_sns(client, payload)

    assert response.status_code == 403


@pytest.mark.django_db
def test_non_rsa_cert_is_rejected(client, rsa_keypair):
    private_key, _ = rsa_keypair
    ec_key = ec.generate_private_key(ec.SECP256R1())
    subject = issuer = x509.Name(
        [x509.NameAttribute(NameOID.COMMON_NAME, "sns.eu-west-1.amazonaws.com")]
    )
    now = datetime.datetime.now(datetime.timezone.utc)
    ec_cert_pem = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(ec_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=1))
        .sign(ec_key, hashes.SHA256())
        .public_bytes(serialization.Encoding.PEM)
    )
    payload = make_notification(private_key, bounce_body(["reader@example.com"]))

    with patch(
        "django_ses_feedback.sns.requests.get",
        return_value=mock_http_response(ec_cert_pem),
    ):
        response = post_sns(client, payload)

    assert response.status_code == 403


@pytest.mark.django_db
def test_suppress_address_ignores_blank_and_oversized_emails(captured_suppressions):
    assert suppress_address("   ", EmailSuppression.Reason.BOUNCE) is None
    assert (
        suppress_address("a" * 245 + "@example.com", EmailSuppression.Reason.BOUNCE)
        is None
    )
    assert not EmailSuppression.objects.exists()
    assert captured_suppressions == []


@pytest.mark.django_db
def test_suppress_address_without_sns_message_id_creates_record_and_emits_signal(
    captured_suppressions,
):
    first = suppress_address(
        "manual@example.com", EmailSuppression.Reason.COMPLAINT, source="manual"
    )
    second = suppress_address(
        "manual@example.com", EmailSuppression.Reason.COMPLAINT, source="manual"
    )

    assert first is not None and second is not None
    assert first.pk != second.pk
    assert len(captured_suppressions) == 2


def test_email_suppression_admin_is_read_only():
    admin_instance = EmailSuppressionAdmin(EmailSuppression, AdminSite())
    request = RequestFactory().get("/admin/django_ses_feedback/emailsuppression/")

    assert admin_instance.has_add_permission(request) is False
    assert admin_instance.has_change_permission(request) is False
    assert admin_instance.has_delete_permission(request) is False


@pytest.mark.django_db
def test_migrations_and_system_checks_pass():
    out = StringIO()
    call_command(
        "makemigrations",
        "django_ses_feedback",
        "--check",
        "--dry-run",
        stdout=out,
        stderr=out,
    )
    call_command("check", stdout=out, stderr=out)
