import json
import logging
from urllib.parse import urlparse

import requests
from django.http import HttpResponse
from django.utils.crypto import constant_time_compare
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.http import require_POST

from .conf import get_webhook_secret
from .models import EmailSuppression
from .services import suppress_address
from .sns import (
    SNSMessageError,
    SNSUnavailableError,
    SNSVerificationError,
    confirm_subscription as confirm_sns_subscription,
    verify_sns_message,
)

logger = logging.getLogger(__name__)


def _extract_feedback_id(ses_notification, section):
    feedback_id = section.get("feedbackId")
    if isinstance(feedback_id, str) and feedback_id:
        return feedback_id[:255]
    mail = ses_notification.get("mail")
    if isinstance(mail, dict):
        mail_message_id = mail.get("messageId")
        if isinstance(mail_message_id, str):
            return mail_message_id[:255]
    return ""


def _suppress_recipients(ses_notification, section, recipients_key, reason, sns_message_id):
    recipients = section.get(recipients_key)
    if not isinstance(recipients, list):
        return
    feedback_id = _extract_feedback_id(ses_notification, section)
    truncated_message_id = sns_message_id[:255]
    for recipient in recipients:
        if not isinstance(recipient, dict):
            continue
        email = recipient.get("emailAddress")
        if isinstance(email, str) and email.strip():
            suppress_address(
                email,
                reason,
                source="ses",
                sns_message_id=truncated_message_id,
                feedback_id=feedback_id,
                raw_notification=ses_notification,
            )


def _handle_ses_notification(ses_notification, *, sns_message_id):
    notification_type = ses_notification.get(
        "notificationType"
    ) or ses_notification.get("eventType")

    if notification_type == "Bounce":
        bounce = ses_notification.get("bounce")
        if not isinstance(bounce, dict) or bounce.get("bounceType") != "Permanent":
            return
        _suppress_recipients(
            ses_notification,
            bounce,
            "bouncedRecipients",
            EmailSuppression.Reason.BOUNCE,
            sns_message_id,
        )
        return

    if notification_type == "Complaint":
        complaint = ses_notification.get("complaint")
        if not isinstance(complaint, dict):
            return
        if complaint.get("complaintFeedbackType") == "not-spam":
            return
        _suppress_recipients(
            ses_notification,
            complaint,
            "complainedRecipients",
            EmailSuppression.Reason.COMPLAINT,
            sns_message_id,
        )


def _is_retryable_confirmation_error(response):
    if response.status_code == 429 or response.status_code >= 500:
        return True
    if response.status_code == 400:
        try:
            return "Throttling" in response.text
        except UnicodeDecodeError:
            return False
    return False


@csrf_exempt
@require_POST
def ses_sns_notification_view(request, secret):
    """Receive Amazon SES bounce and complaint notifications via Amazon SNS."""
    expected_secret = get_webhook_secret()
    if not expected_secret or not constant_time_compare(secret, expected_secret):
        return HttpResponse(status=404)

    try:
        payload = json.loads(request.body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError, RecursionError):
        return HttpResponse("Invalid JSON body.", status=400)

    try:
        verify_sns_message(payload)
    except SNSUnavailableError as exc:
        logger.warning("SNS certificate unavailable, asking SNS to retry: %s", exc)
        return HttpResponse("Try again later.", status=503)
    except SNSVerificationError as exc:
        logger.warning("Rejected SNS notification: %s", exc)
        return HttpResponse("Forbidden.", status=403)
    except SNSMessageError as exc:
        logger.warning("Malformed SNS notification: %s", exc)
        return HttpResponse("Bad request.", status=400)

    message_type = payload["Type"]

    if message_type == "SubscriptionConfirmation":
        subscribe_url = payload["SubscribeURL"]
        host = urlparse(subscribe_url).hostname
        try:
            confirm_sns_subscription(subscribe_url)
        except SNSVerificationError as exc:
            logger.warning("Rejected SNS SubscribeURL: %s", exc)
            return HttpResponse("Forbidden.", status=403)
        except requests.exceptions.HTTPError as exc:
            retryable = (
                exc.response is None
                or _is_retryable_confirmation_error(exc.response)
            )
            status = 502 if retryable else 400
            logger.error(
                "SNS confirmation via %s failed with HTTP %s",
                host,
                exc.response.status_code if exc.response is not None else "unknown",
            )
            return HttpResponse("Failed to confirm subscription.", status=status)
        except requests.exceptions.RequestException as exc:
            logger.error(
                "Failed to confirm SNS subscription via %s (%s)",
                host,
                type(exc).__name__,
            )
            return HttpResponse("Failed to confirm subscription.", status=502)
        return HttpResponse("OK.")

    if message_type == "UnsubscribeConfirmation":
        logger.info(
            "Received SNS UnsubscribeConfirmation for %s",
            payload.get("TopicArn"),
        )
        return HttpResponse("OK.")

    if message_type == "Notification":
        try:
            ses_notification = json.loads(payload["Message"])
        except (json.JSONDecodeError, ValueError, RecursionError):
            return HttpResponse("Invalid SES notification JSON.", status=400)
        if not isinstance(ses_notification, dict):
            return HttpResponse("Invalid SES notification payload.", status=400)

        _handle_ses_notification(
            ses_notification,
            sns_message_id=payload["MessageId"],
        )
        return HttpResponse("OK.")

    return HttpResponse("Unsupported SNS message type.", status=400)
