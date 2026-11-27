from django.conf import settings


def get_webhook_secret():
    secret = getattr(settings, "SES_FEEDBACK_WEBHOOK_SECRET", "")
    return secret if isinstance(secret, str) else ""


def normalize_topic_arns(raw):
    if isinstance(raw, str):
        return (raw,) if raw else ()
    if isinstance(raw, (list, tuple, set, frozenset)):
        return tuple(arn for arn in raw if isinstance(arn, str) and arn)
    return ()


def get_allowed_topic_arns():
    return normalize_topic_arns(getattr(settings, "SES_FEEDBACK_TOPIC_ARNS", ()))
