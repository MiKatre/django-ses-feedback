from django.db import router, transaction

from .models import EmailSuppression
from .signals import address_suppressed


def suppress_address(
    email,
    reason,
    *,
    source="ses",
    sns_message_id="",
    feedback_id="",
    raw_notification=None,
):
    """Record an EmailSuppression audit entry and emit ``address_suppressed``.

    When ``sns_message_id`` is provided, repeated deliveries for the same
    ``(sns_message_id, email)`` are idempotent: the existing record is returned
    and ``address_suppressed`` is not re-sent.
    """
    normalized_email = email.strip().lower()
    if not normalized_email or len(normalized_email) > 254:
        return None

    db = router.db_for_write(EmailSuppression)
    with transaction.atomic(using=db):
        manager = EmailSuppression.objects.using(db)
        if sns_message_id:
            suppression, created = manager.get_or_create(
                sns_message_id=sns_message_id,
                email=normalized_email,
                defaults={
                    "reason": reason,
                    "source": source,
                    "feedback_id": feedback_id,
                    "raw_notification": raw_notification or {},
                },
            )
            if not created:
                return suppression
        else:
            suppression = manager.create(
                email=normalized_email,
                reason=reason,
                source=source,
                feedback_id=feedback_id,
                raw_notification=raw_notification or {},
            )

        address_suppressed.send(
            sender=EmailSuppression,
            email=normalized_email,
            reason=reason,
            suppression=suppression,
        )

    return suppression
