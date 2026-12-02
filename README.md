# django-ses-feedback

Verified Amazon SNS webhook, read-only suppression audit log, and Django signal for Amazon SES permanent bounces and spam complaints.

Designed to pair with `django-anymail`'s `amazon_ses` backend: `anymail` handles sending, while `django-ses-feedback` handles SNS feedback notifications cleanly.

## Features

- Verifies SNS cryptographic signatures (`SignatureVersion` 1 and 2) against currently valid AWS signing certificates hosted on `https://sns.<region>.amazonaws.com/*.pem` (cached in Django's default cache).
- Enforces a path secret (`SES_FEEDBACK_WEBHOOK_SECRET`, returns `404` on mismatch/empty) and a `TopicArn` allow-list (`SES_FEEDBACK_TOPIC_ARNS`, returns `403` on mismatch/empty).
- Returns `503` when the SNS signing certificate cannot be fetched transiently so SNS retries instead of dropping bounces.
- Automatically confirms `SubscriptionConfirmation` requests whose `SubscribeURL` is hosted on `sns.<region>.amazonaws.com`.
- Filters to permanent bounces (`bounceType == "Permanent"`) and complaints (excluding `not-spam` reports); ignores transient/undetermined bounces and delivery events.
- Records an idempotent, read-only `EmailSuppression` audit entry per `(sns_message_id, email)` and emits `address_suppressed` inside the same database transaction.

## Requirements

- Python 3.9+
- Django 3.2+
- PostgreSQL or SQLite (uses a partial unique constraint on `(sns_message_id, email)`)
- `cryptography`, `requests>=2.25`

## Installation

Pin a git tag in your project:

```toml
# pyproject.toml (uv / pip)
dependencies = [
    "django-ses-feedback @ git+https://github.com/MiKatre/django-ses-feedback.git@v0.2.0",
]
```

```toml
# Pipfile
[packages]
django-ses-feedback = {git = "https://github.com/MiKatre/django-ses-feedback.git", ref = "v0.2.0"}
```

## Setup

1. Add the app to `INSTALLED_APPS` and run migrations:

```python
INSTALLED_APPS = [
    # ...
    "django_ses_feedback",
]
```

```bash
python manage.py migrate django_ses_feedback
```

2. Configure settings (if either is empty, requests are rejected):

```python
SES_FEEDBACK_WEBHOOK_SECRET = env("SES_FEEDBACK_WEBHOOK_SECRET", default="")
SES_FEEDBACK_TOPIC_ARNS = env.list("SES_FEEDBACK_TOPIC_ARNS", default=[])
```

3. Mount the URL (use the canonical host without redirects, e.g. `https://www.example.com/...`):

```python
from django.urls import include, path

urlpatterns = [
    # ...
    path("ses/", include("django_ses_feedback.urls")),
]
```

This exposes `POST /ses/notifications/<SES_FEEDBACK_WEBHOOK_SECRET>/` (URL name `django_ses_feedback:notifications`).

4. Connect a receiver to `address_suppressed` in your app's `AppConfig.ready()` to unsubscribe the address in your own models:

```python
from django.dispatch import receiver
from django_ses_feedback.signals import address_suppressed


@receiver(address_suppressed)
def handle_ses_suppression(sender, email, reason, suppression, **kwargs):
    # Unsubscribe `email` across your project's subscriber/user models.
    # Runs inside the same atomic transaction as EmailSuppression creation
    # when writing to the same database connection.
    unsubscribe_address_in_place(email)
```

> **Tip:** Send one recipient per message when sending newsletters or notifications so SES complaint feedback identifies the complainant unambiguously.

## Wiring AWS SES -> SNS

1. Create a **dedicated** Standard SNS topic in the same region as SES (e.g. `eu-west-1`) and add its ARN to `SES_FEEDBACK_TOPIC_ARNS`.
2. **Restrict the topic's access policy** so only `ses.amazonaws.com` for your AWS account (and source identity/configuration set ARN) has `sns:Publish` permission. SNS signature verification proves a message came from your topic; the topic policy ensures only SES can publish to it.
3. Generate a random secret (`openssl rand -hex 32`), set `SES_FEEDBACK_WEBHOOK_SECRET`, and deploy.
4. Add an HTTPS subscription on the SNS topic pointing to `https://<your-canonical-host>/ses/notifications/<secret>/` with **Enable raw message delivery** left unchecked. The endpoint confirms the subscription automatically.
5. In Amazon SES -> Verified identities -> Notifications -> Feedback notifications, attach the SNS topic to **Bounce feedback** and **Complaint feedback** (or attach it to a Configuration Set event destination).

## Development

```bash
uv run --no-project --python 3.9 --with-editable '.[dev]' --with 'Django<5' pytest
uv run --no-project --python 3.12 --with-editable '.[dev]' --with 'Django<6' pytest
```
