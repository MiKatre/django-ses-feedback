from django.db import models


class EmailSuppression(models.Model):
    class Reason(models.TextChoices):
        BOUNCE = "bounce", "Bounce"
        COMPLAINT = "complaint", "Complaint"

    email = models.EmailField(db_index=True)
    reason = models.CharField(max_length=20, choices=Reason.choices)
    source = models.CharField(max_length=32, default="ses")
    sns_message_id = models.CharField(max_length=255, blank=True, db_index=True)
    feedback_id = models.CharField(max_length=255, blank=True)
    raw_notification = models.JSONField(default=dict, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-created_at"]
        constraints = [
            models.UniqueConstraint(
                fields=["sns_message_id", "email"],
                condition=~models.Q(sns_message_id=""),
                name="ses_feedback_unique_suppression_per_sns_message",
            ),
        ]

    def __str__(self):
        return f"{self.email} ({self.reason}, {self.source})"
