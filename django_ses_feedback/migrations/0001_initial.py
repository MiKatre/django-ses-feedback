from django.db import migrations, models


class Migration(migrations.Migration):

    initial = True

    dependencies = []

    operations = [
        migrations.CreateModel(
            name="EmailSuppression",
            fields=[
                (
                    "id",
                    models.BigAutoField(
                        auto_created=True,
                        primary_key=True,
                        serialize=False,
                        verbose_name="ID",
                    ),
                ),
                ("email", models.EmailField(db_index=True, max_length=254)),
                (
                    "reason",
                    models.CharField(
                        choices=[("bounce", "Bounce"), ("complaint", "Complaint")],
                        max_length=20,
                    ),
                ),
                ("source", models.CharField(default="ses", max_length=32)),
                (
                    "sns_message_id",
                    models.CharField(blank=True, db_index=True, max_length=255),
                ),
                ("feedback_id", models.CharField(blank=True, max_length=255)),
                ("raw_notification", models.JSONField(blank=True, default=dict)),
                ("created_at", models.DateTimeField(auto_now_add=True)),
            ],
            options={
                "ordering": ["-created_at"],
            },
        ),
        migrations.AddConstraint(
            model_name="emailsuppression",
            constraint=models.UniqueConstraint(
                condition=models.Q(("sns_message_id", ""), _negated=True),
                fields=("sns_message_id", "email"),
                name="ses_feedback_unique_suppression_per_sns_message",
            ),
        ),
    ]
