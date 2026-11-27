from django.contrib import admin

from .models import EmailSuppression


@admin.register(EmailSuppression)
class EmailSuppressionAdmin(admin.ModelAdmin):
    list_display = (
        "email",
        "reason",
        "source",
        "sns_message_id",
        "feedback_id",
        "created_at",
    )
    list_filter = ("reason", "source", "created_at")
    search_fields = ("email", "sns_message_id", "feedback_id")
    readonly_fields = (
        "email",
        "reason",
        "source",
        "sns_message_id",
        "feedback_id",
        "raw_notification",
        "created_at",
    )

    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return False

    def has_delete_permission(self, request, obj=None):
        return False
