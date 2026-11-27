from django.urls import path

from . import views

app_name = "django_ses_feedback"

urlpatterns = [
    path(
        "notifications/<str:secret>/",
        views.ses_sns_notification_view,
        name="notifications",
    ),
]
