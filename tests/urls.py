from django.urls import include, path

urlpatterns = [
    path("ses/", include("django_ses_feedback.urls")),
]
