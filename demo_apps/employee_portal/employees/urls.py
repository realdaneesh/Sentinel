from django.contrib.auth.views import LogoutView
from django.urls import path
from django.views.generic import RedirectView

from .views import EmployeeLoginView, dashboard

app_name = "employees"

urlpatterns = [
    path("", RedirectView.as_view(pattern_name="employees:dashboard"), name="home"),
    path("login/", EmployeeLoginView.as_view(), name="login"),
    path("dashboard/", dashboard, name="dashboard"),
    path("logout/", LogoutView.as_view(), name="logout"),
]
