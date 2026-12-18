from django.urls import include, path

from employees.admin import employee_admin

urlpatterns = [
    path("admin/", employee_admin.urls),
    path("", include("employees.urls")),
]
