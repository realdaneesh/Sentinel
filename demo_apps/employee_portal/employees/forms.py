from django.contrib.admin.forms import AdminAuthenticationForm
from django.contrib.auth.forms import AuthenticationForm, UserChangeForm, UserCreationForm

from .models import Employee


class EmployeeLoginForm(AuthenticationForm):
    error_messages = {
        "invalid_login": "The username or password is incorrect.",
        "inactive": "The username or password is incorrect.",
    }

    def confirm_login_allowed(self, user):
        if user.is_staff or user.is_superuser:
            raise self.get_invalid_login_error()
        super().confirm_login_allowed(user)


class PortalAdminLoginForm(AdminAuthenticationForm):
    def confirm_login_allowed(self, user):
        super().confirm_login_allowed(user)
        if not user.is_superuser:
            raise self.get_invalid_login_error()


class EmployeeCreationForm(UserCreationForm):
    class Meta(UserCreationForm.Meta):
        model = Employee
        fields = ("username", "display_name", "department")


class EmployeeChangeForm(UserChangeForm):
    class Meta(UserChangeForm.Meta):
        model = Employee
