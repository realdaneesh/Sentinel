from django.contrib.admin import AdminSite
from django.contrib.auth.admin import UserAdmin

from .forms import EmployeeChangeForm, EmployeeCreationForm, PortalAdminLoginForm
from .models import Employee


class EmployeeAdminSite(AdminSite):
    site_header = "Employee portal administration"
    site_title = "Employee portal admin"
    login_form = PortalAdminLoginForm

    def has_permission(self, request):
        return super().has_permission(request) and request.user.is_superuser


class EmployeeAdmin(UserAdmin):
    add_form = EmployeeCreationForm
    form = EmployeeChangeForm
    list_display = ("username", "display_name", "department", "is_active", "is_staff")
    list_filter = ("is_active", "is_staff")
    search_fields = ("username", "display_name", "department")
    readonly_fields = ("employee_id", "is_staff", "is_superuser", "date_joined", "last_login")
    fieldsets = (
        (None, {"fields": ("username", "password")}),
        ("Employee", {"fields": ("employee_id", "display_name", "department")}),
        ("Access", {"fields": ("is_active", "is_staff", "is_superuser")}),
        ("Dates", {"fields": ("date_joined", "last_login")}),
    )
    add_fieldsets = (
        (None, {"fields": ("username", "display_name", "department", "password1", "password2")}),
    )

    def has_delete_permission(self, request, obj=None):
        return False


employee_admin = EmployeeAdminSite(name="admin")
employee_admin.register(Employee, EmployeeAdmin)
