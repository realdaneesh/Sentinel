import time

from django.conf import settings
from django.contrib.auth.decorators import login_required
from django.contrib.auth.views import LoginView
from django.core.cache import cache
from django.core.exceptions import PermissionDenied
from django.shortcuts import render
from django.views.decorators.cache import never_cache
from django.views.decorators.debug import sensitive_variables

from .browser import recognize, set_recognition_cookie
from .forms import EmployeeLoginForm
from .models import Employee
from .outcomes import LoginOutcome, employee_login_observed
from .telemetry import handle_outcome


class EmployeeLoginView(LoginView):
    template_name = "employees/login.html"
    authentication_form = EmployeeLoginForm
    next_page = "employees:dashboard"

    @sensitive_variables("replacement")
    def dispatch(self, request, *args, **kwargs):
        self.device_id, replacement = recognize(request) if request.method in {"GET", "POST"} else (None, None)
        response = super().dispatch(request, *args, **kwargs)
        if replacement is not None:
            set_recognition_cookie(response, replacement)
        return response

    def post(self, request, *args, **kwargs):
        window = settings.EMPLOYEE_LOGIN_WINDOW
        bucket, elapsed = divmod(int(time.time()), window)
        peer = request.META.get("REMOTE_ADDR", "unknown")
        key = f"employee-login:{peer}:{bucket}"
        if not cache.add(key, 1, timeout=window + 1):
            try:
                count = cache.incr(key)
            except ValueError:
                # A bounded development cache can evict a bucket between operations.
                cache.add(key, 1, timeout=window + 1)
            else:
                if count > settings.EMPLOYEE_LOGIN_LIMIT:
                    response = self.render_to_response(
                        self.get_context_data(form=self.get_form_class()(), throttled=True),
                        status=429,
                    )
                    response["Retry-After"] = str(window - elapsed)
                    return response
        return super().post(request, *args, **kwargs)

    def form_valid(self, form):
        self.observe_outcome(employee_id=form.get_user().employee_id, succeeded=True)
        return super().form_valid(form)

    def form_invalid(self, form):
        username = form.cleaned_data.get("username")
        if username and form.cleaned_data.get("password"):
            started = time.monotonic()
            employee_id = Employee.objects.filter(
                username=username, is_staff=False, is_superuser=False,
            ).values_list("employee_id", flat=True).first()
            self.observe_outcome(employee_id=employee_id, succeeded=False)
            config = settings.PORTAL_SENTINEL
            if config is not None:
                # Known and unknown failures share a response floor in the demo.
                remaining = settings.PORTAL_FAILURE_RESPONSE_FLOOR - (time.monotonic() - started)
                if remaining > 0:
                    time.sleep(remaining)
        return super().form_invalid(form)

    def observe_outcome(self, *, employee_id, succeeded):
        outcome = LoginOutcome(employee_id=employee_id, succeeded=succeeded)
        handle_outcome(outcome, settings.PORTAL_SENTINEL, peer=self.request.META.get("REMOTE_ADDR"),
                       policy=settings.PORTAL_OUTBOX, device_id=self.device_id)
        employee_login_observed.send_robust(sender=EmployeeLoginView, outcome=outcome)


@never_cache
@login_required
def dashboard(request):
    if request.user.is_staff or request.user.is_superuser:
        raise PermissionDenied
    return render(request, "employees/dashboard.html", {"employee": request.user})
