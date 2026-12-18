from getpass import getpass

from django.contrib.auth.password_validation import validate_password
from django.core.exceptions import ValidationError
from django.core.management.base import BaseCommand, CommandError
from django.db import IntegrityError

from employees.models import Employee


class Command(BaseCommand):
    help = "Provision an ordinary employee and prompt privately for their initial password."

    def add_arguments(self, parser):
        parser.add_argument("--username", required=True)
        parser.add_argument("--display-name", required=True)
        parser.add_argument("--department", default="")

    def handle(self, *args, **options):
        employee = Employee(
            username=Employee.normalize_username(options["username"].strip()),
            display_name=options["display_name"].strip(),
            department=options["department"].strip(),
        )
        try:
            employee.full_clean(exclude=["password"])
        except ValidationError as exc:
            raise CommandError("; ".join(exc.messages)) from None

        password = getpass("Employee password: ")
        if password != getpass("Confirm password: "):
            raise CommandError("Passwords do not match.")
        try:
            validate_password(password, employee)
        except ValidationError as exc:
            raise CommandError("; ".join(exc.messages)) from None

        employee.set_password(password)
        try:
            employee.save(force_insert=True)
        except IntegrityError:
            raise CommandError("An employee with that username already exists.") from None
        self.stdout.write(self.style.SUCCESS(f"Created employee {employee.employee_id}"))
