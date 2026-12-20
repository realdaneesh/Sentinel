from datetime import timedelta
import json
from uuid import UUID

from django.conf import settings
from django.core.management.base import BaseCommand, CommandError
from django.db.models import Count, Min
from django.utils import timezone

from ...models import OutboxEvent
from ...outbox import ACTIVE, State, prune, requeue


class Command(BaseCommand):
    help = "Inspect, recover, or prune the local telemetry outbox."

    def add_arguments(self, parser):
        actions = parser.add_subparsers(dest="action", required=True)
        for name in ("status", "retries", "dead", "cleanup"):
            command = actions.add_parser(name)
            command.add_argument("--limit", type=int, default=20)
            if name == "cleanup":
                command.add_argument("--dead", action="store_true")
                command.add_argument("--confirm", action="store_true")
        recovery = actions.add_parser("requeue")
        recovery.add_argument("event_id", type=UUID)

    def handle(self, *args, action, **options):
        now, policy = timezone.now(), settings.PORTAL_OUTBOX
        config = settings.PORTAL_SENTINEL
        events = OutboxEvent.objects.all()
        active = events.filter(state__in=ACTIVE)
        limit = options.get("limit", 20)
        if not 1 <= limit <= 1000:
            raise CommandError("Use --limit 1–1000.")
        if action == "status":
            counts = dict(events.values("state").annotate(count=Count("pk")).values_list("state", "count"))
            oldest = active.aggregate(oldest=Min("created_at"))["oldest"]
            active_count = sum(counts.get(state, 0) for state in ACTIVE)
            total = sum(counts.values())
            output = {
                "counts": {state: counts.get(state, 0) for state in State},
                "oldest_active_seconds": max(0, int((now - oldest).total_seconds())) if oldest else None,
                "active_limit": policy.max_active, "retained_limit": policy.max_total,
                "saturated": active_count >= policy.max_active or total >= policy.max_total,
                "active_binding_mismatch": active.exclude(binding=config.binding).count() if config else None,
                "expired_active": active.filter(created_at__lte=now - timedelta(seconds=policy.max_age)).count(),
                "telemetry_enabled": config is not None,
            }
        elif action in {"retries", "dead"}:
            dead = action == "dead"
            order = "finished_at" if dead else "next_attempt_at"
            output = list(events.filter(state=State.DEAD if dead else State.RETRY)
                          .order_by(order, "event_id").values(
                              "event_id", order, "attempt_count", "last_failure", "terminal_reason",
                          )[:limit])
        elif action == "requeue":
            if config is None or not requeue(options["event_id"], now, config, policy):
                raise CommandError("Event cannot be requeued. Check reason, original binding, age and capacity.")
            output = {"requeued": str(options["event_id"])}
        else:
            if options["dead"] and not options["confirm"]:
                raise CommandError("Dead-letter cleanup requires --dead --confirm after review.")
            output = {"deleted": prune(now, policy, limit, dead=options["dead"])}
        self.stdout.write(json.dumps(output, default=str))
