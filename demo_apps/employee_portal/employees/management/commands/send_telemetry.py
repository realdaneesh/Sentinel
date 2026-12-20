import signal
from threading import Event
from time import monotonic

from django.conf import settings
from django.core.management.base import BaseCommand, CommandError
from django.db import DatabaseError, close_old_connections
from django.utils import timezone

from ...delivery_worker import deliver_one
from ...outbox import logger, prune


class Command(BaseCommand):
    help = "Deliver queued employee telemetry in an independent process."

    def add_arguments(self, parser):
        parser.add_argument("--once", action="store_true", help="Run one bounded pass and exit.")
        parser.add_argument("--poll", type=float, default=1, help="Seconds between passes (0.1–60).")
        parser.add_argument("--batch-size", type=int, default=20, help="Maximum claims per pass (1–100).")

    def handle(self, *args, once, poll, batch_size, **options):
        if not 0.1 <= poll <= 60 or not 1 <= batch_size <= 100:
            raise CommandError("Use --poll 0.1–60 and --batch-size 1–100.")
        config, policy = settings.PORTAL_SENTINEL, settings.PORTAL_OUTBOX
        if config is None:
            raise CommandError("Telemetry is disabled. Set PORTAL_SENTINEL_ENABLED=1 and its binding.")
        stopping = Event()

        def stop(*_):
            stopping.set()

        previous = {sig: signal.signal(sig, stop) for sig in (signal.SIGINT, signal.SIGTERM)}
        next_cleanup = 0
        try:
            while not stopping.is_set():
                close_old_connections()
                try:
                    if monotonic() >= next_cleanup:
                        prune(timezone.now(), policy, batch_size)
                        next_cleanup = monotonic() + 60
                    for _ in range(batch_size):
                        if stopping.is_set():
                            break
                        found, attempted = deliver_one(config, policy)
                        if not found:
                            break
                        if attempted:
                            stopping.wait(0.25)
                except DatabaseError:
                    logger.warning("outbox_worker_database_error")
                    if once:
                        raise CommandError("Outbox database operation failed. Check the portal database.") from None
                if once:
                    break
                stopping.wait(poll)
        finally:
            for sig, handler in previous.items():
                signal.signal(sig, handler)
