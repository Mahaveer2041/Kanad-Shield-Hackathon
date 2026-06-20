from celery import Celery
from app.config import settings

celery_app = Celery(
    "netforensics",
    broker=settings.redis_url,
    backend=settings.redis_url,
    include=[
        "app.tasks.pcap_tasks",
        "app.tasks.detection_tasks",
        "app.tasks.ml_tasks",
        "app.tasks.report_tasks",
        "app.tasks.zeek_tasks",
    ],
)

celery_app.conf.update(
    task_serializer="json",
    result_serializer="json",
    accept_content=["json"],
    timezone="UTC",
    enable_utc=True,
    task_track_started=True,
    task_acks_late=True,
    worker_prefetch_multiplier=1,
    task_routes={
        "app.tasks.pcap_tasks.*": {"queue": "pcap"},
        "app.tasks.detection_tasks.*": {"queue": "detection"},
        "app.tasks.ml_tasks.*": {"queue": "ml"},
        "app.tasks.report_tasks.*": {"queue": "reports"},
        "app.tasks.zeek_tasks.*": {"queue": "pcap"},
    },
)
