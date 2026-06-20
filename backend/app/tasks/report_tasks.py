from app.celery_app import celery_app
import logging
logger = logging.getLogger(__name__)

@celery_app.task(name="app.tasks.report_tasks.generate_report")
def generate_report(case_id: int, user_id: int):
    logger.info(f"Report generation queued for case {case_id}")
