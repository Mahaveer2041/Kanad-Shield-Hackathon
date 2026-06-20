from app.celery_app import celery_app
import logging
logger = logging.getLogger(__name__)

@celery_app.task(name="app.tasks.detection_tasks.run_detection")
def run_detection(flow_ids: list):
    logger.info(f"Detection queued for {len(flow_ids)} flows")
