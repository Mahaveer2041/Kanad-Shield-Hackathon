from app.celery_app import celery_app
import logging
logger = logging.getLogger(__name__)

@celery_app.task(name="app.tasks.ml_tasks.train_models")
def train_models(csv_paths: list):
    from app.ml.trainer import train_from_cicids
    result = train_from_cicids(csv_paths)
    logger.info(f"Model training complete: {result}")
    return result
