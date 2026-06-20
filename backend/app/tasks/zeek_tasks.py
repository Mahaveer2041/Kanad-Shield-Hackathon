"""
Celery task: run Zeek analysis on a session's PCAP.
"""
import logging
from app.celery_app import celery_app
from app.database import SessionLocal
from app.models.packet_flow import CaptureSession
from app.capture.zeek_runner import run_zeek_on_pcap
from app.config import settings

logger = logging.getLogger(__name__)


@celery_app.task(bind=True, name="app.tasks.zeek_tasks.run_zeek_task")
def run_zeek_task(self, session_id: int):
    db = SessionLocal()
    try:
        session = db.query(CaptureSession).filter(CaptureSession.id == session_id).first()
        if not session or not session.pcap_storage_path:
            logger.error(f"Session {session_id} not found or no PCAP path")
            return {"error": "Session or PCAP not found"}

        logger.info(f"Starting Zeek analysis for session {session_id}: {session.pcap_storage_path}")
        result = run_zeek_on_pcap(
            pcap_path=session.pcap_storage_path,
            session_id=session_id,
            cache_dir=settings.pcap_storage_path,
        )

        if "error" in result:
            logger.error(f"Zeek failed for session {session_id}: {result['error']}")
            return result

        summary = result.get("_summary", {})
        logger.info(
            f"Zeek complete for session {session_id}: "
            f"{summary.get('connections')} conns, "
            f"{summary.get('dns_queries')} dns, "
            f"{summary.get('http_transactions')} http, "
            f"{summary.get('weird_events')} weird, "
            f"{summary.get('notices')} notices"
        )
        return {"session_id": session_id, "status": "complete", **summary}

    except Exception as e:
        logger.exception(f"Zeek task failed for session {session_id}: {e}")
        raise self.retry(exc=e, countdown=30, max_retries=1)
    finally:
        db.close()
