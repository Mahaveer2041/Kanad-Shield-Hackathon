import glob
import logging
from pathlib import Path
from fastapi import APIRouter, Depends, BackgroundTasks, HTTPException
from app.core.security import get_current_user
from app.config import settings

router = APIRouter()
logger = logging.getLogger(__name__)

_training_status = {"running": False, "last_result": None, "error": None}


@router.get("/status")
def ml_status(current_user=Depends(get_current_user)):
    from app.ml.anomaly_detector import get_detector
    from app.ml.classifier import get_classifier

    det = get_detector()
    clf = get_classifier()
    model_dir = Path(settings.ml_models_path)

    models = {}
    for name in ["isolation_forest", "lof", "random_forest", "if_scaler", "lof_scaler", "rf_scaler", "label_encoder"]:
        p = model_dir / f"{name}.joblib"
        models[name] = {"exists": p.exists(), "size_kb": round(p.stat().st_size / 1024) if p.exists() else 0}

    return {
        "isolation_forest_loaded": det.if_model is not None,
        "lof_loaded": det.lof_model is not None,
        "classifier_loaded": clf.model is not None,
        "classifier_classes": list(clf.encoder.classes_) if clf.encoder else [],
        "behavioral_profiles": det.profiler.profile_count(),
        "model_files": models,
        "training": _training_status,
        "dataset_csvs": glob.glob(str(Path("ml_datasets") / "*ISCX*.csv")),
    }


@router.post("/train")
def train_models(
    background_tasks: BackgroundTasks,
    current_user=Depends(get_current_user),
):
    if _training_status["running"]:
        raise HTTPException(status_code=409, detail="Training already in progress")

    csv_paths = (
        glob.glob("ml_datasets/*ISCX*.csv") +
        glob.glob("ml_datasets/*Friday*.csv") +
        glob.glob("ml_datasets/*Monday*.csv")
    )
    csv_paths = sorted(set(csv_paths))

    if not csv_paths:
        raise HTTPException(
            status_code=422,
            detail="No CIC-IDS2017 CSV files found in backend/ml_datasets/. "
                   "Download from https://www.unb.ca/cic/datasets/ids-2017.html"
        )

    background_tasks.add_task(_run_training, csv_paths)
    return {"message": f"Training started on {len(csv_paths)} CSV files", "files": [Path(p).name for p in csv_paths]}


def _run_training(csv_paths: list):
    global _training_status
    _training_status = {"running": True, "last_result": None, "error": None}
    try:
        from app.ml.cicids_trainer import train
        result = train(csv_paths)
        _training_status = {"running": False, "last_result": result, "error": None}
        logger.info(f"ML training complete: {result}")
    except Exception as e:
        logger.error(f"ML training failed: {e}", exc_info=True)
        _training_status = {"running": False, "last_result": None, "error": str(e)}
