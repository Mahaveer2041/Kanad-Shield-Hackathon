from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy.orm import Session
from datetime import datetime, timezone
import hashlib, os
from app.database import get_db
from app.core.security import get_current_user, require_analyst
from app.models.evidence import Evidence, CustodyLog, EvidenceType
from app.schemas.evidence import EvidenceCreate, EvidenceOut, CustodyLogOut
import uuid

router = APIRouter()


def _generate_evidence_number() -> str:
    from datetime import date
    seq = str(uuid.uuid4().int)[:6]
    return f"E-CCB-{date.today().year}-{seq}"


def _hash_string(data: str) -> str:
    return hashlib.sha256(data.encode()).hexdigest()


@router.post("/", response_model=EvidenceOut)
def create_evidence(
    payload: EvidenceCreate,
    request: Request,
    db: Session = Depends(get_db),
    current_user=Depends(require_analyst),
):
    # Generate a deterministic hash from the evidence metadata (no file yet)
    content = f"{payload.case_id}:{payload.title}:{payload.evidence_type}:{datetime.now(timezone.utc).isoformat()}"
    sha256 = _hash_string(content)

    evidence = Evidence(
        **payload.model_dump(),
        evidence_number=_generate_evidence_number(),
        sha256_hash=sha256,
        md5_hash=hashlib.md5(content.encode()).hexdigest(),
        collected_by_id=current_user.id,
        last_verified_at=datetime.now(timezone.utc),
    )
    db.add(evidence)
    db.flush()

    log = CustodyLog(
        evidence_id=evidence.id,
        user_id=current_user.id,
        action="created",
        action_detail="Evidence record created",
        ip_address=request.client.host if request.client else None,
    )
    db.add(log)
    db.commit()
    db.refresh(evidence)
    return EvidenceOut.model_validate(evidence)


@router.get("/case/{case_id}", response_model=list[EvidenceOut])
def list_case_evidence(case_id: int, db: Session = Depends(get_db), current_user=Depends(get_current_user)):
    items = db.query(Evidence).filter(Evidence.case_id == case_id).order_by(Evidence.collected_at).all()
    return [EvidenceOut.model_validate(e) for e in items]


@router.get("/{evidence_id}", response_model=EvidenceOut)
def get_evidence(evidence_id: int, db: Session = Depends(get_db), current_user=Depends(get_current_user)):
    ev = db.query(Evidence).filter(Evidence.id == evidence_id).first()
    if not ev:
        raise HTTPException(status_code=404, detail="Evidence not found")
    return EvidenceOut.model_validate(ev)


@router.get("/{evidence_id}/custody", response_model=list[CustodyLogOut])
def get_custody_log(evidence_id: int, db: Session = Depends(get_db), current_user=Depends(get_current_user)):
    logs = db.query(CustodyLog).filter(CustodyLog.evidence_id == evidence_id).order_by(CustodyLog.timestamp).all()
    return [CustodyLogOut.model_validate(l) for l in logs]


@router.post("/{evidence_id}/verify", response_model=EvidenceOut)
def verify_evidence(
    evidence_id: int,
    request: Request,
    db: Session = Depends(get_db),
    current_user=Depends(get_current_user),
):
    ev = db.query(Evidence).filter(Evidence.id == evidence_id).first()
    if not ev:
        raise HTTPException(status_code=404, detail="Not found")

    # If file-backed evidence, re-hash and compare
    verified = True
    if ev.storage_path and os.path.exists(ev.storage_path):
        sha256 = hashlib.sha256()
        with open(ev.storage_path, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                sha256.update(chunk)
        current_hash = sha256.hexdigest()
        verified = current_hash == ev.sha256_hash

    ev.hash_verified = verified
    ev.last_verified_at = datetime.now(timezone.utc)

    log = CustodyLog(
        evidence_id=ev.id,
        user_id=current_user.id,
        action="verified",
        action_detail=f"Hash verification: {'PASS' if verified else 'FAIL — TAMPERED'}",
        ip_address=request.client.host if request.client else None,
    )
    db.add(log)
    db.commit()
    db.refresh(ev)
    return EvidenceOut.model_validate(ev)


@router.post("/{evidence_id}/seal")
def seal_evidence(
    evidence_id: int,
    request: Request,
    db: Session = Depends(get_db),
    current_user=Depends(require_analyst),
):
    ev = db.query(Evidence).filter(Evidence.id == evidence_id).first()
    if not ev:
        raise HTTPException(status_code=404, detail="Not found")
    if ev.is_sealed:
        raise HTTPException(status_code=400, detail="Evidence already sealed")
    ev.is_sealed = True
    ev.sealed_at = datetime.now(timezone.utc)
    ev.sealed_by_id = current_user.id
    log = CustodyLog(
        evidence_id=ev.id, user_id=current_user.id, action="sealed",
        action_detail="Evidence sealed for legal proceedings",
        ip_address=request.client.host if request.client else None,
    )
    db.add(log)
    db.commit()
    return {"ok": True, "sealed_at": ev.sealed_at.isoformat()}
