from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session
from datetime import datetime, timezone
from app.database import get_db
from app.core.security import get_current_user, require_investigator
from app.models.case import Case, CaseNote, CaseStatus
from app.schemas.case import CaseCreate, CaseOut, CaseUpdate, CaseNoteCreate, CaseNoteOut
import uuid

router = APIRouter()


def _generate_case_number() -> str:
    from datetime import date
    seq = str(uuid.uuid4().int)[:6]
    return f"CCB-{date.today().year}-{seq}"


@router.post("/", response_model=CaseOut)
def create_case(
    payload: CaseCreate,
    db: Session = Depends(get_db),
    current_user=Depends(require_investigator),
):
    case = Case(
        **payload.model_dump(),
        case_number=_generate_case_number(),
        created_by_id=current_user.id,
    )
    db.add(case)
    db.commit()
    db.refresh(case)
    result = CaseOut.model_validate(case)
    result.alert_count = len(case.alerts)
    result.evidence_count = len(case.evidence_items)
    return result


@router.get("/", response_model=list[CaseOut])
def list_cases(
    status: CaseStatus = None,
    db: Session = Depends(get_db),
    current_user=Depends(get_current_user),
):
    q = db.query(Case)
    if status:
        q = q.filter(Case.status == status)
    cases = q.order_by(Case.created_at.desc()).limit(100).all()
    results = []
    for c in cases:
        out = CaseOut.model_validate(c)
        out.alert_count = len(c.alerts)
        out.evidence_count = len(c.evidence_items)
        results.append(out)
    return results


@router.get("/{case_id}", response_model=CaseOut)
def get_case(case_id: int, db: Session = Depends(get_db), current_user=Depends(get_current_user)):
    case = db.query(Case).filter(Case.id == case_id).first()
    if not case:
        raise HTTPException(status_code=404, detail="Case not found")
    out = CaseOut.model_validate(case)
    out.alert_count = len(case.alerts)
    out.evidence_count = len(case.evidence_items)
    return out


@router.patch("/{case_id}", response_model=CaseOut)
def update_case(
    case_id: int,
    payload: CaseUpdate,
    db: Session = Depends(get_db),
    current_user=Depends(require_investigator),
):
    case = db.query(Case).filter(Case.id == case_id).first()
    if not case:
        raise HTTPException(status_code=404, detail="Case not found")
    for field, value in payload.model_dump(exclude_none=True).items():
        setattr(case, field, value)
    if payload.status == CaseStatus.closed:
        case.closed_at = datetime.now(timezone.utc)
    db.commit()
    db.refresh(case)
    out = CaseOut.model_validate(case)
    out.alert_count = len(case.alerts)
    out.evidence_count = len(case.evidence_items)
    return out


@router.post("/{case_id}/notes", response_model=CaseNoteOut)
def add_note(
    case_id: int,
    payload: CaseNoteCreate,
    db: Session = Depends(get_db),
    current_user=Depends(get_current_user),
):
    if not db.query(Case).filter(Case.id == case_id).first():
        raise HTTPException(status_code=404, detail="Case not found")
    note = CaseNote(case_id=case_id, author_id=current_user.id, content=payload.content)
    db.add(note)
    db.commit()
    db.refresh(note)
    return CaseNoteOut.model_validate(note)


@router.get("/{case_id}/notes", response_model=list[CaseNoteOut])
def get_notes(case_id: int, db: Session = Depends(get_db), current_user=Depends(get_current_user)):
    notes = db.query(CaseNote).filter(CaseNote.case_id == case_id).order_by(CaseNote.created_at).all()
    return [CaseNoteOut.model_validate(n) for n in notes]


@router.post("/{case_id}/link-session/{session_id}")
def link_session(
    case_id: int,
    session_id: int,
    db: Session = Depends(get_db),
    current_user=Depends(require_investigator),
):
    from app.models.packet_flow import CaptureSession
    case = db.query(Case).filter(Case.id == case_id).first()
    session = db.query(CaptureSession).filter(CaptureSession.id == session_id).first()
    if not case or not session:
        raise HTTPException(status_code=404, detail="Case or session not found")
    if session not in case.sessions:
        case.sessions.append(session)
        db.commit()
    return {"ok": True}
