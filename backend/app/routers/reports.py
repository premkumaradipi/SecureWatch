from fastapi import APIRouter, Depends
from fastapi.responses import Response
from sqlalchemy.orm import Session

from ..database import get_db
from ..models import User
from ..services.report_service import csv_report, pdf_report, summary
from ..utils.security import get_current_user


router = APIRouter(prefix="/api/reports", tags=["Reports"])


@router.get("/summary")
def report_summary(db: Session = Depends(get_db), _user: User = Depends(get_current_user)):
    return summary(db)


@router.get("/export/csv")
def export_csv(db: Session = Depends(get_db), _user: User = Depends(get_current_user)):
    return Response(content=csv_report(db), media_type="text/csv",
                    headers={"Content-Disposition": 'attachment; filename="securewatch-report.csv"'})


@router.get("/export/pdf")
def export_pdf(db: Session = Depends(get_db), _user: User = Depends(get_current_user)):
    return Response(content=pdf_report(db), media_type="application/pdf",
                    headers={"Content-Disposition": 'attachment; filename="securewatch-report.pdf"'})
