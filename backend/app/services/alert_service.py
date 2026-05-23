from __future__ import annotations

from datetime import datetime

from sqlalchemy.orm import Session

from app.models import Alert


def create_alert(
    db: Session,
    title: str,
    description: str,
    severity: str,
    module: str,
    related_ioc: str | None = None,
) -> Alert:
    alert = Alert(
        title=title,
        description=description,
        severity=severity,
        module=module,
        related_ioc=related_ioc,
        status="abierta",
    )
    db.add(alert)
    db.commit()
    db.refresh(alert)
    return alert


def resolve_alert(db: Session, alert: Alert) -> Alert:
    alert.status = "resuelta"
    alert.resolved_at = datetime.utcnow()
    db.add(alert)
    db.commit()
    db.refresh(alert)
    return alert

