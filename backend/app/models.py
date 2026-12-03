"""SQLAlchemy ORM models for scan storage."""
from datetime import datetime, timezone
from sqlalchemy import (
    Column, String, Integer, Float, Boolean, DateTime,
    Text, JSON, ForeignKey, func,
)
from sqlalchemy.orm import declarative_base, relationship

Base = declarative_base()


def utcnow() -> datetime:
    """Timezone-aware UTC timestamp (datetime.utcnow is deprecated)."""
    return datetime.now(timezone.utc)


class Scan(Base):
    __tablename__ = "scans"

    id = Column(String(36), primary_key=True)
    domain = Column(String(255), nullable=False, index=True)
    status = Column(String(20), nullable=False, default="pending")  # pending|running|done|failed
    # live|demo — demo scans use fixtures and are never stored as genuine audits
    scan_mode = Column(String(10), nullable=False, default="live")
    created_at = Column(DateTime, default=utcnow)
    finished_at = Column(DateTime, nullable=True)
    duration_seconds = Column(Float, nullable=True)
    score = Column(Float, nullable=True)
    grade = Column(String(2), nullable=True)

    # Options
    opt_zone_transfer = Column(Boolean, default=True)
    opt_dnssec = Column(Boolean, default=True)
    consent_given = Column(Boolean, default=False)
    requester_ip = Column(String(45), nullable=True)

    # Results (stored as JSON blobs)
    ns_records = Column(JSON, nullable=True)
    axfr_results = Column(JSON, nullable=True)
    dnssec_results = Column(JSON, nullable=True)
    findings = Column(JSON, nullable=True)

    error_message = Column(Text, nullable=True)

    def to_summary(self) -> dict:
        return {
            "id": self.id,
            "domain": self.domain,
            "status": self.status,
            "scan_mode": self.scan_mode or "live",
            "is_demo": (self.scan_mode or "live") == "demo",
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "finished_at": self.finished_at.isoformat() if self.finished_at else None,
            "duration_seconds": self.duration_seconds,
            "score": self.score,
            "grade": self.grade,
        }

    def to_full(self) -> dict:
        base = self.to_summary()
        base.update(
            {
                "ns_records": self.ns_records,
                "axfr_results": self.axfr_results,
                "dnssec_results": self.dnssec_results,
                "findings": self.findings,
                "options": {
                    "zone_transfer": self.opt_zone_transfer,
                    "dnssec": self.opt_dnssec,
                },
                "error_message": self.error_message,
            }
        )
        return base
