"""Database session management and CRUD operations (async SQLAlchemy)."""
import uuid
from typing import List, Optional
from sqlalchemy import select, delete, func
from sqlalchemy.ext.asyncio import create_async_engine, AsyncSession
from sqlalchemy.orm import sessionmaker
from sqlalchemy import text as sql_text

from .config import settings
from .models import Base, Scan

engine = create_async_engine(settings.database_url, echo=False)
AsyncSessionLocal = sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)


async def init_db() -> None:
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
        # Lightweight migration: add scan_mode to pre-existing databases.
        def _add_scan_mode(sync_conn):
            inspector_result = sync_conn.execute(
                sql_text("PRAGMA table_info(scans)")
            )
            cols = [row[1] for row in inspector_result]
            if "scan_mode" not in cols:
                sync_conn.execute(sql_text(
                    "ALTER TABLE scans ADD COLUMN scan_mode VARCHAR(10) NOT NULL DEFAULT 'live'"
                ))
        await conn.run_sync(_add_scan_mode)


async def get_db() -> AsyncSession:
    async with AsyncSessionLocal() as session:
        yield session


async def create_scan(
    domain: str,
    opt_zone_transfer: bool,
    opt_dnssec: bool,
    consent_given: bool,
    requester_ip: str,
    scan_mode: str = "live",
) -> str:
    scan_id = str(uuid.uuid4())
    async with AsyncSessionLocal() as session:
        scan = Scan(
            id=scan_id,
            domain=domain,
            status="pending",
            scan_mode=scan_mode,
            opt_zone_transfer=opt_zone_transfer,
            opt_dnssec=opt_dnssec,
            consent_given=consent_given,
            requester_ip=requester_ip,
        )
        session.add(scan)
        await session.commit()
    return scan_id


async def update_scan(scan_id: str, **fields) -> None:
    async with AsyncSessionLocal() as session:
        scan = await session.get(Scan, scan_id)
        if scan:
            for k, v in fields.items():
                setattr(scan, k, v)
            await session.commit()


async def get_scan(scan_id: str) -> Optional[Scan]:
    async with AsyncSessionLocal() as session:
        return await session.get(Scan, scan_id)


async def list_scans(
    domain: Optional[str] = None, limit: int = 50, offset: int = 0
) -> List[Scan]:
    async with AsyncSessionLocal() as session:
        q = select(Scan).order_by(Scan.created_at.desc())
        if domain:
            q = q.where(Scan.domain.like(f"%{domain}%"))
        q = q.offset(offset).limit(limit)
        result = await session.execute(q)
        return list(result.scalars().all())


async def count_scans(domain: Optional[str] = None) -> int:
    async with AsyncSessionLocal() as session:
        q = select(func.count()).select_from(Scan)
        if domain:
            q = q.where(Scan.domain.like(f"%{domain}%"))
        result = await session.execute(q)
        return result.scalar() or 0


async def delete_scan(scan_id: str) -> bool:
    async with AsyncSessionLocal() as session:
        scan = await session.get(Scan, scan_id)
        if not scan:
            return False
        await session.delete(scan)
        await session.commit()
        return True
