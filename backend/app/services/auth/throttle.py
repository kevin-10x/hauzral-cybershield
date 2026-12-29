from fastapi import HTTPException, Request
from sqlalchemy import delete
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.core.security import now, throttle_key
from app.models import AuthThrottle


def throttle(
    request: Request,
    db: Session,
    settings: Settings,
    action: str,
    subject: str,
    limit: int = 12,
    seconds: int = 300,
    ip_limit: int = 60,
):
    # Separate committed transaction: failed authentication must not roll back counters.
    # Only the authenticated reverse proxy's client address is used (no raw XFF parsing).
    ip = request.client.host if request.client else "unknown"
    epoch = int(now().timestamp())
    window = (epoch // seconds) * seconds
    exceeded = False
    with Session(request.app.state.throttle_engine) as counters, counters.begin():
        entries = [(f"{action}:ip", ip, ip_limit), (f"{action}:subject", subject, limit)]
        for scope, value, cap in entries:
            statement = insert(AuthThrottle).values(
                key=throttle_key(settings, scope, value),
                window=window,
                count=1,
            )
            statement = statement.on_conflict_do_update(
                index_elements=[AuthThrottle.key, AuthThrottle.window],
                set_={"count": AuthThrottle.count + 1},
                where=AuthThrottle.count < cap,
            ).returning(AuthThrottle.count)
            if counters.execute(statement).scalar_one_or_none() is None:
                exceeded = True
        # Old counters contain keyed hashes only and are removed on activity.
        counters.execute(delete(AuthThrottle).where(AuthThrottle.window < epoch - 7200))
    if exceeded:
        raise HTTPException(
            429, "Too many requests", headers={"Retry-After": str(window + seconds - epoch)}
        )
