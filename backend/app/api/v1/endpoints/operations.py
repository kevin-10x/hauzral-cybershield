"""Tenant-scoped lab workflows. Every transition appends one immutable snapshot."""

from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field, StrictBool
from sqlalchemy import and_, select

from app.api.dependencies import Actor, Config, Db, browser_mutation
from app.core.security import audit, now
from app.db.tenant import set_identity
from app.models import (
    AuthSession,
    IntelligenceMatch,
    Membership,
    SecurityAlert,
    User,
    VulnerabilityAssessment,
    VulnerabilityFinding,
)
from app.models.operations import journal as log
from app.services import billing, content_review
from app.services.auth.throttle import throttle
from app.services.organizations.core import authorize

router = APIRouter(prefix="/organizations/{organization_id}/operations", tags=["Operations"])
sources = {"alert": SecurityAlert, "match": IntelligenceMatch}
fields = {
    "alert": "asset_id rule_id rule_version matched_count",
    "match": "asset_id indicator_id event_id fixture_type",
}
admins = {"owner", "admin"}


class Posture(BaseModel):
    model_config = ConfigDict(extra="forbid")
    public_storage: StrictBool
    wildcard_admin: StrictBool
    privileged: StrictBool
    root_user: StrictBool
    mutable_image: StrictBool
    host_network: StrictBool


class Command(BaseModel):
    model_config = ConfigDict(extra="forbid")
    action: str = Field(pattern="^[a-z_]{2,40}$")
    confirm: StrictBool
    record_id: UUID | None = None
    version: int = Field(default=0, ge=0, le=199, strict=True)
    choice: str = Field(default="", max_length=120)
    factor: str = Field(default="", max_length=6)
    message: content_review.Message | None = None
    digest: str | None = Field(default=None, pattern="^[0-9a-f]{64}$")
    posture: Posture | None = None


def require(test, status=409):
    if not test:
        raise HTTPException(status, "Operation unavailable or stale. Refresh and review.")


def latest(db, org):
    return (
        db.execute(
            select(log)
            .where(log.c.organization_id == org)
            .distinct(log.c.record_id)
            .order_by(log.c.record_id, log.c.version.desc())
        )
        .mappings()
        .all()
    )


def members(db, org):
    return {
        str(k): n
        for k, n in db.execute(
            select(User.id, User.full_name)
            .join(Membership, Membership.user_id == User.id)
            .where(
                Membership.organization_id == org,
                User.active,
                Membership.role_name.in_(["owner", "admin", "analyst"]),
            )
        )
    }


def evidence(db, org):
    result = {}
    for kind, model in sources.items():
        for row in db.scalars(
            select(model).where(model.organization_id == org).order_by(model.id).limit(100)
        ):
            result[kind + ":" + str(row.id)] = {
                k: str(getattr(row, k)) for k in fields[kind].split()
            }
    # A finding belongs to an assessment, which owns the asset reference.
    # Match on both tenant and assessment ID even though RLS also applies.
    findings = db.execute(
        select(VulnerabilityFinding, VulnerabilityAssessment.asset_id)
        .join(
            VulnerabilityAssessment,
            and_(
                VulnerabilityAssessment.organization_id == VulnerabilityFinding.organization_id,
                VulnerabilityAssessment.id == VulnerabilityFinding.assessment_id,
            ),
        )
        .where(
            VulnerabilityFinding.organization_id == org,
            VulnerabilityAssessment.organization_id == org,
        )
        .order_by(VulnerabilityFinding.id)
        .limit(100)
    )
    for finding, asset_id in findings:
        result["finding:" + str(finding.id)] = {
            "asset_id": str(asset_id),
            "assessment_id": str(finding.assessment_id),
            "fixture_type": finding.fixture_type,
            "severity": finding.severity,
        }
    return result


def actions(d, role, uid):
    if d.get("kind") == "billing":
        return billing.options(d, role)
    if role == "auditor":
        return []
    if d.get("kind") == "file":
        return ["compare_file"]
    if d.get("kind") != "incident":
        return []
    if d["state"] == "resolved":
        return ["reopen"]
    options = ["assign", "resolve"]
    if "analysis" not in d:
        options.append("analyze")
    elif d["analysis"]["review"] == "pending" and d["analysis"]["author"] != uid:
        options.extend(["verify", "reject"])
    elif d["analysis"]["review"] == "reject":
        options.append("analyze")
    play = d.get("playbook", {})
    if play.get("status") in ("pending", "simulated"):
        options.remove("resolve")
        if role in admins:
            if play["status"] == "simulated":
                options.append("rollback")
            elif uid != play["requested_by"]:
                options.extend(["approve", "deny"])
    elif d.get("analysis", {}).get("review") == "verify":
        options.append("request_isolation")
    if role in admins and d.get("analysis", {}).get("review") == "verify":
        options.extend(["record_gap", "attest_review"])
    options.append("score")

    return options


@router.get("")
def overview(organization_id: UUID, db: Db, actor: Actor, settings: Config):
    org = organization_id
    _, member = authorize(db, actor.user, org, "intelligence:read")
    rows = latest(db, org)
    role = member.role_name
    uid = str(actor.user.id)
    plan = next(
        (r.data["plan"] for r in rows if billing.entitled(r.data, settings.environment)),
        "free",
    )
    rows = [r for r in rows if role == "owner" or r.data["kind"] != "billing"]
    writable = settings.environment != "production" and role != "auditor"
    output = {
        "organization_id": org,
        "members": members(db, org),
        "evidence": evidence(db, org),
        "writable": writable,
        "records": [
            {**r, "actions": actions(r.data, role, uid) if writable else []}
            for r in sorted(rows, key=lambda r: r.at, reverse=True)
        ],
    }

    output["controls"] = {
        state: sum(
            r.data.get("control", {}).get("status", "unassessed") == state
            for r in rows
            if r.data["kind"] == "incident"
        )
        for state in ("unassessed", "gap", "reviewed")
    }

    output.update(role=role, protected=any(r.data["kind"] == "policy" for r in rows))

    cases = [r.data for r in rows if r.data["kind"] == "incident"]
    output["metrics"] = dict(
        open=sum(c["state"] == "open" for c in cases),
        resolved=sum(c["state"] == "resolved" for c in cases),
        awaiting_approval=sum(c.get("playbook", {}).get("status") == "pending" for c in cases),
        simulated_isolation=sum(c.get("playbook", {}).get("isolated", False) for c in cases),
        posture_gaps=sum(len(r.data.get("remediation", {})) for r in rows),
    )
    output["metrics"].update(
        file_changes=sum(r.data["state"] == "changed" for r in rows),
        flagged_email=sum(r.data["kind"] == "email" and bool(r.data["signals"]) for r in rows),
    )
    output.update(
        plan=plan,
        gateway="disabled" if settings.environment == "production" else billing.mode(),
        prices=billing.PRICES,
    )
    if role == "owner":
        output["payment_review"] = [
            {
                "reference": r.data["reference"],
                "state": r.data["state"],
                "gateway": r.data["gateway"],
                "updated": r.at,
            }
            for r in rows
            if r.data["kind"] == "billing"
            and r.data["state"] in ("pending", "dispatching", "uncertain")
        ]
    return output


@router.get("/{record_id}")
def history(organization_id: UUID, record_id: UUID, db: Db, actor: Actor):
    _, member = authorize(db, actor.user, organization_id, "intelligence:read")
    rows = (
        db.execute(
            select(log)
            .where(log.c.organization_id == organization_id, log.c.record_id == record_id)
            .order_by(log.c.version)
        )
        .mappings()
        .all()
    )
    require(rows, 404)
    require(rows[0].data["kind"] != "billing" or member.role_name == "owner", 404)
    return [dict(r) for r in rows]


@router.post("", dependencies=[Depends(browser_mutation)])
def transition(
    organization_id: UUID, p: Command, db: Db, actor: Actor, settings: Config, request: Request
):
    org = organization_id
    require(settings.environment != "production", 503)
    require(p.confirm, 422)
    _, member = authorize(db, actor.user, org, "intelligence:evaluate", lock=True)
    role = member.role_name
    uid = str(actor.user.id)
    a = p.action
    throttle(request, db, settings, "operations", uid, limit=60, seconds=60, ip_limit=240)

    from app.core.security import verify_factor

    rows = latest(db, org)
    protected = any(r.data["kind"] == "policy" for r in rows)
    if protected or a == "enforce_mfa":
        user = db.scalar(
            select(User)
            .where(User.id == actor.user.id, User.active)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
        require(user and verify_factor(db, user, p.factor, settings), 403)

    rid = p.record_id or uuid4()
    row = next((r for r in rows if r.record_id == rid), None)
    require(not p.record_id or row, 404)
    if row and row.data["kind"] == "billing":
        require(role == "owner", 404)
    require(p.version == (row.version if row else 0))
    require(row or len(rows) < 500, 429)
    d = dict(row.data) if row else {}
    if row:
        require(a in actions(d, role, uid), 403)
    if a == "open":
        refs = evidence(db, org)
        require(p.choice in refs, 404)
        require(not any(r.data.get("source") == p.choice for r in rows))
        d = dict(
            kind="incident",
            state="open",
            source=p.choice,
            evidence=refs[p.choice],
            assignee=uid,
            priority=refs[p.choice].get("severity", "medium"),
        )
    elif a == "assign" and row:
        require(p.choice in members(db, org), 422)
        d["assignee"] = p.choice
    elif a in ("resolve", "reopen") and row:
        d["state"] = "resolved" if a == "resolve" else "open"
    elif a == "analyze" and row:
        from app.services.advisor import analyze

        d["analysis"] = dict(analyze(d), author=uid, review="pending", reference=d["source"])
    elif a in ("verify", "reject") and row:
        d["analysis"] = dict(d["analysis"], review=a, reviewer=uid)
    elif a == "request_isolation" and row:
        d["playbook"] = dict(
            status="pending",
            requested_by=uid,
            asset=d["evidence"]["asset_id"],
            catalog="simulate_isolation_v1",
            isolated=False,
        )
    elif a in ("approve", "deny", "rollback") and row:
        d["playbook"] = dict(
            d["playbook"],
            status={"approve": "simulated", "deny": "denied", "rollback": "reverted"}[a],
            isolated=a == "approve",
            decided_by=uid,
        )
    elif a in ("record_gap", "attest_review") and row:
        d["control"] = dict(
            control="NIST CSF 2.0 RS.AN-03",
            status="gap" if a == "record_gap" else "reviewed",
            assessor=uid,
            evidence_version=p.version,
        )
    elif a == "score" and row:
        from app.services.advisor import classify

        peers = [
            str(r.record_id)
            for r in rows
            if r.record_id != rid
            and r.data.get("evidence", {}).get("asset_id") == d["evidence"]["asset_id"]
        ]
        d["prediction"] = dict(
            classify(d["priority"], len(peers)), related=peers[:10], reference_version=p.version
        )
    elif a == "enforce_mfa" and not row:
        require(role == "owner" and not protected, 403)
        d = dict(kind="policy", state="enforced", scope="operations writes")
    elif a == "review_email" and not row:
        require(p.message, 422)
        d = content_review.review(p.message)
    elif a == "baseline" and not row:
        require(p.digest, 422)
        d = dict(kind="file", state="baseline", baseline=p.digest)
    elif a == "compare_file" and row:
        require(p.digest, 422)
        d.update(state="unchanged" if d["baseline"] == p.digest else "changed", observed=p.digest)
    elif a == "assess" and not row:
        require(p.posture, 422)
        flags = p.posture.model_dump()
        rules = {
            "public_storage": "Restrict bucket access",
            "wildcard_admin": "Scope IAM privileges",
            "privileged": "Drop privileged mode",
            "root_user": "Run as non-root",
            "mutable_image": "Pin image digest",
            "host_network": "Isolate networking",
        }
        gaps = {k: v for k, v in rules.items() if flags[k]}
        d = dict(
            kind="posture",
            state="review" if gaps else "no declared gaps",
            snapshot=flags,
            remediation=gaps,
        )

    elif a == "subscribe" and not row:
        require(role == "owner", 403)
        d = billing.purchase(p.choice, rows, rid)
    elif a == "close_unverified" and row:
        require(p.choice == d["reference"], 422)
        d.update(state="closed_unverified")
    elif a == "cancel" and row:
        d.update(state="cancelled")
    elif a == "simulate_success" and row:
        d.update(billing.activate())
    elif a == "check_payment" and row:
        d.update(billing.gateway(d, query=True))
    else:
        raise HTTPException(422, "Unknown operation")
    db.execute(
        log.insert().values(
            organization_id=org,
            actor_id=actor.user.id,
            record_id=rid,
            action=a,
            data=d,
            version=p.version + 1,
        )
    )
    audit(db, "operations." + a, actor.user.id, org, rid)
    db.commit()
    if d["state"] == "dispatching":
        # Reservation and step-up consumption are durable before external I/O.
        # A crash leaves a visible reservation. Never automatically repeat a push.
        try:
            outcome = billing.gateway(d)
        except HTTPException:
            outcome = {"state": "uncertain"}
        set_identity(db, actor.user.id, actor.user.email)
        _, current = authorize(db, actor.user, org, "intelligence:evaluate", lock=True)
        require(current.role_name == "owner", 403)
        require(
            db.scalar(
                select(AuthSession.id)
                .join(User, User.id == AuthSession.user_id)
                .where(
                    AuthSession.id == actor.session.id,
                    AuthSession.revoked_at.is_(None),
                    AuthSession.access_expires_at > now(),
                    User.active,
                )
            ),
            401,
        )
        current_row = next((item for item in latest(db, org) if item.record_id == rid), None)
        require(current_row and current_row.version == 1)
        d.update(outcome)
        db.execute(
            log.insert().values(
                organization_id=org,
                actor_id=actor.user.id,
                record_id=rid,
                action="sandbox_response",
                data=d,
                version=2,
            )
        )
        audit(db, "operations.sandbox_response", actor.user.id, org, rid)
        db.commit()
        return {"record_id": rid, "version": 2, "data": d}
    return {"record_id": rid, "version": p.version + 1, "data": d}


@router.get("/exports/timeline")
def export_timeline(organization_id: UUID, db: Db, actor: Actor, settings: Config):
    _, member = authorize(db, actor.user, organization_id, "intelligence:read")
    require(member.role_name in admins, 403)
    plan = next(
        (
            r.data["plan"]
            for r in latest(db, organization_id)
            if billing.entitled(r.data, settings.environment)
        ),
        None,
    )
    require(plan, 403)
    limit = 1000 if plan == "enterprise" else 100
    records = (
        db.execute(
            select(log)
            .where(
                log.c.organization_id == organization_id, log.c.data["kind"].astext == "incident"
            )
            .order_by(log.c.at.desc(), log.c.record_id)
            .limit(limit)
        )
        .mappings()
        .all()
    )
    audit(db, "operations.export", actor.user.id, organization_id)
    db.commit()
    return {
        "organization_id": organization_id,
        "limit": limit,
        "timeline": [dict(r) for r in records],
    }
