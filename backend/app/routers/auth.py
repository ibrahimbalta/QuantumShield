"""Authentication and multi-tenant organization registration/login endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import AuditLog, Organization, OrganizationMember, User
from app.schemas import AuthResponse, LoginRequest, RegisterRequest
from app.security import (
    AuthContext,
    create_access_token,
    get_current_auth,
    hash_password,
    verify_password,
)

router = APIRouter(prefix="/api/v1/auth", tags=["Authentication"])


@router.post("/register", response_model=AuthResponse, status_code=status.HTTP_201_CREATED)
def register(payload: RegisterRequest, db: Session = Depends(get_db)) -> AuthResponse:
    email_norm = payload.email.strip().lower()
    existing = db.query(User).filter(User.email == email_norm).first()
    if existing:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="An account with this email already exists.",
        )

    org = Organization(
        name=payload.organization_name.strip(),
        industry=payload.industry.strip(),
        country=payload.country.strip().upper(),
    )
    user = User(
        email=email_norm,
        full_name=payload.full_name.strip(),
        password_hash=hash_password(payload.password),
    )
    db.add(org)
    db.add(user)
    db.flush()

    membership = OrganizationMember(
        organization_id=org.id,
        user_id=user.id,
        role="organization_owner",
    )
    db.add(membership)
    db.add(
        AuditLog(
            organization_id=org.id,
            user_id=user.id,
            action="organization.registered",
            target=org.name,
            details={"email": email_norm},
        )
    )
    db.commit()

    token = create_access_token(user.id, org.id, membership.role)
    return AuthResponse(
        access_token=token,
        user={"id": user.id, "email": user.email, "full_name": user.full_name},
        organization={
            "id": org.id,
            "name": org.name,
            "industry": org.industry,
            "country": org.country,
            "plan_tier": org.plan_tier,
        },
        role=membership.role,
    )


@router.post("/login", response_model=AuthResponse)
def login(payload: LoginRequest, db: Session = Depends(get_db)) -> AuthResponse:
    email_norm = payload.email.strip().lower()
    user = db.query(User).filter(User.email == email_norm, User.is_active.is_(True)).first()
    if not user or not verify_password(payload.password, user.password_hash):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password.",
        )

    membership = db.query(OrganizationMember).filter(OrganizationMember.user_id == user.id).first()
    if not membership:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="No active organization membership found.",
        )

    org = (
        db.query(Organization)
        .filter(Organization.id == membership.organization_id, Organization.deleted_at.is_(None))
        .first()
    )
    if not org:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Organization unavailable.")

    db.add(
        AuditLog(
            organization_id=org.id,
            user_id=user.id,
            action="auth.login",
            target=email_norm,
            details={},
        )
    )
    db.commit()

    token = create_access_token(user.id, org.id, membership.role)
    return AuthResponse(
        access_token=token,
        user={"id": user.id, "email": user.email, "full_name": user.full_name},
        organization={
            "id": org.id,
            "name": org.name,
            "industry": org.industry,
            "country": org.country,
            "plan_tier": org.plan_tier,
        },
        role=membership.role,
    )


@router.get("/me")
def me(auth: AuthContext = Depends(get_current_auth)) -> dict:
    return {
        "user": {
            "id": auth.user.id,
            "email": auth.user.email,
            "full_name": auth.user.full_name,
        },
        "organization": {
            "id": auth.organization.id,
            "name": auth.organization.name,
            "industry": auth.organization.industry,
            "country": auth.organization.country,
            "plan_tier": auth.organization.plan_tier,
        },
        "role": auth.role,
    }
