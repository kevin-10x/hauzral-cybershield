from datetime import datetime
from uuid import UUID

from pydantic import BaseModel, ConfigDict, EmailStr, Field, SecretStr, field_validator


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True, hide_input_in_errors=True)


class RegisterInput(StrictModel):
    email: EmailStr
    full_name: str = Field(min_length=2, max_length=120)
    password: SecretStr = Field(min_length=12, max_length=128)
    organization_name: str | None = Field(default=None, min_length=2, max_length=120)

    @field_validator("password")
    @classmethod
    def bounded_bytes(cls, password: SecretStr):
        if len(password.get_secret_value().encode()) > 512:
            raise ValueError("Password is too long")
        return password


class LoginInput(StrictModel):
    email: EmailStr
    password: SecretStr = Field(min_length=1, max_length=128)
    code: SecretStr | None = Field(default=None, min_length=1, max_length=40)


class PasswordInput(StrictModel):
    password: SecretStr = Field(min_length=1, max_length=128)


class FactorInput(StrictModel):
    code: SecretStr = Field(min_length=1, max_length=40)


class DisableMFAInput(PasswordInput, FactorInput):
    pass


class UserOutput(BaseModel):
    id: UUID
    email: str
    full_name: str
    mfa_enabled: bool
    created_at: datetime


class TokenOutput(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in: int
    user: UserOutput


class OrganizationInput(StrictModel):
    name: str = Field(min_length=2, max_length=120)


class OrganizationOutput(BaseModel):
    id: UUID
    name: str
    slug: str
    role: str
    permissions: list[str]
    created_at: datetime


class MemberOutput(BaseModel):
    user_id: UUID
    full_name: str
    email: str
    role: str
    created_at: datetime


class RoleInput(StrictModel):
    role: str = Field(min_length=1, max_length=30)


class InvitationInput(RoleInput):
    email: EmailStr


class InvitationAcceptInput(StrictModel):
    token: SecretStr = Field(min_length=30, max_length=128)


class InvitationOutput(BaseModel):
    id: UUID
    email: str
    role: str
    expires_at: datetime
    accepted_at: datetime | None
    revoked_at: datetime | None


class InvitationCreated(InvitationOutput):
    token: str


class MFASetupOutput(BaseModel):
    secret: str
    provisioning_uri: str
    expires_at: datetime


class MFARecoveryOutput(BaseModel):
    recovery_codes: list[str]


class GoogleInput(StrictModel):
    credential: SecretStr = Field(min_length=20, max_length=8192)
    password: SecretStr | None = Field(default=None, min_length=12, max_length=128)
    code: SecretStr | None = Field(default=None, min_length=1, max_length=40)
