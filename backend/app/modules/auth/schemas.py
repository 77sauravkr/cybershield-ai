from typing import Any

from pydantic import BaseModel, ConfigDict, EmailStr, Field, field_validator, model_validator


def has_nul(value: Any) -> bool:
    if isinstance(value, str):
        return "\x00" in value
    if isinstance(value, dict):
        return any(has_nul(k) or has_nul(v) for k, v in value.items())
    return isinstance(value, list) and any(has_nul(v) for v in value)


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    @model_validator(mode="before")
    @classmethod
    def storable(cls, value: Any) -> Any:
        """PostgreSQL cannot store NUL characters, so they stop here with a clear answer."""
        if has_nul(value):
            raise ValueError("NUL characters are not allowed")
        return value


class _Email(Strict):
    email: EmailStr = Field(max_length=254)

    @field_validator("email")
    @classmethod
    def lower(cls, value: str) -> str:
        return value.lower()


class RegisterIn(_Email):
    full_name: str = Field(min_length=2, max_length=150)
    password: str = Field(min_length=1, max_length=256)


class LoginIn(_Email):
    password: str = Field(min_length=1, max_length=256)
    organization_slug: str | None = Field(default=None, max_length=64)


class TokenIn(Strict):
    token: str = Field(min_length=10, max_length=200)


class MfaVerifyIn(Strict):
    mfa_challenge_token: str | None = Field(default=None, max_length=2000)
    totp_code: str | None = Field(default=None, pattern=r"^\d{6}$")
    backup_code: str | None = Field(default=None, pattern=r"^[A-Za-z0-9]{5}-?[A-Za-z0-9]{5}$")


class StepUpIn(Strict):
    totp_code: str | None = Field(default=None, pattern=r"^\d{6}$")
    backup_code: str | None = Field(default=None, pattern=r"^[A-Za-z0-9]{5}-?[A-Za-z0-9]{5}$")

    @model_validator(mode="after")
    def one(self) -> "StepUpIn":
        if bool(self.totp_code) == bool(self.backup_code):
            raise ValueError("Enter either a 6-digit code or a backup code")
        return self


class LogoutIn(Strict):
    revoke_all_sessions: bool = False


class ResetRequestIn(_Email):
    pass


class ResetConfirmIn(TokenIn):
    new_password: str = Field(min_length=1, max_length=256)


class AcceptInviteIn(TokenIn):
    full_name: str | None = Field(default=None, min_length=2, max_length=150)
    password: str | None = Field(default=None, min_length=1, max_length=256)


class SwitchOrgIn(Strict):
    organization_id: str = Field(pattern=r"^[0-9a-f-]{36}$")
