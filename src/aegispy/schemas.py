"""Strict Pydantic validation (proposal Section VII) for gateway requests
and security models. Extra fields are forbidden: a payload carrying fields
the operation does not define is rejected, never silently executed."""
from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field, field_validator


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class SendEmailRequest(_Strict):
    to: str = Field(min_length=3, max_length=320)
    subject: str = Field(default="", max_length=500)
    body: str = Field(default="", max_length=50_000)
    attachment: str = Field(default="", max_length=500)


class UpdateRecordRequest(_Strict):
    record_id: str = Field(min_length=1, max_length=200)
    fields: dict = Field(default_factory=dict)


class ReadRecordRequest(_Strict):
    record_id: str = Field(min_length=1, max_length=200)


class MakePaymentRequest(_Strict):
    to: str = Field(min_length=1, max_length=320)
    amount: float = Field(gt=0, le=1_000_000)
    currency: str = Field(default="USD", min_length=3, max_length=3)
    reference: str = Field(default="", max_length=500)

    @field_validator("amount", mode="before")
    @classmethod
    def _amount_numeric(cls, v):
        # JSON numbers arrive as int/float; strict mode would reject int.
        if isinstance(v, int):
            return float(v)
        return v


GATEWAY_SCHEMAS: dict[str, type[BaseModel]] = {
    "send_email": SendEmailRequest,
    "update_record": UpdateRecordRequest,
    "read_record": ReadRecordRequest,
    "make_payment": MakePaymentRequest,
}


def validate_gateway_payload(operation: str, payload: dict) -> dict:
    """Return the validated payload dict, or raise ValueError."""
    schema = GATEWAY_SCHEMAS.get(operation)
    if schema is None:
        raise ValueError(f"no schema for operation {operation!r}")
    return schema.model_validate(payload).model_dump()
