from pydantic import BaseModel
from typing import Optional


class ServiceAccount(BaseModel):
    client_id: str
    name: str


class ServiceAccountCreate(BaseModel):
    name: str

    class Config:
        extra = "forbid"


class ServiceAccountUpdate(ServiceAccountCreate):
    pass


class ServiceAccountPatch(BaseModel):
    name: Optional[str] = None

    class Config:
        extra = "forbid"


class ServiceAccountToken(BaseModel):
    access_token: str
    token_type: str = "Bearer"
    expires_in: int


class ServiceAccountCreated(ServiceAccount):
    client_secret: str
