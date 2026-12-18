from pydantic import BaseModel
from typing import Optional


class User(BaseModel):
    username: str
    name: str


class UserCreate(BaseModel):
    username: str
    password: str
    name: str

    class Config:
        extra = "forbid"


class UserUpdate(BaseModel):
    username: str
    password: str
    name: str

    class Config:
        extra = "forbid"


class UserPatch(BaseModel):
    username: Optional[str] = None
    password: Optional[str] = None
    name: Optional[str] = None

    class Config:
        extra = "forbid"


class UserCredentials(BaseModel):
    username: str
    password: str


class UserToken(BaseModel):
    username: str
    access_token: str
    expires_at: float
