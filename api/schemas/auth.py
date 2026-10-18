from pydantic import BaseModel
# from typing import Optional

class Challenge(BaseModel):
    sn: str
    challenge: str
    expires_at: int

class ChallegeValidation(BaseModel):
    sn: str
    challenge: str
    expires_at: int
    signature: str

class Token(BaseModel):
    sn: str
    access_token: str
    expires_at: int