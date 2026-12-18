from typing import Any, Dict, List, Optional, Union
from pydantic import BaseModel, UUID4


class Device(BaseModel):
    name: str
    sn: str
    channel: UUID4
    firmware_version: Optional[Union[str, int]] = None
    config: Optional[Dict[str, Any]] = None

    class Config:
        extra = "allow"


class DevicePatch(BaseModel):
    name: Optional[str] = None
    sn: Optional[str] = None
    channel: Optional[UUID4] = None
    firmware_version: Optional[Union[str, int]] = None
    config: Optional[Dict[str, Any]] = None

    class Config:
        extra = "allow"


class DevicePing(BaseModel):
    sn: str
    last_contact: float


class FirmwareUpdate(BaseModel):
    update_available: bool
    current_version: Optional[Union[str, int]] = None
    latest_version: Optional[Union[str, int]] = None
    download_url: Optional[str] = None
    checksum_sha256: Optional[str] = None


DeviceConfig = Dict[str, Any]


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
