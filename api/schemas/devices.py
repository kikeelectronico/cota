from typing import Any, Dict, Optional, Union
from pydantic import BaseModel, UUID4


class Device(BaseModel):
    name: str
    sn: str
    channel: UUID4
    firmware_version: Optional[Union[str, int]] = None
    config: Optional[Dict[str, Any]] = None
    last_contact: Optional[float] = None

    class Config:
        extra = "ignore"


class DeviceCreate(BaseModel):
    name: str
    sn: str
    channel: UUID4
    firmware_version: Optional[Union[str, int]] = None
    config: Optional[Dict[str, Any]] = None

    class Config:
        extra = "forbid"


class DeviceUpdate(BaseModel):
    name: str
    channel: UUID4
    firmware_version: Optional[Union[str, int]] = None
    config: Optional[Dict[str, Any]] = None

    class Config:
        extra = "forbid"


class DevicePatch(BaseModel):
    name: Optional[str] = None
    channel: Optional[UUID4] = None
    firmware_version: Optional[Union[str, int]] = None
    config: Optional[Dict[str, Any]] = None
    public_key: Optional[str] = None

    class Config:
        extra = "forbid"


class DevicePing(BaseModel):
    sn: str
    firmware_version: Union[str, int]
    last_contact: float


class DevicePingRequest(BaseModel):
    firmware_version: Union[str, int]

    class Config:
        extra = "forbid"


class DeviceChallenge(BaseModel):
    sn: str
    challenge: str
    expires_at: float


class DeviceChallengeValidation(BaseModel):
    sn: str
    challenge: str
    expires_at: float
    signature: str


class DeviceToken(BaseModel):
    sn: str
    access_token: str
    expires_at: float


DeviceConfig = Dict[str, Any]


class DeviceFirmwareUpdate(BaseModel):
    update_available: bool
    current_version: Optional[Union[str, int]] = None
    latest_version: Optional[Union[str, int]] = None
    download_url: Optional[str] = None
    checksum_sha256: Optional[str] = None
