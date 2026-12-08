from typing import Any, Dict, List, Optional, Union
from pydantic import BaseModel


class Device(BaseModel):
    sn: str
    model: str
    channel: str
    firmware_version: Optional[Union[str, int]] = None
    config: Optional[Dict[str, Any]] = None

    class Config:
        extra = "allow"


class DevicePatch(BaseModel):
    sn: Optional[str] = None
    model: Optional[str] = None
    channel: Optional[str] = None
    firmware_version: Optional[Union[str, int]] = None
    config: Optional[Dict[str, Any]] = None

    class Config:
        extra = "allow"


class DevicePing(BaseModel):
    sn: str
    last_contact: float


class Firmware(BaseModel):
    version_code: Union[str, int]
    checksum_sha256: str
    binary_path: str

    class Config:
        extra = "allow"


class ModelChannel(BaseModel):
    name: str
    firmwares: List[Any]
    config: Dict[str, Any]

    class Config:
        extra = "allow"


class DeviceModel(BaseModel):
    name: str
    channels: List[ModelChannel]

    class Config:
        extra = "allow"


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
