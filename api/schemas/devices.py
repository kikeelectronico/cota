from typing import Any, Dict, List, Optional, Union
from pydantic import BaseModel, Field


class Device(BaseModel):
    sn: str
    channel: str
    firmware_version: Optional[Union[str, int]] = None
    config: Optional[Dict[str, Any]] = None

    class Config:
        extra = "allow"


class DevicePatch(BaseModel):
    sn: Optional[str] = None
    channel: Optional[str] = None
    firmware_version: Optional[Union[str, int]] = None
    config: Optional[Dict[str, Any]] = None

    class Config:
        extra = "allow"


class DevicePing(BaseModel):
    sn: str
    last_contact: float


class Firmware(BaseModel):
    device_type: str
    version_code: Union[str, int]
    checksum_sha256: str

    class Config:
        extra = "allow"


class Channel(BaseModel):
    id: str = Field(alias="_id")
    name: str
    description: str
    firmwares: List[str]
    config: Dict[str, Any]

    class Config:
        extra = "allow"
        allow_population_by_field_name = True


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
