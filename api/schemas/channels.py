from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field, UUID4


class ChannelCreate(BaseModel):
    name: str
    description: str
    config: Dict[str, Any]

    class Config:
        extra = "forbid"


class ChannelUpdate(BaseModel):
    name: str
    description: str
    config: Dict[str, Any]

    class Config:
        extra = "forbid"


class ChannelPatch(BaseModel):
    name: Optional[str] = None
    description: Optional[str] = None
    config: Optional[Dict[str, Any]] = None

    class Config:
        extra = "forbid"


class Channel(BaseModel):
    id: UUID4 = Field(alias="_id")
    name: str
    description: str
    config: Dict[str, Any]
    firmwares: List[UUID4]

    class Config:
        extra = "allow"
        allow_population_by_field_name = True


class FirmwareCreate(BaseModel):
    device_type: str
    version_code: str
    checksum_sha256: str

    class Config:
        extra = "forbid"


class Firmware(BaseModel):
    id: UUID4
    device_type: str
    version_code: str
    checksum_sha256: str
