from typing import Any, Dict, Optional
from pydantic import BaseModel, UUID4


class Channel(BaseModel):
    id: UUID4
    name: str
    description: str
    device_type: str
    config: Dict[str, Any]
    firmware_id: Optional[UUID4] = None
    firmware_release_code: Optional[str] = None

    class Config:
        extra = "allow"


class ChannelCreate(BaseModel):
    name: str
    description: str
    device_type: str
    config: Dict[str, Any]
    firmware_id: Optional[UUID4] = None
    firmware_release_code: Optional[str] = None

    class Config:
        extra = "forbid"


class ChannelUpdate(BaseModel):
    name: str
    description: str
    device_type: str
    config: Dict[str, Any]
    firmware_id: Optional[UUID4] = None
    firmware_release_code: Optional[str] = None

    class Config:
        extra = "forbid"


class ChannelPatch(BaseModel):
    name: Optional[str] = None
    description: Optional[str] = None
    device_type: Optional[str] = None
    firmware_id: Optional[UUID4] = None
    firmware_release_code: Optional[str] = None
    config: Optional[Dict[str, Any]] = None

    class Config:
        extra = "forbid"
