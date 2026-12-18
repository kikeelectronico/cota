from typing import Any, Dict, Optional
from pydantic import BaseModel, UUID4


class ChannelCreate(BaseModel):
    name: str
    description: str
    device_type: str
    config: Dict[str, Any]
    firmware: Optional[UUID4] = None

    class Config:
        extra = "forbid"


class ChannelUpdate(BaseModel):
    name: str
    description: str
    device_type: str
    config: Dict[str, Any]
    firmware: Optional[UUID4] = None

    class Config:
        extra = "forbid"


class ChannelPatch(BaseModel):
    name: Optional[str] = None
    description: Optional[str] = None
    device_type: Optional[str] = None
    firmware: Optional[UUID4] = None
    config: Optional[Dict[str, Any]] = None

    class Config:
        extra = "forbid"


class Channel(BaseModel):
    id: UUID4
    name: str
    description: str
    device_type: str
    config: Dict[str, Any]
    firmware: Optional[UUID4] = None

    class Config:
        extra = "allow"
