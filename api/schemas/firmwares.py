from pydantic import BaseModel, UUID4


class Firmware(BaseModel):
    id: UUID4
    name: str
    device_type: str


class FirmwareCreate(BaseModel):
    name: str
    device_type: str

    class Config:
        extra = "forbid"


class FirmwareRelease(BaseModel):
    firmware_id: UUID4
    version_code: str
    checksum_sha256: str

    class Config:
        extra = "forbid"
