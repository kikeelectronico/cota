from pydantic import BaseModel, UUID4


class Firmware(BaseModel):
    id: UUID4
    device_type: str
    version_code: str
    checksum_sha256: str


class FirmwareCreate(BaseModel):
    device_type: str
    version_code: str
    checksum_sha256: str

    class Config:
        extra = "forbid"
