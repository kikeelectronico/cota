from uuid import uuid4

from fastapi import APIRouter, Depends, File, Form, HTTPException, UploadFile
from fastapi.responses import FileResponse
from pydantic import UUID4

from database.database import db
from middleware.auth import user_auth
from schemas.firmwares import Firmware, FirmwareCreate
from storage.storage import delete_firmware_binary, get_firmware_path, save_firmware_binary


router = APIRouter(dependencies=[Depends(user_auth)])


def firmware_projection():
    return {
        "$project": {
            "_id": 0,
            "id": "$_id",
            "device_type": 1,
            "version_code": 1,
            "checksum_sha256": 1,
        }
    }


@router.get("/firmwares", response_model=list[Firmware])
async def get_firmwares():
    return list(db.firmwares.aggregate([firmware_projection()]))


@router.post("/firmwares", status_code=201, response_model=Firmware)
async def create_firmware(
    device_type: str = Form(...),
    version_code: str = Form(...),
    checksum_sha256: str = Form(...),
    firmware_bin: UploadFile = File(..., alias="bin"),
) -> Firmware:
    body = FirmwareCreate(
        device_type=device_type,
        version_code=version_code,
        checksum_sha256=checksum_sha256,
    )
    firmware_id = str(uuid4())
    firmware = body.model_dump()

    save_firmware_binary(firmware_id, firmware_bin.file)
    try:
        db.firmwares.insert_one({"_id": firmware_id, **firmware})
    except Exception:
        delete_firmware_binary(firmware_id)
        raise

    return {"id": firmware_id, **firmware}


@router.get("/firmwares/{firmware_id}", response_model=Firmware)
async def get_firmware(firmware_id: UUID4) -> Firmware:
    firmware = db.firmwares.aggregate([
        {"$match": {"_id": str(firmware_id)}},
        firmware_projection(),
    ])
    firmware = next(firmware, None)
    if not firmware:
        raise HTTPException(status_code=404, detail="Firmware not found")
    return firmware


@router.get("/firmwares/{firmware_id}/bin")
async def download_firmware(firmware_id: UUID4):
    firmware_id = str(firmware_id)
    if not db.firmwares.find_one({"_id": firmware_id}, {"_id": 1}):
        raise HTTPException(status_code=404, detail="Firmware not found")
    try:
        firmware_path = get_firmware_path(firmware_id)
    except (FileNotFoundError, ValueError):
        raise HTTPException(status_code=404, detail="Firmware binary not found")
    return FileResponse(firmware_path, media_type="application/octet-stream")


@router.delete("/firmwares/{firmware_id}", status_code=204)
async def delete_firmware(firmware_id: UUID4):
    firmware_id = str(firmware_id)
    if not db.firmwares.find_one({"_id": firmware_id}, {"_id": 1}):
        raise HTTPException(status_code=404, detail="Firmware not found")
    if db.channels.find_one({"firmware": firmware_id}, {"_id": 1}):
        raise HTTPException(status_code=409, detail="Firmware is assigned to a channel")

    delete_firmware_binary(firmware_id)
    db.firmwares.delete_one({"_id": firmware_id})
