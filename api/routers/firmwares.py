from uuid import uuid4

from fastapi import APIRouter, Depends, File, Form, HTTPException, UploadFile
from fastapi.responses import FileResponse
from pydantic import UUID4

from database.database import db
from middleware.auth import user_or_service_account_auth
from schemas.firmwares import Firmware, FirmwareCreate, FirmwareRelease
from storage.storage import delete_firmware_binary, get_firmware_path, save_firmware_binary


router = APIRouter(dependencies=[Depends(user_or_service_account_auth)])


def firmware_projection():
    return {
        "$project": {
            "_id": 0,
            "id": "$_id",
            "name": 1,
            "device_type": 1,
        }
    }


def release_projection():
    return {
        "$project": {
            "_id": 0,
            "firmware_id": 1,
            "version_code": 1,
            "checksum_sha256": 1,
        }
    }


def get_firmware_or_404(firmware_id: UUID4):
    firmware = db.firmwares.find_one({"_id": firmware_id})
    if not firmware:
        raise HTTPException(status_code=404, detail="Firmware not found")
    return firmware


def get_release_or_404(firmware_id: UUID4, version_code: str):
    release = db.firmware_releases.find_one({
        "firmware_id": firmware_id,
        "version_code": version_code,
    })
    if not release:
        raise HTTPException(status_code=404, detail="Firmware release not found")
    return release


@router.get("/firmwares", response_model=list[Firmware])
async def get_firmwares():
    return list(db.firmwares.aggregate([firmware_projection()]))


@router.post("/firmwares", status_code=201, response_model=Firmware)
async def create_firmware(body: FirmwareCreate) -> Firmware:
    firmware_id = uuid4()
    firmware = {"_id": firmware_id, **body.model_dump()}
    db.firmwares.insert_one(firmware)
    return {"id": firmware_id, **body.model_dump()}


@router.get("/firmwares/{firmware_id}", response_model=Firmware)
async def get_firmware(firmware_id: UUID4) -> Firmware:
    firmware = db.firmwares.aggregate([
        {"$match": {"_id": firmware_id}},
        firmware_projection(),
    ])
    firmware = next(firmware, None)
    if not firmware:
        raise HTTPException(status_code=404, detail="Firmware not found")
    return firmware


@router.get("/firmwares/{firmware_id}/releases", response_model=list[FirmwareRelease])
async def get_releases(firmware_id: UUID4):
    get_firmware_or_404(firmware_id)
    return list(db.firmware_releases.aggregate([
        {"$match": {"firmware_id": firmware_id}},
        release_projection(),
    ]))


@router.post("/firmwares/{firmware_id}/releases", status_code=201, response_model=FirmwareRelease)
async def create_release(
    firmware_id: UUID4,
    version_code: str = Form(...),
    checksum_sha256: str = Form(...),
    firmware_bin: UploadFile = File(..., alias="bin"),
) -> FirmwareRelease:
    get_firmware_or_404(firmware_id)
    if db.firmware_releases.find_one({
        "firmware_id": firmware_id,
        "version_code": version_code,
    }):
        raise HTTPException(status_code=409, detail="Firmware release already exists")

    release_id = uuid4()
    release = {
        "_id": release_id,
        "firmware_id": firmware_id,
        "version_code": version_code,
        "checksum_sha256": checksum_sha256,
    }

    save_firmware_binary(str(release_id), firmware_bin.file)
    try:
        db.firmware_releases.insert_one(release)
    except Exception:
        delete_firmware_binary(str(release_id))
        raise

    return {key: release[key] for key in (
        "firmware_id", "version_code", "checksum_sha256"
    )}


@router.get(
    "/firmwares/{firmware_id}/releases/{version_code}",
    response_model=FirmwareRelease,
)
async def get_release(firmware_id: UUID4, version_code: str):
    release = get_release_or_404(firmware_id, version_code)
    return {key: release[key] for key in (
        "firmware_id", "version_code", "checksum_sha256"
    )}


@router.get("/firmwares/{firmware_id}/releases/{version_code}/bin")
async def download_release(firmware_id: UUID4, version_code: str):
    release = get_release_or_404(firmware_id, version_code)
    try:
        release_path = get_firmware_path(str(release["_id"]))
    except (FileNotFoundError, ValueError):
        raise HTTPException(status_code=404, detail="Firmware release binary not found")
    return FileResponse(
        release_path,
        media_type="application/octet-stream",
        filename=f"{version_code}.bin",
    )


@router.delete("/firmwares/{firmware_id}/releases/{version_code}", status_code=204)
async def delete_release(firmware_id: UUID4, version_code: str):
    release = get_release_or_404(firmware_id, version_code)
    if db.channels.find_one(
        {
            "firmware_id": release["firmware_id"],
            "firmware_release_code": release["version_code"],
        },
        {"_id": 1},
    ):
        raise HTTPException(status_code=409, detail="Firmware release is assigned to a channel")

    delete_firmware_binary(str(release["_id"]))
    db.firmware_releases.delete_one({"_id": release["_id"]})


@router.delete("/firmwares/{firmware_id}", status_code=204)
async def delete_firmware(firmware_id: UUID4):
    get_firmware_or_404(firmware_id)
    if db.firmware_releases.find_one({"firmware_id": firmware_id}, {"_id": 1}):
        raise HTTPException(status_code=409, detail="Firmware has releases")
    db.firmwares.delete_one({"_id": firmware_id})
