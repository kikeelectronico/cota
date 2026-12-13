from fastapi import APIRouter, Depends, File, Form, HTTPException, UploadFile
from pydantic import UUID4
from uuid import uuid4
from typing import Optional

from database.database import db
from middleware.auth import user_auth
from schemas.channels import Channel, ChannelCreate, ChannelPatch, ChannelUpdate, Firmware, FirmwareCreate
from storage.storage import delete_firmware_binary, save_firmware_binary

router = APIRouter(dependencies=[Depends(user_auth)])


def get_channel_projection():
    return {
        "$project": {
            "_id": 0,
            "id": "$_id",
            "name": 1,
            "description": 1,
            "config": 1,
            "firmwares": 1
        }
    }


def get_firmware_projection():
    return {
        "$project": {
            "_id": 0,
            "id": "$_id",
            "device_type": 1,
            "version_code": 1,
            "checksum_sha256": 1
        }
    }

@router.get("/channels", response_model=list[Channel])
async def get_channels():
    channels = db.channels.aggregate([get_channel_projection()])
    return list(channels)


@router.get("/channels/{channel_id}", response_model=Channel)
async def get_channel_by_id(channel_id: UUID4) -> Channel:
    channels = db.channels.aggregate([
        {"$match": {"_id": str(channel_id)}},
        get_channel_projection()
    ])
    channel = next(channels, None)
    if not channel:
        raise HTTPException(status_code=404, detail="Channel not found")
    
    return channel


@router.post("/channels", status_code=201, response_model=Channel)
async def create_channel(body: ChannelCreate) -> Channel:
    channel_id = str(uuid4())
    channel = body.model_dump()
    channel["_id"] = channel_id
    channel["firmwares"] = []

    db.channels.insert_one(channel)

    return {
        "id": channel_id,
        "name": channel["name"],
        "description": channel["description"],
        "config": channel["config"],
        "firmwares": channel["firmwares"]
    }


@router.put("/channels/{channel_id}", response_model=Channel)
async def update_channel(channel_id: UUID4, body: ChannelUpdate) -> Channel:
    result = db.channels.update_one(
        {"_id": str(channel_id)},
        {"$set": body.model_dump()}
    )
    if result.matched_count == 0:
        raise HTTPException(status_code=404, detail="Channel not found")

    channels = db.channels.aggregate([
        {"$match": {"_id": str(channel_id)}},
        get_channel_projection()
    ])
    channel = next(channels, None)
    if not channel:
        raise HTTPException(status_code=404, detail="Channel not found")

    return channel


@router.patch("/channels/{channel_id}", response_model=Channel)
async def patch_channel(channel_id: UUID4, body: ChannelPatch) -> Channel:
    if not db.channels.find_one({"_id": str(channel_id)}, {"_id": 1}):
        raise HTTPException(status_code=404, detail="Channel not found")

    changes = body.model_dump(exclude_unset=True)
    if changes:
        db.channels.update_one({"_id": str(channel_id)}, {"$set": changes})

    channels = db.channels.aggregate([
        {"$match": {"_id": str(channel_id)}},
        get_channel_projection()
    ])
    channel = next(channels, None)
    if not channel:
        raise HTTPException(status_code=404, detail="Channel not found")

    return channel


@router.delete("/channels/{channel_id}", status_code=204)
async def delete_channel(channel_id: UUID4):
    channel = db.channels.find_one({"_id": str(channel_id)}, {"firmwares": 1})
    if not channel:
        raise HTTPException(status_code=404, detail="Channel not found")

    if channel.get("firmwares"):
        raise HTTPException(status_code=409, detail="Channel has firmwares")

    db.channels.delete_one({"_id": str(channel_id)})


@router.get("/channels/{channel_id}/firmwares/{firmware_id}", response_model=Firmware)
async def get_firmware(channel_id: UUID4, firmware_id: UUID4) -> Firmware:
    channel = db.channels.find_one({"_id": str(channel_id)}, {"firmwares": 1})
    if not channel:
        raise HTTPException(status_code=404, detail="Channel not found")

    if firmware_id not in channel.get("firmwares", []):
        raise HTTPException(status_code=404, detail="Firmware not found")

    firmwares = db.firmwares.aggregate([
        {"$match": {"_id": str(firmware_id)}},
        get_firmware_projection()
    ])
    firmware = next(firmwares, None)
    if not firmware:
        raise HTTPException(status_code=404, detail="Firmware not found")

    return firmware


@router.post("/channels/{channel_id}/firmwares", status_code=201, response_model=Firmware)
async def create_firmware(
    channel_id: UUID4,
    device_type: str = Form(...),
    version_code: str = Form(...),
    checksum_sha256: str = Form(...),
    firmware_bin: UploadFile = File(..., alias="bin")
) -> Firmware:
    channel_id = str(channel_id)
    if not db.channels.find_one({"_id": channel_id}, {"_id": 1}):
        raise HTTPException(status_code=404, detail="Channel not found")

    body = FirmwareCreate(
        device_type=device_type,
        version_code=version_code,
        checksum_sha256=checksum_sha256
    )
    firmware_id = str(uuid4())
    firmware = body.model_dump()
    firmware["_id"] = firmware_id

    save_firmware_binary(firmware_id, firmware_bin.file)
    try:
        db.firmwares.insert_one({"_id": firmware_id, **firmware})
        result = db.channels.update_one(
            {"_id": channel_id},
            {"$push": {"firmwares": firmware_id}}
        )
        if result.matched_count == 0:
            raise HTTPException(status_code=404, detail="Channel not found")
    except Exception:
        db.firmwares.delete_one({"_id": firmware_id})
        delete_firmware_binary(firmware_id)
        raise

    return {"id": firmware_id, **firmware}


@router.delete("/channels/{channel_id}/firmwares/{firmware_id}", status_code=204)
async def delete_firmware(channel_id: UUID4, firmware_id: UUID4):
    channel_id = str(channel_id)
    firmware_id = str(firmware_id)
    channel = db.channels.find_one({"_id": channel_id}, {"firmwares": 1})
    if not channel:
        raise HTTPException(status_code=404, detail="Channel not found")

    if firmware_id not in channel.get("firmwares", []):
        raise HTTPException(status_code=404, detail="Firmware not found")

    if not db.firmwares.find_one({"_id": firmware_id}, {"_id": 1}):
        raise HTTPException(status_code=404, detail="Firmware not found")

    delete_firmware_binary(firmware_id)
    db.firmwares.delete_one({"_id": firmware_id})
    db.channels.update_one(
        {"_id": channel_id},
        {"$pull": {"firmwares": firmware_id}}
    )
