from fastapi import APIRouter, Depends, HTTPException
from pydantic import UUID4
from uuid import uuid4

from database.database import db
from middleware.auth import user_auth
from schemas.channels import Channel, ChannelCreate, ChannelPatch, ChannelUpdate

router = APIRouter(dependencies=[Depends(user_auth)])


def get_channel_projection():
    return {
        "$project": {
            "_id": 0,
            "id": "$_id",
            "name": 1,
            "description": 1,
            "device_type": 1,
            "config": 1,
            "firmware": 1
        }
    }


def validate_firmware_type(device_type, firmware_id):
    if firmware_id is None:
        return
    firmware = db.firmwares.find_one({"_id": str(firmware_id)}, {"device_type": 1})
    if not firmware:
        raise HTTPException(status_code=404, detail="Firmware not found")
    if firmware.get("device_type") != device_type:
        raise HTTPException(status_code=422, detail="Firmware device type does not match channel")


@router.get("/channels", response_model=list[Channel])
async def get_channels():
    channels = db.channels.aggregate([get_channel_projection()])
    return list(channels)


@router.post("/channels", status_code=201, response_model=Channel)
async def create_channel(body: ChannelCreate) -> Channel:
    validate_firmware_type(body.device_type, body.firmware)
    channel_id = str(uuid4())
    channel = body.model_dump(mode="json")
    channel["_id"] = channel_id

    db.channels.insert_one(channel)

    return {
        "id": channel_id,
        "name": channel["name"],
        "description": channel["description"],
        "device_type": channel["device_type"],
        "config": channel["config"],
        "firmware": channel["firmware"]
    }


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


@router.put("/channels/{channel_id}", response_model=Channel)
async def update_channel(channel_id: UUID4, body: ChannelUpdate) -> Channel:
    current = db.channels.find_one({"_id": str(channel_id)})
    if not current:
        raise HTTPException(status_code=404, detail="Channel not found")
    changes = body.model_dump(exclude_unset=True, mode="json")
    firmware_id = changes.get("firmware", current.get("firmware"))
    validate_firmware_type(body.device_type, firmware_id)
    result = db.channels.update_one(
        {"_id": str(channel_id)},
        {"$set": changes}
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
    current = db.channels.find_one({"_id": str(channel_id)})
    if not current:
        raise HTTPException(status_code=404, detail="Channel not found")

    changes = body.model_dump(exclude_unset=True, mode="json")
    next_device_type = changes.get("device_type", current.get("device_type"))
    next_firmware = changes.get("firmware", current.get("firmware"))
    validate_firmware_type(next_device_type, next_firmware)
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
    channel = db.channels.find_one({"_id": str(channel_id)}, {"firmware": 1})
    if not channel:
        raise HTTPException(status_code=404, detail="Channel not found")

    db.channels.delete_one({"_id": str(channel_id)})
