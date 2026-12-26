from fastapi import APIRouter, Depends, HTTPException
from pydantic import UUID4
from uuid import uuid4

from database.database import db
from middleware.auth import user_or_service_account_auth
from schemas.channels import Channel, ChannelCreate, ChannelPatch, ChannelUpdate


router = APIRouter(dependencies=[Depends(user_or_service_account_auth)])


def get_channel_projection():
    return {
        "$project": {
            "_id": 0,
            "id": "$_id",
            "name": 1,
            "description": 1,
            "device_type": 1,
            "config": 1,
            "firmware_id": 1,
            "firmware_release_code": 1,
        }
    }


def validate_release(device_type, firmware_id, version_code):
    if firmware_id is None and version_code is None:
        return
    if firmware_id is None or version_code is None:
        raise HTTPException(
            status_code=422,
            detail="firmware_id and firmware_release_code must be provided together",
        )

    firmware = db.firmwares.find_one({"_id": firmware_id}, {"device_type": 1})
    if not firmware:
        raise HTTPException(status_code=404, detail="Firmware not found")
    if firmware.get("device_type") != device_type:
        raise HTTPException(status_code=422, detail="Firmware device type does not match channel")

    release = db.firmware_releases.find_one({
        "firmware_id": firmware_id,
        "version_code": version_code,
    }, {"_id": 1})
    if not release:
        raise HTTPException(status_code=404, detail="Firmware release not found")


def get_channel_or_404(channel_id):
    channel = db.channels.find_one({"_id": channel_id})
    if not channel:
        raise HTTPException(status_code=404, detail="Channel not found")
    return channel


def get_channel_response(channel_id):
    channel = db.channels.aggregate([
        {"$match": {"_id": channel_id}},
        get_channel_projection(),
    ])
    channel = next(channel, None)
    if not channel:
        raise HTTPException(status_code=404, detail="Channel not found")
    return channel


@router.get("/channels", response_model=list[Channel])
async def get_channels():
    return list(db.channels.aggregate([get_channel_projection()]))


@router.post("/channels", status_code=201, response_model=Channel)
async def create_channel(body: ChannelCreate) -> Channel:
    channel_id = uuid4()
    channel = body.model_dump()
    validate_release(
        channel["device_type"],
        channel.get("firmware_id"),
        channel.get("firmware_release_code"),
    )
    channel["_id"] = channel_id
    db.channels.insert_one(channel)
    return get_channel_response(channel_id)


@router.get("/channels/{channel_id}", response_model=Channel)
async def get_channel_by_id(channel_id: UUID4) -> Channel:
    return get_channel_response(channel_id)


@router.put("/channels/{channel_id}", response_model=Channel)
async def update_channel(channel_id: UUID4, body: ChannelUpdate) -> Channel:
    get_channel_or_404(channel_id)
    channel = body.model_dump()
    validate_release(
        channel["device_type"],
        channel.get("firmware_id"),
        channel.get("firmware_release_code"),
    )
    db.channels.update_one({"_id": channel_id}, {"$set": channel})
    return get_channel_response(channel_id)


@router.patch("/channels/{channel_id}", response_model=Channel)
async def patch_channel(channel_id: UUID4, body: ChannelPatch) -> Channel:
    current = get_channel_or_404(channel_id)
    changes = body.model_dump(exclude_unset=True)
    firmware_fields = {"firmware_id", "firmware_release_code"} & changes.keys()
    next_device_type = changes.get("device_type", current["device_type"])
    next_firmware_id = changes.get("firmware_id", current.get("firmware_id"))
    next_release_code = changes.get(
        "firmware_release_code",
        current.get("firmware_release_code"),
    )

    if firmware_fields:
        changes["firmware_id"] = next_firmware_id
        changes["firmware_release_code"] = next_release_code

    if firmware_fields or "device_type" in changes:
        validate_release(
            next_device_type,
            next_firmware_id,
            next_release_code,
        )

    if changes:
        db.channels.update_one({"_id": channel_id}, {"$set": changes})

    return get_channel_response(channel_id)


@router.delete("/channels/{channel_id}", status_code=204)
async def delete_channel(channel_id: UUID4):
    get_channel_or_404(channel_id)
    db.channels.delete_one({"_id": channel_id})
