from fastapi import APIRouter, HTTPException
from pydantic import UUID4
from uuid import uuid4

from database.database import db
from schemas.channels import Channel, ChannelCreate, ChannelPatch, ChannelUpdate

router = APIRouter()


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
    channel = body.dict()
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
        {"$set": body.dict()}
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

    changes = body.dict(exclude_unset=True)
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
