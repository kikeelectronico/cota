from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import FileResponse
from typing import Optional
import time
import secrets
import base64
import hashlib
from uuid import uuid4
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.exceptions import InvalidSignature

from config.constants import CHALLENGE_EXPIRATION_TIME, TOKEN_EXPIRATION_TIME
from middleware.auth import (
    device_auth,
    user_or_service_account_auth,
    user_or_service_account_or_device_auth,
)
from schemas.channels import Channel
from schemas.devices import (
    DeviceChallenge,
    DeviceChallengeValidation,
    Device,
    DeviceConfig,
    DeviceCreate,
    DevicePatch,
    DevicePing,
    DevicePingRequest,
    DeviceUpdate,
    DeviceFirmwareUpdate,
    DeviceToken,
)

from database.database import db
from storage.storage import get_firmware_path

router = APIRouter()


def check_device_access(sn, principal):
    if principal["type"] == "device" and principal["sn"] != sn:
        raise HTTPException(status_code=403, detail="A device can only access itself")


def serialize_device(device):
    return {
        "name": device["name"],
        "sn": device["sn"],
        "channel": device["channel"],
        "firmware_version": device.get("firmware_version"),
        "config": device.get("config"),
        "last_contact": device.get("last_contact"),
    }


@router.get("/devices", response_model=list[Device], dependencies=[Depends(user_or_service_account_auth)])
async def get_devices():
    devices = db.devices.find(
        {},
        {"_id": 0, "name": 1, "sn": 1, "channel": 1,
         "firmware_version": 1, "config": 1, "last_contact": 1},
    )
    return [serialize_device(device) for device in devices]


@router.post("/devices", status_code=201, response_model=Device, dependencies=[Depends(user_or_service_account_auth)])
async def create_device(body: DeviceCreate) -> Device:
    device = body.model_dump()
    device["_id"] = uuid4()

    if db.devices.find_one({"sn": device["sn"]}):
        raise HTTPException(status_code=409, detail="Device already exists")

    db.devices.insert_one(device)
    return serialize_device(device)


@router.get("/devices/{sn}", response_model=Device)
async def get_device(sn: str, principal=Depends(user_or_service_account_or_device_auth)) -> Device:
    check_device_access(sn, principal)

    device = db.devices.find_one(
        {"sn": sn},
        {"_id": 0, "name": 1, "sn": 1, "channel": 1,
         "firmware_version": 1, "config": 1, "last_contact": 1},
    )
    if not device:
        raise HTTPException(status_code=404, detail="Device not found")

    return serialize_device(device)


@router.put("/devices/{sn}", response_model=Device, dependencies=[Depends(user_or_service_account_auth)])
async def update_device(sn: str, body: DeviceUpdate) -> Device:
    device = db.devices.find_one({"sn": sn})
    if not device:
        raise HTTPException(status_code=404, detail="Device not found")

    updated_device = dict(device)
    updated_device.update(body.model_dump())
    db.devices.replace_one({"_id": device["_id"]}, updated_device)
    return serialize_device(updated_device)


@router.patch("/devices/{sn}", response_model=Device, dependencies=[Depends(user_or_service_account_auth)])
async def patch_device(sn: str, body: DevicePatch) -> Device:
    device = db.devices.find_one({"sn": sn})
    if not device:
        raise HTTPException(status_code=404, detail="Device not found")

    changes = body.model_dump(exclude_unset=True)
    if "public_key" in changes:
        if changes["public_key"] is None:
            raise HTTPException(status_code=422, detail="public_key cannot be null")
        try:
            public_key = serialization.load_pem_public_key(changes["public_key"].encode())
        except (TypeError, ValueError):
            raise HTTPException(status_code=422, detail="Invalid public key")

        if not isinstance(public_key, rsa.RSAPublicKey):
            raise HTTPException(status_code=422, detail="Public key must be RSA")

    db.devices.update_one({"sn": sn}, {"$set": changes})
    device.update(changes)
    return serialize_device(device)


@router.put("/devices/{sn}/ping", response_model=DevicePing)
async def ping_device(
    sn: str,
    body: DevicePingRequest,
    principal=Depends(device_auth),
) -> DevicePing:
    check_device_access(sn, principal)

    device = db.devices.find_one({"sn": sn}, {"firmware_version": 1})
    if not device:
        raise HTTPException(status_code=404, detail="Device not found")

    last_contact = time.time()
    changes = {"last_contact": last_contact}
    if device.get("firmware_version") != body.firmware_version:
        changes["firmware_version"] = body.firmware_version

    db.devices.update_one({"sn": sn}, {"$set": changes})

    return {
        "sn": sn,
        "firmware_version": body.firmware_version,
        "last_contact": last_contact,
    }


@router.get("/devices/{sn}/auth/challenge")
async def create_challenge(sn: str) -> DeviceChallenge:

    device = db.devices.find_one({"sn": sn})
    if not device:
        raise HTTPException(status_code=404, detail="Device not found")

    challenge = secrets.token_hex(16)
    expires_at = time.time() + CHALLENGE_EXPIRATION_TIME

    db.challenges.insert_one({
        "sn": sn,
        "challenge": challenge,
        "expires_at": expires_at
    })

    return {
        "sn": sn,
        "challenge": challenge,
        "expires_at": expires_at
    }


@router.post("/devices/{sn}/auth/token")
async def verify_device_auth(sn: str, body: DeviceChallengeValidation) -> DeviceToken:
    challenge = body.model_dump()

    if challenge["sn"] != sn:
        raise HTTPException(status_code=403, detail="Device serial number does not match")

    challenge_entry = db.challenges.find_one({
        "sn": challenge["sn"],
        "challenge": challenge["challenge"]
    })

    if not challenge_entry:
        raise HTTPException(status_code=403, detail="Invalid challenge")

    # Validate the expiration stored by the server
    if challenge_entry.get("expires_at", 0) <= time.time():
        db.challenges.delete_one({"_id": challenge_entry["_id"]})
        raise HTTPException(status_code=403, detail="Expired challenge")

    # Get the device public key
    device = db.devices.find_one({"sn": challenge["sn"]}, {"_id": 0, "public_key": 1})
    if not device or "public_key" not in device:
        raise HTTPException(status_code=404, detail="Device not found or without public key")

    public_key_pem = device["public_key"]
    public_key = serialization.load_pem_public_key(public_key_pem.encode())

    # Verify the signature
    try:
        public_key.verify(
            base64.b64decode(challenge["signature"]),
            challenge["challenge"].encode(),
            padding.PKCS1v15(),
            hashes.SHA256()
        )
    except InvalidSignature:
        raise HTTPException(status_code=403, detail="Invalid signature")

    # Delete challenge
    db.challenges.delete_one({"_id": challenge_entry["_id"]})

    # Create the acess token
    token = secrets.token_hex(32)
    token_hash = hashlib.sha256(token.encode()).hexdigest()
    expires_at = time.time() + TOKEN_EXPIRATION_TIME

    filter = {"sn": challenge["sn"]}
    data = {
        "access_token": {
            "token_hash": token_hash,
            "expires_at": expires_at
        }
    }
    result = db.devices.update_one(filter, {"$set": data})
    update_status = result._UpdateResult__raw_result["updatedExisting"]

    if not update_status:
        raise HTTPException(status_code=500, detail="Unable to create the access token")

    return {
        "sn": challenge["sn"],
        "access_token": token,
        "expires_at": expires_at
    }


def get_device_channel(device):
    channel_data = db.channels.find_one({"_id": device["channel"]})
    if not channel_data:
        raise HTTPException(status_code=404, detail="Channel not found")

    channel_data["id"] = channel_data.pop("_id")
    return Channel(**channel_data)


def get_channel_firmware(channel):
    if not channel.firmware_id or not channel.firmware_release_code:
        return None
    release = db.firmware_releases.find_one(
        {
            "firmware_id": channel.firmware_id,
            "version_code": channel.firmware_release_code,
        },
        {"_id": 1, "checksum_sha256": 1},
    )
    if not release:
        return None
    return {
        "release_id": release["_id"],
        "firmware_id": channel.firmware_id,
        "version_code": channel.firmware_release_code,
        "checksum_sha256": release["checksum_sha256"],
    }


@router.get("/devices/{sn}/ota/config", response_model=DeviceConfig)
async def get_device_config(sn: str, principal=Depends(user_or_service_account_or_device_auth)) -> DeviceConfig:
    check_device_access(sn, principal)

    device = db.devices.find_one({"sn": sn})
    if not device:
        raise HTTPException(status_code=404, detail="Device not found")

    channel = get_device_channel(device)
    config = channel.config.copy()
    config.update(device.get("config") or {})

    return config


@router.get("/devices/{sn}/ota/firmwares", response_model=DeviceFirmwareUpdate)
async def get_firmware_update(sn: str, principal=Depends(user_or_service_account_or_device_auth)) -> DeviceFirmwareUpdate:
    check_device_access(sn, principal)

    device = db.devices.find_one({"sn": sn})
    if not device:
        raise HTTPException(status_code=404, detail="Device not found")

    channel = get_device_channel(device)
    firmware = get_channel_firmware(channel)
    if not firmware:
        raise HTTPException(status_code=404, detail="Firmware not found")

    firmware_version = device.get("firmware_version")
    latest_version = firmware["version_code"] if firmware else firmware_version
    update_available = firmware is not None and latest_version != firmware_version

    return {
        "update_available": update_available,
        "current_version": firmware_version,
        "latest_version": latest_version,
        "download_url": (
            f"/devices/{sn}/ota/firmware/bin"
            if update_available else None
        ),
        "checksum_sha256": firmware["checksum_sha256"] if firmware else None
    }


@router.get("/devices/{sn}/ota/firmware/bin")
async def get_firmware_bin(sn: str, principal=Depends(user_or_service_account_or_device_auth)):
    check_device_access(sn, principal)

    device = db.devices.find_one({"sn": sn})
    if not device:
        raise HTTPException(status_code=404, detail="Device not found")

    channel = get_device_channel(device)
    firmware = get_channel_firmware(channel)
    if not firmware:
        raise HTTPException(status_code=404, detail="Firmware not found")

    try:
        firmware_path = get_firmware_path(str(firmware["release_id"]))
    except (FileNotFoundError, ValueError):
        raise HTTPException(status_code=404, detail="Firmware binary not found")

    return FileResponse(
        firmware_path,
        media_type="application/octet-stream",
        filename=f"{firmware['version_code']}.bin",
    )
