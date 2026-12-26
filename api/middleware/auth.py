from fastapi import Depends, HTTPException
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
import hashlib
import time

from database.database import db

bearer = HTTPBearer(auto_error=False)


def unauthorized():
    raise HTTPException(
        status_code=401,
        detail="Invalid or expired access token",
        headers={"WWW-Authenticate": "Bearer"}
    )


async def user_auth(credentials: HTTPAuthorizationCredentials = Depends(bearer)):
    if not credentials:
        unauthorized()

    token_hash = hashlib.sha256(credentials.credentials.encode()).hexdigest()
    token = db.user_tokens.find_one({
        "token_hash": token_hash,
        "expires_at": {"$gt": time.time()}
    })
    if not token:
        unauthorized()

    user = db.users.find_one({"_id": token["user_id"]}, {"_id": 0, "username": 1})
    if not user:
        unauthorized()

    return {"type": "user", "username": user["username"]}


async def service_account_auth(credentials: HTTPAuthorizationCredentials = Depends(bearer)):
    if not credentials:
        unauthorized()

    token_hash = hashlib.sha256(credentials.credentials.encode()).hexdigest()
    token = db.service_account_tokens.find_one({
        "token_hash": token_hash,
        "expires_at": {"$gt": time.time()},
    })
    if not token:
        unauthorized()

    account = db.service_accounts.find_one(
        {"_id": token["service_account_id"]},
        {"_id": 0, "client_id": 1},
    )
    if not account:
        unauthorized()

    return {"type": "service_account", "client_id": account["client_id"]}


async def user_or_service_account_auth(
    credentials: HTTPAuthorizationCredentials = Depends(bearer),
):
    if not credentials:
        unauthorized()

    token_hash = hashlib.sha256(credentials.credentials.encode()).hexdigest()
    token = db.user_tokens.find_one({
        "token_hash": token_hash,
        "expires_at": {"$gt": time.time()},
    })
    if token:
        user = db.users.find_one({"_id": token["user_id"]}, {"_id": 0, "username": 1})
        if user:
            return {"type": "user", "username": user["username"]}

    token = db.service_account_tokens.find_one({
        "token_hash": token_hash,
        "expires_at": {"$gt": time.time()},
    })
    if token:
        account = db.service_accounts.find_one(
            {"_id": token["service_account_id"]},
            {"_id": 0, "client_id": 1},
        )
        if account:
            return {"type": "service_account", "client_id": account["client_id"]}

    unauthorized()


async def device_auth(credentials: HTTPAuthorizationCredentials = Depends(bearer)):
    if not credentials:
        unauthorized()

    token_hash = hashlib.sha256(credentials.credentials.encode()).hexdigest()
    device = db.devices.find_one({
        "access_token.token_hash": token_hash,
        "access_token.expires_at": {"$gt": time.time()}
    }, {"_id": 0, "sn": 1})
    if not device:
        unauthorized()

    return {"type": "device", "sn": device["sn"]}


async def user_or_device_auth(credentials: HTTPAuthorizationCredentials = Depends(bearer)):
    if not credentials:
        unauthorized()

    token_hash = hashlib.sha256(credentials.credentials.encode()).hexdigest()
    token = db.user_tokens.find_one({
        "token_hash": token_hash,
        "expires_at": {"$gt": time.time()}
    })
    if token:
        user = db.users.find_one({"_id": token["user_id"]}, {"_id": 0, "username": 1})
        if user:
            return {"type": "user", "username": user["username"]}

    token_hash = hashlib.sha256(credentials.credentials.encode()).hexdigest()
    device = db.devices.find_one({
        "access_token.token_hash": token_hash,
        "access_token.expires_at": {"$gt": time.time()}
    }, {"_id": 0, "sn": 1})
    if device:
        return {"type": "device", "sn": device["sn"]}

    unauthorized()


async def user_or_service_account_or_device_auth(
    credentials: HTTPAuthorizationCredentials = Depends(bearer),
):
    if not credentials:
        unauthorized()

    token_hash = hashlib.sha256(credentials.credentials.encode()).hexdigest()
    token = db.user_tokens.find_one({
        "token_hash": token_hash,
        "expires_at": {"$gt": time.time()},
    })
    if token:
        user = db.users.find_one({"_id": token["user_id"]}, {"_id": 0, "username": 1})
        if user:
            return {"type": "user", "username": user["username"]}

    token = db.service_account_tokens.find_one({
        "token_hash": token_hash,
        "expires_at": {"$gt": time.time()},
    })
    if token:
        account = db.service_accounts.find_one(
            {"_id": token["service_account_id"]},
            {"_id": 0, "client_id": 1},
        )
        if account:
            return {"type": "service_account", "client_id": account["client_id"]}

    device = db.devices.find_one({
        "access_token.token_hash": token_hash,
        "access_token.expires_at": {"$gt": time.time()},
    }, {"_id": 0, "sn": 1})
    if device:
        return {"type": "device", "sn": device["sn"]}

    unauthorized()
