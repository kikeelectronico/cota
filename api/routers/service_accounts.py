from fastapi import APIRouter, Depends, Form, HTTPException
from fastapi.security import HTTPBasic, HTTPBasicCredentials
import hashlib
import secrets
import time
from uuid import uuid4

from config.constants import TOKEN_EXPIRATION_TIME
from database.database import db
from middleware.auth import user_auth
from schemas.service_accounts import (
    ServiceAccount,
    ServiceAccountCreate,
    ServiceAccountCreated,
    ServiceAccountPatch,
    ServiceAccountToken,
    ServiceAccountUpdate,
)

router = APIRouter()
basic_auth = HTTPBasic(auto_error=False)


def public_account(account):
    return {"client_id": account["client_id"], "name": account["name"]}


@router.get("/service-accounts", response_model=list[ServiceAccount])
async def get_service_accounts(principal=Depends(user_auth)):
    accounts = db.service_accounts.find(
        {},
        {"_id": 0, "client_id": 1, "name": 1},
    )
    return list(accounts)


@router.post(
    "/service-accounts",
    status_code=201,
    response_model=ServiceAccountCreated,
    dependencies=[Depends(user_auth)],
)
async def create_service_account(body: ServiceAccountCreate) -> ServiceAccountCreated:
    client_id = f"cota_{secrets.token_urlsafe(16)}"
    client_secret = secrets.token_urlsafe(32)
    account = {
        "_id": uuid4(),
        "client_id": client_id,
        "client_secret_hash": hashlib.sha256(client_secret.encode()).hexdigest(),
        "name": body.name,
    }
    db.service_accounts.insert_one(account)
    return {**public_account(account), "client_secret": client_secret}


@router.get("/service-accounts/{client_id}", response_model=ServiceAccount)
async def get_service_account(
    client_id: str,
    principal=Depends(user_auth),
) -> ServiceAccount:
    account = db.service_accounts.find_one(
        {"client_id": client_id},
        {"_id": 0, "client_id": 1, "name": 1},
    )
    if not account:
        raise HTTPException(status_code=404, detail="Service account not found")
    return account


@router.put("/service-accounts/{client_id}", response_model=ServiceAccount)
async def update_service_account(
    client_id: str,
    body: ServiceAccountUpdate,
    principal=Depends(user_auth),
) -> ServiceAccount:
    account = db.service_accounts.find_one({"client_id": client_id}, {"_id": 1})
    if not account:
        raise HTTPException(status_code=404, detail="Service account not found")

    updated = {"client_id": client_id, "name": body.name}
    current = db.service_accounts.find_one({"_id": account["_id"]}, {"client_secret_hash": 1})
    updated["client_secret_hash"] = current["client_secret_hash"]
    db.service_accounts.replace_one({"_id": account["_id"]}, updated)
    return public_account(updated)


@router.patch("/service-accounts/{client_id}", response_model=ServiceAccount)
async def patch_service_account(
    client_id: str,
    body: ServiceAccountPatch,
    principal=Depends(user_auth),
) -> ServiceAccount:
    account = db.service_accounts.find_one({"client_id": client_id}, {"_id": 1})
    if not account:
        raise HTTPException(status_code=404, detail="Service account not found")

    changes = body.model_dump(exclude_unset=True, exclude_none=True)
    if changes:
        db.service_accounts.update_one({"_id": account["_id"]}, {"$set": changes})

    updated = db.service_accounts.find_one(
        {"client_id": client_id},
        {"_id": 0, "client_id": 1, "name": 1},
    )
    if not updated:
        raise HTTPException(status_code=404, detail="Service account not found")
    return updated


@router.delete("/service-accounts/{client_id}", status_code=204)
async def delete_service_account(
    client_id: str,
    principal=Depends(user_auth),
):
    account = db.service_accounts.find_one({"client_id": client_id}, {"_id": 1})
    if not account:
        raise HTTPException(status_code=404, detail="Service account not found")

    db.service_account_tokens.delete_many({"service_account_id": account["_id"]})
    db.service_accounts.delete_one({"_id": account["_id"]})


@router.post("/service-accounts/oauth/token", response_model=ServiceAccountToken)
async def create_service_account_token(
    grant_type: str = Form(...),
    client_id: str | None = Form(None),
    client_secret: str | None = Form(None),
    basic_credentials: HTTPBasicCredentials | None = Depends(basic_auth),
) -> ServiceAccountToken:
    if grant_type != "client_credentials":
        raise HTTPException(status_code=400, detail="grant_type must be client_credentials")

    if basic_credentials:
        client_id = basic_credentials.username
        client_secret = basic_credentials.password
    if not client_id or not client_secret:
        raise HTTPException(status_code=401, detail="Client authentication is required")

    account = db.service_accounts.find_one({"client_id": client_id})
    secret_hash = hashlib.sha256(client_secret.encode()).hexdigest()
    if not account or not secrets.compare_digest(secret_hash, account.get("client_secret_hash", "")):
        raise HTTPException(status_code=401, detail="Invalid client credentials")

    token = secrets.token_urlsafe(32)
    expires_at = time.time() + TOKEN_EXPIRATION_TIME
    db.service_account_tokens.insert_one({
        "_id": uuid4(),
        "service_account_id": account["_id"],
        "token_hash": hashlib.sha256(token.encode()).hexdigest(),
        "expires_at": expires_at,
    })
    return {
        "access_token": token,
        "token_type": "Bearer",
        "expires_in": TOKEN_EXPIRATION_TIME,
    }
