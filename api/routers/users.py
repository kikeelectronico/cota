from fastapi import APIRouter, Depends, HTTPException
import hashlib
import hmac
import secrets
import time
from uuid import uuid4

from config.constants import TOKEN_EXPIRATION_TIME
from database.database import db
from middleware.auth import user_auth
from schemas.users import User, UserCreate, UserCredentials, UserPatch, UserToken, UserUpdate

router = APIRouter()

PASSWORD_HASH_ITERATIONS = 600000


def get_password_hash(password: str) -> str:
    salt = secrets.token_hex(16)
    password_hash = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode(),
        salt.encode(),
        PASSWORD_HASH_ITERATIONS
    ).hex()

    return f"{PASSWORD_HASH_ITERATIONS}${salt}${password_hash}"


def verify_password(password: str, stored_hash: str) -> bool:
    try:
        iterations, salt, expected_hash = stored_hash.split("$", 2)
        password_hash = hashlib.pbkdf2_hmac(
            "sha256",
            password.encode(),
            salt.encode(),
            int(iterations)
        ).hex()
    except (AttributeError, ValueError):
        return False

    return hmac.compare_digest(password_hash, expected_hash)


def check_username(username: str, user_id=None):
    filter = {"username": username}
    if user_id:
        filter["_id"] = {"$ne": user_id}

    if db.users.find_one(filter, {"_id": 1}):
        raise HTTPException(status_code=409, detail="Username already exists")


def check_user_access(username: str, principal):
    if principal["username"] != username:
        raise HTTPException(status_code=403, detail="Users can only access their own profile")


@router.get("/users", response_model=list[User])
async def get_users(principal=Depends(user_auth)):
    user = db.users.find_one(
        {"username": principal["username"]},
        {"_id": 0, "username": 1, "name": 1}
    )
    if not user:
        raise HTTPException(status_code=401, detail="User not found")

    return [user]


@router.post("/users", status_code=201, response_model=User, dependencies=[Depends(user_auth)])
async def create_user(body: UserCreate) -> User:
    check_username(body.username)

    user = {
        "_id": str(uuid4()),
        "username": body.username,
        "password_hash": get_password_hash(body.password),
        "name": body.name
    }
    db.users.insert_one(user)

    return {"username": user["username"], "name": user["name"]}


@router.get("/users/{username}", response_model=User)
async def get_user(username: str, principal=Depends(user_auth)) -> User:
    check_user_access(username, principal)

    user = db.users.find_one(
        {"username": username},
        {"_id": 0, "username": 1, "name": 1}
    )
    if not user:
        raise HTTPException(status_code=404, detail="User not found")

    return user


@router.put("/users/{username}", response_model=User)
async def update_user(username: str, body: UserUpdate, principal=Depends(user_auth)) -> User:
    check_user_access(username, principal)

    user = db.users.find_one({"username": username}, {"_id": 1})
    if not user:
        raise HTTPException(status_code=404, detail="User not found")

    check_username(body.username, user["_id"])
    updated_user = {
        "username": body.username,
        "password_hash": get_password_hash(body.password),
        "name": body.name
    }
    db.users.replace_one({"_id": user["_id"]}, updated_user)
    db.user_tokens.delete_many({"user_id": user["_id"]})

    return {"username": updated_user["username"], "name": updated_user["name"]}


@router.patch("/users/{username}", response_model=User)
async def patch_user(username: str, body: UserPatch, principal=Depends(user_auth)) -> User:
    check_user_access(username, principal)

    user = db.users.find_one({"username": username}, {"_id": 1})
    if not user:
        raise HTTPException(status_code=404, detail="User not found")

    changes = body.model_dump(exclude_unset=True, exclude_none=True)
    if "username" in changes:
        check_username(changes["username"], user["_id"])
    if "password" in changes:
        changes["password_hash"] = get_password_hash(changes.pop("password"))
        db.user_tokens.delete_many({"user_id": user["_id"]})

    if changes:
        db.users.update_one({"_id": user["_id"]}, {"$set": changes})

    updated_username = changes.get("username", username)
    user = db.users.find_one(
        {"username": updated_username},
        {"_id": 0, "username": 1, "name": 1}
    )
    if not user:
        raise HTTPException(status_code=404, detail="User not found")

    return user


@router.delete("/users/{username}", status_code=204)
async def delete_user(username: str, principal=Depends(user_auth)):
    check_user_access(username, principal)

    user = db.users.find_one({"username": username}, {"_id": 1})
    if not user:
        raise HTTPException(status_code=404, detail="User not found")

    db.user_tokens.delete_many({"user_id": user["_id"]})
    db.users.delete_one({"_id": user["_id"]})


@router.post("/users/auth/token", response_model=UserToken)
async def create_user_token(body: UserCredentials) -> UserToken:
    user = db.users.find_one({"username": body.username})
    if not user or not verify_password(body.password, user.get("password_hash")):
        raise HTTPException(status_code=401, detail="Invalid username or password")

    token = secrets.token_urlsafe(32)
    expires_at = time.time() + TOKEN_EXPIRATION_TIME
    token_hash = hashlib.sha256(token.encode()).hexdigest()

    db.user_tokens.insert_one({
        "_id": str(uuid4()),
        "user_id": user["_id"],
        "token_hash": token_hash,
        "expires_at": expires_at
    })

    return {
        "username": user["username"],
        "access_token": token,
        "expires_at": expires_at
    }
