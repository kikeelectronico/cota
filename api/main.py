from contextlib import asynccontextmanager
import os
from uuid import uuid4

from dotenv import load_dotenv
from fastapi import FastAPI

from database.database import client, db
from routers import channels, devices, firmwares, service_accounts, users


def initialize_database():
    load_dotenv(dotenv_path=".env")
    client.admin.command("ping")
    db.users.create_index("username", unique=True)
    db.service_accounts.create_index("client_id", unique=True)

    if db.users.count_documents({}) > 0:
        return

    username = os.environ.get("INITIAL_USER_USERNAME")
    password = os.environ.get("INITIAL_USER_PASSWORD")
    if not username or not password:
        raise RuntimeError(
            "INITIAL_USER_USERNAME and INITIAL_USER_PASSWORD are required to create the initial user"
        )

    db.users.insert_one({
        "_id": uuid4(),
        "username": username,
        "password_hash": users.get_password_hash(password),
        "name": username
    })


@asynccontextmanager
async def lifespan(app: FastAPI):
    initialize_database()
    yield


app = FastAPI(lifespan=lifespan)
app.include_router(devices.router)
app.include_router(channels.router)
app.include_router(firmwares.router)
app.include_router(users.router)
app.include_router(service_accounts.router)

if __name__ == "__main__":
   import uvicorn
   uvicorn.run(
        "main:app",
        host="0.0.0.0",
        port=8001,
        reload=True,
    )
