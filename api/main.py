from fastapi import FastAPI
from routers import channels, devices, users

app = FastAPI()
app.include_router(devices.router)
app.include_router(channels.router)
app.include_router(users.router)

if __name__ == "__main__":
   import uvicorn
   uvicorn.run(
        "main:app",
        host="0.0.0.0",
        port=8001,
        reload=True,
    )
