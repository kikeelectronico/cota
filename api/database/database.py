
import pymongo
import os
from bson.binary import UuidRepresentation

if not os.environ.get("MONGO_URI"):
    from dotenv import load_dotenv
    load_dotenv(dotenv_path=".env")

MONGO_URI = os.environ.get(
    "MONGO_URI",
    "mongodb://localhost:27017"
)

client = pymongo.MongoClient(
    MONGO_URI,
    uuidRepresentation=UuidRepresentation.STANDARD,
)
db = client["cota"]
