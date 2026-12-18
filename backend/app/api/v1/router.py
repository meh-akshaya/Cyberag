"""API v1 router aggregating all domain routers."""

from fastapi import APIRouter

from app.api.v1 import auth, chat, collections, documents, health

api_v1_router = APIRouter()
api_v1_router.include_router(health.router)
api_v1_router.include_router(auth.router)
api_v1_router.include_router(collections.router)
api_v1_router.include_router(documents.router)
api_v1_router.include_router(chat.router)
