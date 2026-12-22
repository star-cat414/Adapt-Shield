"""Database health response contract."""

from typing import Literal

from pydantic import BaseModel


class DatabaseHealthResponse(BaseModel):
    status: Literal["connected"]
    database: str
