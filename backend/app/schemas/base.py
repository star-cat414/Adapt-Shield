"""Shared schema base classes."""

from pydantic import BaseModel, ConfigDict


class ORMModel(BaseModel):
    """Base for read models populated from SQLAlchemy instances."""

    model_config = ConfigDict(from_attributes=True)


class InputModel(BaseModel):
    """Base for validated write models."""

    model_config = ConfigDict(extra="forbid")
