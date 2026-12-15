"""Read-only namespace context for operator dashboards."""
from pydantic import BaseModel, ConfigDict


class NamespaceResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    slug: str
    name: str
    kind: str
    is_active: bool
