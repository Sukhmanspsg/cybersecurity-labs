"""Fictional in-process authorization policies. No network access or external targets."""
from dataclasses import dataclass


@dataclass(frozen=True)
class Identity:
    tenant: str
    role: str


@dataclass(frozen=True)
class Document:
    owner: str
    tenant: str


IDENTITIES = {
    "alice": Identity("north", "editor"),
    "bob": Identity("north", "viewer"),
    "chris": Identity("south", "editor"),
    "north-admin": Identity("north", "admin"),
}
DOCUMENTS = {
    "doc-a": Document("alice", "north"),
    "doc-b": Document("bob", "north"),
    "doc-c": Document("chris", "south"),
}
ACTIONS = {"read", "update"}


def assess_request(actor, object_id, action, *, repaired: bool) -> int:
    """Return an HTTP-style status code from a deterministic synthetic policy.

    The original policy authenticates users but omits object/role checks.
    The revised policy denies by default, isolates tenants, requires ownership
    or tenant administration, and disallows updates by viewers.
    """
    if not isinstance(actor, str) or actor not in IDENTITIES:
        return 401
    if not isinstance(action, str) or action not in ACTIONS:
        return 400
    if not isinstance(object_id, str) or object_id not in DOCUMENTS:
        return 404
    if not repaired:
        return 200
    identity, document = IDENTITIES[actor], DOCUMENTS[object_id]
    if identity.tenant != document.tenant:
        return 404
    if identity.role != "admin" and document.owner != actor:
        return 404
    if action == "update" and identity.role not in {"editor", "admin"}:
        return 403
    return 200
