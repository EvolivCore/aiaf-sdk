"""The site's own statement that it verifies AIAF agents: ``/.well-known/aiaf-relying-party``
(AIAF §6.5). Optional, and **off unless the site switches it on** (``publish_policy=True``).

It is generated from the configuration the middleware enforces, so the two cannot drift::

    {"aiaf_relying_party": 1,
     "registries": ["https://api.evolivcore.com"],
     "minimum_assurance": {"oal": 1},
     "contact": "mailto:security@shop.example",        # only if policy_contact is set
     "directory_listing": ["https://api.evolivcore.com"]}   # only if list_in_directory is set

Serving it calls nobody. ``directory_listing`` is the site's consent to be named in that
registry's public list of verifying sites; the registry reads the file only after someone asks it
to (``POST <issuer>/v1/sites {"domain": ...}``), and takes the site off when the consent is gone.
"""

from __future__ import annotations

import json
from typing import Any

WELL_KNOWN_PATH = "/.well-known/aiaf-relying-party"
DOCUMENT_VERSION = 1


def relying_party_document(config: Any) -> dict[str, Any] | None:
    """The document for ``config`` (a RelyingPartyConfig), or None when publishing is off."""
    if not getattr(config, "publish_policy", False):
        if getattr(config, "list_in_directory", False):
            raise ValueError("list_in_directory needs publish_policy=True")
        return None
    issuer = config.issuer.rstrip("/")
    document: dict[str, Any] = {"aiaf_relying_party": DOCUMENT_VERSION, "registries": [issuer]}
    floors = {name: int(getattr(config, f"min_{name}", 0) or 0) for name in ("agal", "oal", "kal")}
    floors = {name: level for name, level in floors.items() if level > 0}
    if floors:
        document["minimum_assurance"] = floors
    contact = getattr(config, "policy_contact", None)
    if contact:
        if not isinstance(contact, str) or not contact.startswith(("mailto:", "https://")) \
                or any(ch.isspace() for ch in contact) or len(contact) > 320:
            raise ValueError("policy_contact must be a mailto: or https:// address")
        document["contact"] = contact
    if getattr(config, "list_in_directory", False):
        document["directory_listing"] = [issuer]
    return document


def relying_party_response(config: Any) -> tuple[bytes, list[tuple[str, str]]] | None:
    """The body and headers to answer GET/HEAD on WELL_KNOWN_PATH with, or None when off."""
    document = relying_party_document(config)
    if document is None:
        return None
    body = json.dumps(document, separators=(",", ":")).encode()
    return body, [("content-type", "application/json"), ("cache-control", "public, max-age=3600"),
                  ("content-length", str(len(body)))]


__all__ = ["DOCUMENT_VERSION", "WELL_KNOWN_PATH", "relying_party_document", "relying_party_response"]
