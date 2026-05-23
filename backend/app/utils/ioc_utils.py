from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlparse

IOC_PATTERNS = {
    "md5": re.compile(r"^[a-fA-F0-9]{32}$"),
    "sha1": re.compile(r"^[a-fA-F0-9]{40}$"),
    "sha256": re.compile(r"^[a-fA-F0-9]{64}$"),
    "email": re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$"),
    "domain": re.compile(r"^(?=.{3,253}$)(?:[a-zA-Z0-9-]{1,63}\.)+[a-zA-Z]{2,63}$"),
}


def detect_ioc_type(value: str) -> str:
    candidate = value.strip()

    try:
        ipaddress.ip_address(candidate)
        return "ip"
    except ValueError:
        pass

    parsed = urlparse(candidate)
    if parsed.scheme in {"http", "https"} and parsed.netloc:
        return "url"

    for ioc_type, pattern in IOC_PATTERNS.items():
        if pattern.match(candidate):
            return ioc_type

    if " " in candidate and any(token in candidate.lower() for token in ["get ", "post ", "http/", "nginx"]):
        return "log"

    if any(token in candidate for token in ["/", "mozilla", "curl", "bot"]):
        return "user_agent"

    return "domain"

