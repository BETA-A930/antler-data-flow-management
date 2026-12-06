from __future__ import annotations

import json
import os
import re
import ssl
from urllib.error import HTTPError, URLError
from urllib.parse import unquote, urlsplit
from urllib.request import Request, urlopen


class DatabaseApiError(RuntimeError):
    """A safe, user-facing database API error."""


class DatabaseApiClient:
    """Read-only JSON REST API client configured through environment variables.

    This client intentionally supports GET only. API keys are sent only over
    HTTPS and are never included in responses or exception messages.
    """

    MAX_RESPONSE_BYTES = 1_048_576

    def __init__(
        self,
        base_url: str,
        api_key: str,
        *,
        auth_header: str = "Authorization",
        auth_scheme: str = "Bearer",
        timeout: float = 10.0,
    ) -> None:
        parsed = urlsplit(base_url)
        if parsed.scheme.lower() != "https" or not parsed.hostname:
            raise ValueError("database API URL must be an HTTPS URL")
        if parsed.username or parsed.password or parsed.query or parsed.fragment:
            raise ValueError("database API URL must not include credentials, query, or fragment")
        if not api_key:
            raise ValueError("database API key is required")
        if not re.fullmatch(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+", auth_header):
            raise ValueError("invalid database API authentication header")
        if "\r" in auth_scheme or "\n" in auth_scheme:
            raise ValueError("invalid database API authentication scheme")
        if timeout <= 0:
            raise ValueError("timeout must be positive")

        self.base_url = base_url.rstrip("/") + "/"
        self.api_key = api_key
        self.auth_header = auth_header
        self.auth_scheme = auth_scheme.strip()
        self.timeout = timeout

    @classmethod
    def from_env(cls) -> "DatabaseApiClient":
        base_url = os.environ.get("ANTLER_DATABASE_API_URL", "").strip()
        api_key = os.environ.get("ANTLER_DATABASE_API_KEY", "")
        if not base_url or not api_key:
            raise DatabaseApiError(
                "configure ANTLER_DATABASE_API_URL and ANTLER_DATABASE_API_KEY on the server"
            )
        return cls(
            base_url,
            api_key,
            auth_header=os.environ.get("ANTLER_DATABASE_AUTH_HEADER", "Authorization"),
            auth_scheme=os.environ.get("ANTLER_DATABASE_AUTH_SCHEME", "Bearer"),
        )

    def get(self, endpoint: str) -> object:
        """Fetch JSON from a relative API endpoint using HTTPS GET only."""
        endpoint = endpoint.strip()
        parsed = urlsplit(endpoint)
        if (
            not endpoint
            or parsed.scheme
            or parsed.netloc
            or parsed.fragment
            or endpoint.startswith("//")
            or "\\" in endpoint
            or any(ord(char) < 32 for char in endpoint)
        ):
            raise DatabaseApiError("endpoint must be a relative API path")

        decoded_path = unquote(parsed.path)
        if any(segment == ".." for segment in decoded_path.split("/")):
            raise DatabaseApiError("endpoint path traversal is not allowed")

        url = self.base_url + endpoint.lstrip("/")
        target = urlsplit(url)
        base = urlsplit(self.base_url)
        if target.scheme != "https" or target.hostname != base.hostname or target.port != base.port:
            raise DatabaseApiError("endpoint must stay on the configured HTTPS API host")

        auth_value = f"{self.auth_scheme} {self.api_key}".strip()
        request = Request(
            url,
            headers={self.auth_header: auth_value, "Accept": "application/json"},
            method="GET",
        )
        try:
            with urlopen(request, timeout=self.timeout, context=ssl.create_default_context()) as response:
                content_length = response.headers.get("Content-Length")
                if content_length and int(content_length) > self.MAX_RESPONSE_BYTES:
                    raise DatabaseApiError("database API response exceeds the 1 MiB limit")
                body = response.read(self.MAX_RESPONSE_BYTES + 1)
        except HTTPError as error:
            # Do not echo server bodies or request headers, which may contain secrets.
            raise DatabaseApiError(f"database API returned HTTP {error.code}") from None
        except (URLError, TimeoutError, OSError, ssl.SSLError):
            raise DatabaseApiError("could not connect to the database API") from None

        if len(body) > self.MAX_RESPONSE_BYTES:
            raise DatabaseApiError("database API response exceeds the 1 MiB limit")
        try:
            return json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise DatabaseApiError("database API response was not valid JSON") from None
