"""Cliente HTTP GLPI con sesión y credenciales aisladas por tenant."""

from __future__ import annotations

from typing import Any
from urllib.parse import urljoin

import requests

from src.assets.assets import GlpiOperationError


class GlpiApiClient:
    """Adaptador REST mínimo que no registra ni devuelve tokens."""

    def __init__(
        self,
        api_url: str,
        app_token: str,
        user_token: str,
        *,
        http_client: Any | None = None,
        timeout: tuple[int, int] = (5, 30),
    ) -> None:
        self.api_url = api_url.strip().rstrip("/") + "/"
        self.app_token = app_token
        self.user_token = user_token
        self.http_client = http_client or requests.Session()
        self.timeout = timeout
        self._session_token: str | None = None

    def _init_session(self) -> str:
        response = self.http_client.request(
            "GET",
            urljoin(self.api_url, "initSession"),
            params={"app_token": self.app_token, "user_token": self.user_token},
            headers={"Authorization": f"user_token {self.user_token}", "App-Token": self.app_token},
            timeout=self.timeout,
        )
        self._raise(response)
        try:
            token = str(response.json().get("session_token", "")).strip()
        except (AttributeError, ValueError) as error:
            raise GlpiOperationError(502, "respuesta GLPI inválida") from error
        if not token:
            raise GlpiOperationError(502, "GLPI no devolvió sesión")
        return token

    def request(self, method: str, path: str, json: dict[str, Any] | None = None) -> dict[str, Any]:
        token = self._session_token or self._init_session()
        response = self.http_client.request(
            method,
            urljoin(self.api_url, path.lstrip("/")),
            json=json,
            headers={"Session-Token": token, "App-Token": self.app_token},
            timeout=self.timeout,
        )
        if response.status_code == 401:
            self._session_token = self._init_session()
            response = self.http_client.request(
                method,
                urljoin(self.api_url, path.lstrip("/")),
                json=json,
                headers={"Session-Token": self._session_token, "App-Token": self.app_token},
                timeout=self.timeout,
            )
        self._raise(response)
        try:
            payload = response.json()
        except (AttributeError, ValueError) as error:
            raise GlpiOperationError(502, "respuesta GLPI inválida") from error
        if not isinstance(payload, dict):
            raise GlpiOperationError(502, "respuesta GLPI inconsistente")
        return payload

    @staticmethod
    def _raise(response: Any) -> None:
        if response.status_code >= 400:
            status_code = int(response.status_code)
            public_status = status_code if status_code in (400, 401, 403, 404, 409, 429) else 502
            raise GlpiOperationError(public_status, f"GLPI devolvió HTTP {status_code}")
