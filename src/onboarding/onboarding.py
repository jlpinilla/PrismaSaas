"""Flujos seguros de invitación, MFA, OIDC y credenciales de cliente."""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import time
from dataclasses import dataclass, field
from typing import Callable
from urllib.parse import urlencode


def _digest(value: str) -> str:
    """Calcula el digest de un token que nunca debe persistirse en claro."""
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


@dataclass
class _Invitation:
    """Estado privado de una invitación temporal."""

    token_digest: str
    tenant_id: str
    expires_at: float
    revoked: bool = False
    consumed: bool = False


class InvitationStore:
    """Genera y consume invitaciones HTTPS de un solo uso."""

    def __init__(self, base_url: str, clock: Callable[[], float] = time.time) -> None:
        """Configura una URL HTTPS y un reloj inyectable para pruebas."""
        if not base_url.startswith("https://"):
            raise ValueError("la invitación requiere HTTPS")
        self._base_url = base_url.rstrip("/")
        self._clock = clock
        self._items: dict[str, _Invitation] = {}

    def create(self, tenant_id: str, ttl_seconds: int = 900) -> str:
        """Crea un token aleatorio y devuelve la URL una sola vez."""
        if ttl_seconds <= 0:
            raise ValueError("ttl_seconds debe ser positivo")
        token = secrets.token_urlsafe(32)
        self._items[_digest(token)] = _Invitation(_digest(token), tenant_id, self._clock() + ttl_seconds)
        return f"{self._base_url}/onboarding/{tenant_id}?{urlencode({'token': token})}"

    def consume(self, token: str, tenant_id: str, explicit_confirmation: bool) -> None:
        """Consume la invitación solo tras confirmación humana explícita."""
        item = self._items.get(_digest(token))
        if item is None or item.tenant_id != tenant_id or item.revoked:
            raise PermissionError("invitación inválida")
        if item.consumed or item.expires_at <= self._clock():
            raise PermissionError("invitación caducada o ya consumida")
        if not explicit_confirmation:
            raise PermissionError("se requiere confirmación explícita")
        item.consumed = True

    def revoke(self, token: str) -> None:
        """Revoca un token sin revelar si existía."""
        item = self._items.get(_digest(token))
        if item is not None:
            item.revoked = True


@dataclass
class _MfaChallenge:
    """Estado de un reto MFA asociado a un canal verificado."""

    code_digest: str
    expires_at: float
    attempts: int = 0


class MfaService:
    """Gestiona MFA por canal previamente verificado y con antiabuso."""

    def __init__(self, clock: Callable[[], float] = time.time, max_attempts: int = 3) -> None:
        """Inicializa retos efímeros sin persistir códigos en claro."""
        self._clock = clock
        self._max_attempts = max_attempts
        self._verified_channels: set[str] = set()
        self._challenges: dict[str, _MfaChallenge] = {}

    def verify_channel(self, channel: str) -> None:
        """Marca un canal como verificado por un proceso externo seguro."""
        self._verified_channels.add(channel)

    def issue(self, channel: str, ttl_seconds: int = 300) -> str:
        """Emite un código de prueba solo para el canal verificado."""
        if channel not in self._verified_channels:
            raise PermissionError("canal MFA no verificado")
        code = f"{secrets.randbelow(1_000_000):06d}"
        self._challenges[channel] = _MfaChallenge(_digest(code), self._clock() + ttl_seconds)
        return code

    def verify(self, channel: str, code: str) -> None:
        """Valida un código con comparación constante y límite de intentos."""
        challenge = self._challenges.get(channel)
        if challenge is None or challenge.expires_at <= self._clock():
            raise PermissionError("reto MFA inválido")
        challenge.attempts += 1
        if challenge.attempts > self._max_attempts or not hmac.compare_digest(challenge.code_digest, _digest(code)):
            raise PermissionError("MFA fallido")
        del self._challenges[channel]


@dataclass(frozen=True)
class OidcRequest:
    """Parámetros efímeros que el servidor conserva durante OIDC."""

    state: str
    nonce: str
    code_verifier: str
    issuer: str
    tenant_id: str
    authorize_url: str


class OidcFlow:
    """Construye y valida un flujo OIDC con state, nonce y PKCE."""

    def start(self, issuer: str, tenant_id: str, client_id: str, redirect_uri: str) -> OidcRequest:
        """Genera parámetros anti-CSRF y PKCE sin enviar secretos al navegador."""
        verifier = secrets.token_urlsafe(32)
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
        state = secrets.token_urlsafe(24)
        nonce = secrets.token_urlsafe(24)
        query = urlencode(
            {
                "client_id": client_id,
                "redirect_uri": redirect_uri,
                "response_type": "code",
                "state": state,
                "nonce": nonce,
                "code_challenge": challenge,
                "code_challenge_method": "S256",
            }
        )
        authorize_url = f"{issuer.rstrip('/')}/authorize?{query}"
        return OidcRequest(state, nonce, verifier, issuer.rstrip("/"), tenant_id, authorize_url)

    def validate_callback(
        self,
        request: OidcRequest,
        state: str,
        nonce: str,
        issuer: str,
        tenant_id: str,
        is_authorized_admin: bool,
    ) -> None:
        """Valida respuesta OIDC, issuer, tenant y administrador autorizado."""
        if not hmac.compare_digest(request.state, state) or not hmac.compare_digest(request.nonce, nonce):
            raise PermissionError("state o nonce inválido")
        if issuer.rstrip("/") != request.issuer or tenant_id != request.tenant_id:
            raise PermissionError("issuer o tenant OIDC inválido")
        if not is_authorized_admin:
            raise PermissionError("administrador no autorizado")


class CertificateVault:
    """Guarda certificados del servidor por referencia, nunca en el navegador."""

    def __init__(self) -> None:
        """Inicializa un almacén efímero que representa Vault/KMS."""
        self._certificates: dict[str, bytes] = {}

    def register(self, certificate_pem: bytes) -> str:
        """Valida una envoltura PEM y devuelve solo una referencia opaca."""
        if not certificate_pem.startswith(b"-----BEGIN CERTIFICATE-----"):
            raise ValueError("certificado X.509 inválido")
        reference = f"vault://certificates/{secrets.token_urlsafe(18)}"
        self._certificates[reference] = certificate_pem
        return reference

    def server_value(self, reference: str) -> bytes:
        """Recupera el certificado únicamente para el proceso backend."""
        return self._certificates[reference]


@dataclass
class OnboardingSession:
    """Estado de onboarding que impide activar un tenant incompleto."""

    tenant_id: str
    invitation: bool = False
    mfa: bool = False
    oidc: bool = False
    graph: bool = False
    active: bool = field(default=False, init=False)

    def activate(self) -> None:
        """Activa solo cuando todas las comprobaciones previas terminaron."""
        if not all((self.invitation, self.mfa, self.oidc, self.graph)):
            raise RuntimeError("onboarding incompleto")
        self.active = True
