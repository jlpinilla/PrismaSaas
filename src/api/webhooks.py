"""Suscripciones webhook aisladas por tenant y firmadas."""

from __future__ import annotations

import hashlib
import hmac
import time
from dataclasses import dataclass
from typing import Callable


@dataclass(frozen=True)
class WebhookSubscription:
    """Suscripción con secreto HMAC exclusivo del tenant."""

    tenant_id: str
    endpoint: str
    secret: bytes


class WebhookDispatcher:
    """Firma entregas, evita replay y conserva fallos en una DLQ."""

    def __init__(self, clock: Callable[[], float] = time.time, replay_window: int = 300) -> None:
        """Inicializa estado efímero para pruebas y adaptadores posteriores."""
        self._clock = clock
        self._replay_window = replay_window
        self._seen: set[str] = set()
        self.dead_letter_queue: list[dict[str, str]] = []

    def sign(self, subscription: WebhookSubscription, body: bytes, timestamp: int) -> str:
        """Crea firma HMAC con timestamp para una suscripción concreta."""
        payload = f"{timestamp}.".encode() + body
        return hmac.new(subscription.secret, payload, hashlib.sha256).hexdigest()

    def verify(
        self,
        subscription: WebhookSubscription,
        body: bytes,
        timestamp: int,
        signature: str,
        delivery_id: str,
    ) -> None:
        """Rechaza tenant incorrecto, timestamps viejos y entregas repetidas."""
        if abs(int(self._clock()) - timestamp) > self._replay_window:
            raise PermissionError("webhook fuera de ventana")
        if delivery_id in self._seen:
            raise PermissionError("webhook repetido")
        expected = self.sign(subscription, body, timestamp)
        if not hmac.compare_digest(expected, signature):
            raise PermissionError("firma webhook inválida")
        self._seen.add(delivery_id)

    def record_failure(self, tenant_id: str, delivery_id: str, reason: str) -> None:
        """Envía un fallo a DLQ sin incluir secretos ni payload."""
        self.dead_letter_queue.append({"tenant_id": tenant_id, "delivery_id": delivery_id, "reason": reason})
