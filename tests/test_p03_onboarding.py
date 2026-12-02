"""Pruebas de seguridad del onboarding P03."""

from __future__ import annotations

import pytest

from src.onboarding.onboarding import (
    CertificateVault,
    InvitationStore,
    MfaService,
    OidcFlow,
    OnboardingSession,
)


def test_invitation_is_one_use_and_requires_confirmation() -> None:
    """Impide consumo automático, reutilización y token incorrecto."""
    store = InvitationStore("https://saas.example.test")
    url = store.create("tenant-a")
    token = url.split("token=", 1)[1]
    with pytest.raises(PermissionError):
        store.consume(token, "tenant-a", False)
    store.consume(token, "tenant-a", True)
    with pytest.raises(PermissionError):
        store.consume(token, "tenant-a", True)


def test_invitation_rejects_wrong_tenant() -> None:
    """Evita usar una invitación legítima contra otro tenant."""
    store = InvitationStore("https://saas.example.test")
    token = store.create("tenant-a").split("token=", 1)[1]
    with pytest.raises(PermissionError):
        store.consume(token, "tenant-b", True)


def test_mfa_rejects_unverified_channel_and_failed_code() -> None:
    """Aplica verificación previa y antiabuso del canal MFA."""
    service = MfaService(max_attempts=2)
    with pytest.raises(PermissionError):
        service.issue("sms:+34123456789")
    service.verify_channel("sms:+34123456789")
    service.issue("sms:+34123456789")
    with pytest.raises(PermissionError):
        service.verify("sms:+34123456789", "000000")


def test_oidc_rejects_tenant_and_admin_mismatch() -> None:
    """Valida state, nonce, issuer, tenant y administrador autorizado."""
    request = OidcFlow().start("https://login.example.test", "tenant-a", "client", "https://saas.test/callback")
    with pytest.raises(PermissionError):
        OidcFlow().validate_callback(request, request.state, request.nonce, request.issuer, "tenant-b", True)
    with pytest.raises(PermissionError):
        OidcFlow().validate_callback(request, request.state, request.nonce, request.issuer, "tenant-a", False)


def test_certificate_and_incomplete_onboarding_are_rejected() -> None:
    """No expone claves y no activa tenants incompletos."""
    vault = CertificateVault()
    with pytest.raises(ValueError):
        vault.register(b"not-a-certificate")
    reference = vault.register(b"-----BEGIN CERTIFICATE-----\nvalid\n")
    assert reference.startswith("vault://")
    session = OnboardingSession("tenant-a")
    with pytest.raises(RuntimeError):
        session.activate()
