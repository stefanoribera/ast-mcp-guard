"""Zero-DB JSON fixture FactsProvider rejecting raw floats and malformed timestamps."""

import json
import re
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import ClassVar

from pydantic import ValidationError

from ast_mcp_guard.engine.errors import (
    EngineErrorCode,
    FactsProviderError,
    NumericVerificationError,
)
from ast_mcp_guard.facts.models import AccountFacts, IncidentFacts, InvoiceFacts


class JsonFixtureFactsProvider:
    """In-memory FactsProvider backed by a validated JSON fixture file."""

    EXPECTED_KEYS: ClassVar[frozenset[str]] = frozenset({"accounts", "incidents", "invoices"})
    USD_STRING_PATTERN: ClassVar[re.Pattern[str]] = re.compile(r"^\d{1,12}\.\d{2}$")

    def __init__(self, path: Path | str) -> None:
        """Load and validate system-of-record fixture facts from a JSON file on disk."""
        file_path = Path(path)
        try:
            raw_json = file_path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            raise FactsProviderError(
                EngineErrorCode.FACTS_LOAD_ERROR,
                f"Failed to read facts fixture file: {file_path}",
                {"path": str(file_path)},
            ) from exc

        accounts, incidents, invoices = self._parse_and_validate_json(raw_json)
        self._accounts = accounts
        self._incidents = incidents
        self._invoices = invoices

    @classmethod
    def from_json(cls, raw_json: str) -> JsonFixtureFactsProvider:
        """Construct a JsonFixtureFactsProvider directly from a JSON payload string."""
        accounts, incidents, invoices = cls._parse_and_validate_json(raw_json)
        instance = cls.__new__(cls)
        instance._accounts = accounts
        instance._incidents = incidents
        instance._invoices = invoices
        return instance

    @classmethod
    def _reject_json_float(cls, raw_token: str) -> object:
        raise FactsProviderError(
            EngineErrorCode.NUMERIC_FLOAT_FORBIDDEN,
            f"Raw JSON float literal is forbidden in facts fixtures: {raw_token}",
            {"token": raw_token},
        )

    @classmethod
    def _parse_z_timestamp(cls, value: object) -> datetime:
        if not isinstance(value, str) or not value.endswith("Z"):
            raise FactsProviderError(
                EngineErrorCode.FACTS_VALIDATION_ERROR,
                "Incident closed_at must be an ISO-8601 UTC timestamp string ending with 'Z'",
            )
        iso_body = f"{value[:-1]}+00:00"
        try:
            parsed = datetime.fromisoformat(iso_body)
        except ValueError as exc:
            raise FactsProviderError(
                EngineErrorCode.FACTS_VALIDATION_ERROR,
                "Invalid ISO-8601 UTC timestamp for incident closed_at",
            ) from exc
        if parsed.tzinfo is None:
            raise FactsProviderError(
                EngineErrorCode.FACTS_VALIDATION_ERROR,
                "Incident closed_at must include UTC timezone",
            )
        return parsed.astimezone(UTC)

    @classmethod
    def _parse_and_validate_json(
        cls,
        raw_json: str,
    ) -> tuple[
        dict[str, AccountFacts],
        dict[str, IncidentFacts],
        dict[tuple[str, str], InvoiceFacts],
    ]:
        try:
            payload = json.loads(raw_json, parse_float=cls._reject_json_float)
        except FactsProviderError:
            raise
        except json.JSONDecodeError as exc:
            raise FactsProviderError(
                EngineErrorCode.FACTS_LOAD_ERROR,
                f"Malformed facts fixture JSON: {exc.msg}",
            ) from exc

        if not isinstance(payload, Mapping) or set(payload.keys()) != cls.EXPECTED_KEYS:
            raise FactsProviderError(
                EngineErrorCode.FACTS_VALIDATION_ERROR,
                "Facts fixture must be a JSON object with exact keys: "
                "accounts, incidents, invoices",
            )

        accounts_raw = payload["accounts"]
        incidents_raw = payload["incidents"]
        invoices_raw = payload["invoices"]
        if (
            not isinstance(accounts_raw, list)
            or not isinstance(incidents_raw, list)
            or not isinstance(invoices_raw, list)
        ):
            raise FactsProviderError(
                EngineErrorCode.FACTS_VALIDATION_ERROR,
                "Facts fixture sections accounts, incidents, and invoices must be JSON arrays",
            )

        accounts: dict[str, AccountFacts] = {}
        for entry in accounts_raw:
            if not isinstance(entry, Mapping):
                raise FactsProviderError(
                    EngineErrorCode.FACTS_VALIDATION_ERROR,
                    "Each account fixture entry must be a JSON object",
                )
            try:
                account_obj = AccountFacts.model_validate(entry)
            except ValidationError as exc:
                raise FactsProviderError(
                    EngineErrorCode.FACTS_VALIDATION_ERROR,
                    "Account fixture entry failed validation",
                    {"errors": exc.errors()},
                ) from exc
            if account_obj.account_id in accounts:
                raise FactsProviderError(
                    EngineErrorCode.FACTS_VALIDATION_ERROR,
                    f"Duplicate account_id in facts fixture: {account_obj.account_id}",
                    {"account_id": account_obj.account_id},
                )
            accounts[account_obj.account_id] = account_obj

        incidents: dict[str, IncidentFacts] = {}
        for entry in incidents_raw:
            if not isinstance(entry, Mapping):
                raise FactsProviderError(
                    EngineErrorCode.FACTS_VALIDATION_ERROR,
                    "Each incident fixture entry must be a JSON object",
                )
            closed_at_dt = cls._parse_z_timestamp(entry.get("closed_at"))
            normalized_entry = {**entry, "closed_at": closed_at_dt}
            try:
                incident_obj = IncidentFacts.model_validate(normalized_entry)
            except ValidationError as exc:
                raise FactsProviderError(
                    EngineErrorCode.FACTS_VALIDATION_ERROR,
                    "Incident fixture entry failed validation",
                    {"errors": exc.errors()},
                ) from exc
            if incident_obj.incident_id in incidents:
                raise FactsProviderError(
                    EngineErrorCode.FACTS_VALIDATION_ERROR,
                    f"Duplicate incident_id in facts fixture: {incident_obj.incident_id}",
                    {"incident_id": incident_obj.incident_id},
                )
            incidents[incident_obj.incident_id] = incident_obj

        invoices: dict[tuple[str, str], InvoiceFacts] = {}
        for entry in invoices_raw:
            if not isinstance(entry, Mapping):
                raise FactsProviderError(
                    EngineErrorCode.FACTS_VALIDATION_ERROR,
                    "Each invoice fixture entry must be a JSON object",
                )
            raw_amount = entry.get("amount_usd")
            if not isinstance(raw_amount, str) or not cls.USD_STRING_PATTERN.fullmatch(raw_amount):
                raise FactsProviderError(
                    EngineErrorCode.FACTS_VALIDATION_ERROR,
                    "Invoice amount_usd in fixture must be a string "
                    "matching '^\\d{1,12}\\.\\d{2}$'",
                )
            try:
                invoice_obj = InvoiceFacts.model_validate(entry)
            except NumericVerificationError as exc:
                raise FactsProviderError(
                    exc.code,
                    exc.message,
                    exc.details,
                ) from exc
            except ValidationError as exc:
                raise FactsProviderError(
                    EngineErrorCode.FACTS_VALIDATION_ERROR,
                    "Invoice fixture entry failed validation",
                    {"errors": exc.errors()},
                ) from exc
            key = (invoice_obj.account_id, invoice_obj.billing_period)
            if key in invoices:
                raise FactsProviderError(
                    EngineErrorCode.FACTS_VALIDATION_ERROR,
                    f"Duplicate invoice in facts fixture for {key[0]} ({key[1]})",
                    {"account_id": key[0], "billing_period": key[1]},
                )
            invoices[key] = invoice_obj

        return accounts, incidents, invoices

    def account(self, account_id: str) -> AccountFacts | None:
        """Return AccountFacts for account_id, or None if not found."""
        return self._accounts.get(account_id)

    def incident(self, incident_id: str) -> IncidentFacts | None:
        """Return IncidentFacts for incident_id, or None if not found."""
        return self._incidents.get(incident_id)

    def invoice(self, account_id: str, billing_period: str) -> InvoiceFacts | None:
        """Return InvoiceFacts for (account_id, billing_period), or None if not found."""
        return self._invoices.get((account_id, billing_period))
