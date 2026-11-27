"""Typed errors and stable machine-readable codes for pygqlcage."""
from __future__ import annotations

from types import MappingProxyType
from typing import Any, Dict, Mapping, Optional

PYGQLCAGE_ERROR_CODES: Dict[str, str] = {
    "INVALID_INPUT": "PYGQLCAGE_INVALID_INPUT",
    "INVALID_POLICY": "PYGQLCAGE_INVALID_POLICY",
    "INVALID_REQUEST": "PYGQLCAGE_INVALID_REQUEST",
    "INVALID_UTF8": "PYGQLCAGE_INVALID_UTF8",
    "INVALID_UNICODE": "PYGQLCAGE_INVALID_UNICODE",
    "MALFORMED_GRAPHQL": "PYGQLCAGE_MALFORMED_GRAPHQL",
    "UNEXPECTED_TOKEN": "PYGQLCAGE_UNEXPECTED_TOKEN",
    "UNTERMINATED_STRING": "PYGQLCAGE_UNTERMINATED_STRING",
    "INVALID_STRING_ESCAPE": "PYGQLCAGE_INVALID_STRING_ESCAPE",
    "INVALID_NUMBER": "PYGQLCAGE_INVALID_NUMBER",
    "SDL_NOT_ALLOWED": "PYGQLCAGE_SDL_NOT_ALLOWED",
    "FRAGMENT_CYCLE": "PYGQLCAGE_FRAGMENT_CYCLE",
    "UNKNOWN_FRAGMENT": "PYGQLCAGE_UNKNOWN_FRAGMENT",
    "DUPLICATE_FRAGMENT": "PYGQLCAGE_DUPLICATE_FRAGMENT",
    "DANGEROUS_NAME": "PYGQLCAGE_DANGEROUS_NAME",
    "INTROSPECTION_BLOCKED": "PYGQLCAGE_INTROSPECTION_BLOCKED",
    "OPERATION_NOT_ALLOWED": "PYGQLCAGE_OPERATION_NOT_ALLOWED",
    "OPERATION_NAME_REQUIRED": "PYGQLCAGE_OPERATION_NAME_REQUIRED",
    "UNKNOWN_OPERATION": "PYGQLCAGE_UNKNOWN_OPERATION",
    "MAX_BYTES": "PYGQLCAGE_MAX_BYTES",
    "MAX_TOKENS": "PYGQLCAGE_MAX_TOKENS",
    "MAX_DEPTH": "PYGQLCAGE_MAX_DEPTH",
    "MAX_FRAGMENT_SPREADS": "PYGQLCAGE_MAX_FRAGMENT_SPREADS",
    "MAX_EXPANDED_FIELDS": "PYGQLCAGE_MAX_EXPANDED_FIELDS",
    "MAX_ALIASES": "PYGQLCAGE_MAX_ALIASES",
    "MAX_ALIASES_PER_FIELD": "PYGQLCAGE_MAX_ALIASES_PER_FIELD",
    "MAX_DUPLICATE_FIELDS": "PYGQLCAGE_MAX_DUPLICATE_FIELDS",
    "MAX_ROOT_FIELDS": "PYGQLCAGE_MAX_ROOT_FIELDS",
    "MAX_OPERATIONS": "PYGQLCAGE_MAX_OPERATIONS",
    "MAX_DIRECTIVES": "PYGQLCAGE_MAX_DIRECTIVES",
    "MAX_DIRECTIVES_PER_LOCATION": "PYGQLCAGE_MAX_DIRECTIVES_PER_LOCATION",
    "MAX_ARGUMENTS": "PYGQLCAGE_MAX_ARGUMENTS",
    "MAX_VARIABLES": "PYGQLCAGE_MAX_VARIABLES",
    "MAX_INPUT_DEPTH": "PYGQLCAGE_MAX_INPUT_DEPTH",
    "MAX_INPUT_ITEMS": "PYGQLCAGE_MAX_INPUT_ITEMS",
    "MAX_STRING_LENGTH": "PYGQLCAGE_MAX_STRING_LENGTH",
    "MAX_COST": "PYGQLCAGE_MAX_COST",
    "MAX_BATCH_SIZE": "PYGQLCAGE_MAX_BATCH_SIZE",
    "MAX_VARIABLES_BYTES": "PYGQLCAGE_MAX_VARIABLES_BYTES",
    "MAX_VARIABLES_DEPTH": "PYGQLCAGE_MAX_VARIABLES_DEPTH",
    "MAX_FINDINGS": "PYGQLCAGE_MAX_FINDINGS",
}

CODE = PYGQLCAGE_ERROR_CODES
ERROR_CODES = PYGQLCAGE_ERROR_CODES

for _constant_name, _constant_value in PYGQLCAGE_ERROR_CODES.items():
    globals()[_constant_value] = _constant_value


class GqlCageError(ValueError):
    """Security-policy, input-validation, or GraphQL well-formedness failure.

    ``code`` is stable and machine-readable. ``reason`` is the human-readable
    message without the code prefix. Additional structured values live in the
    immutable ``details`` mapping.
    """

    def __init__(self, code: str, message: str, details: Optional[Mapping[str, Any]] = None) -> None:
        self.code = code
        self.reason = message
        clean_details: Dict[str, Any] = {}
        if details:
            for key, value in details.items():
                if value is not None:
                    clean_details[key] = value
        self.details = MappingProxyType(clean_details)
        reserved_attributes = {"args", "code", "details", "reason", "to_dict"}
        for key, value in clean_details.items():
            attribute_name = "gql_name" if key == "name" else key
            if attribute_name.isidentifier() and attribute_name not in reserved_attributes and not hasattr(type(self), attribute_name):
                object.__setattr__(self, attribute_name, value)
        super().__init__(code + ": " + message)

    def to_dict(self) -> Dict[str, Any]:
        output: Dict[str, Any] = {
            "name": type(self).__name__,
            "code": self.code,
            "reason": self.reason,
        }
        for key, value in self.details.items():
            if isinstance(value, (str, int, float, bool)) or value is None:
                output[key] = value
        return output


def error_details(position: Optional[int] = None, line: Optional[int] = None, column: Optional[int] = None, **extra: Any) -> Dict[str, Any]:
    details: Dict[str, Any] = {}
    if position is not None:
        details["position"] = position
    if line is not None:
        details["line"] = line
    if column is not None:
        details["column"] = column
    for key, value in extra.items():
        if value is not None:
            details[key] = value
    return details
