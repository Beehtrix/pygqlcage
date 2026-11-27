"""Immutable GraphQL security policy objects and validated presets."""
from __future__ import annotations

import dataclasses
from dataclasses import dataclass
from typing import Any, Dict, Mapping, Optional, Tuple

from ._immutable import harden_frozen_dataclass
from .errors import PYGQLCAGE_ERROR_CODES as ERROR
from .errors import GqlCageError

_OPERATION_TYPES = ("query", "mutation", "subscription")


def _invalid_policy(message: str, field_name: Optional[str] = None) -> GqlCageError:
    return GqlCageError(ERROR["INVALID_POLICY"], message, {"field": field_name})


def _validate_bool(name: str, value: Any) -> bool:
    if type(value) is not bool:
        raise _invalid_policy(name + " must be a boolean", name)
    return value


def _validate_int(name: str, value: Any, minimum: int = 1) -> int:
    if type(value) is not int or value < minimum or value > 4294967295:
        raise _invalid_policy(name + " must be an integer within the supported range", name)
    return value


@harden_frozen_dataclass
@dataclass(frozen=True)
class GraphQLPolicy:
    """Immutable security limits for GraphQL executable documents.

    The defaults are intended for a public GraphQL endpoint. They are not a
    schema validation replacement; they bound parser work and reject query
    shapes commonly used in denial-of-service and brute-force attacks.
    """

    max_bytes: int = 65536
    max_tokens: int = 4096
    max_depth: int = 10
    max_fragment_spreads: int = 64
    max_expanded_fields: int = 1000
    max_aliases: int = 32
    max_aliases_per_field: int = 4
    max_duplicate_fields: int = 16
    max_root_fields: int = 16
    max_operations: int = 1
    max_directives: int = 64
    max_directives_per_location: int = 4
    max_arguments: int = 128
    max_variables: int = 64
    max_input_depth: int = 8
    max_input_items: int = 256
    max_string_length: int = 4096
    max_cost: int = 10000
    max_findings: int = 256
    max_batch_size: int = 1
    max_variables_bytes: int = 16384
    max_variables_depth: int = 8
    allow_introspection: bool = False
    allow_typename: bool = True
    allowed_operations: Tuple[str, ...] = ("query", "mutation")
    block_dangerous_names: bool = True

    def __post_init__(self) -> None:
        positive_fields = (
            "max_bytes",
            "max_tokens",
            "max_depth",
            "max_fragment_spreads",
            "max_expanded_fields",
            "max_aliases",
            "max_aliases_per_field",
            "max_root_fields",
            "max_operations",
            "max_directives",
            "max_directives_per_location",
            "max_arguments",
            "max_variables",
            "max_input_items",
            "max_string_length",
            "max_cost",
            "max_batch_size",
            "max_variables_bytes",
        )
        for name in positive_fields:
            _validate_int(name, getattr(self, name), 1)
        for name in ("max_duplicate_fields", "max_input_depth", "max_variables_depth", "max_findings"):
            _validate_int(name, getattr(self, name), 0)
        for name in ("allow_introspection", "allow_typename", "block_dangerous_names"):
            _validate_bool(name, getattr(self, name))

        try:
            raw_operations = tuple(self.allowed_operations)
        except TypeError:
            raise _invalid_policy("allowed_operations must be an iterable of operation types", "allowed_operations")
        operations = []
        for operation in raw_operations:
            if type(operation) is not str or operation not in _OPERATION_TYPES:
                raise _invalid_policy("allowed_operations entries must be query, mutation, or subscription", "allowed_operations")
            if operation not in operations:
                operations.append(operation)
        if not operations:
            raise _invalid_policy("allowed_operations must not be empty", "allowed_operations")
        object.__setattr__(self, "allowed_operations", tuple(operations))

    def with_overrides(self, **options: Any) -> "GraphQLPolicy":
        """Return a validated copy with selected fields replaced."""

        return dataclasses.replace(self, **options)


_PRESET_VALUES: Dict[str, Dict[str, Any]] = {
    "strict": {
        "max_bytes": 16384,
        "max_tokens": 1024,
        "max_depth": 5,
        "max_fragment_spreads": 16,
        "max_expanded_fields": 200,
        "max_aliases": 4,
        "max_aliases_per_field": 1,
        "max_duplicate_fields": 0,
        "max_root_fields": 5,
        "max_operations": 1,
        "max_directives": 8,
        "max_directives_per_location": 1,
        "max_arguments": 32,
        "max_variables": 16,
        "max_input_depth": 4,
        "max_input_items": 64,
        "max_string_length": 1024,
        "max_cost": 500,
        "max_batch_size": 1,
        "max_variables_bytes": 4096,
        "max_variables_depth": 4,
        "allow_introspection": False,
        "allow_typename": True,
        "allowed_operations": ("query",),
    },
    "public": {},
    "internal": {
        "max_bytes": 262144,
        "max_tokens": 16384,
        "max_depth": 24,
        "max_fragment_spreads": 256,
        "max_expanded_fields": 10000,
        "max_aliases": 128,
        "max_aliases_per_field": 16,
        "max_duplicate_fields": 128,
        "max_root_fields": 128,
        "max_operations": 16,
        "max_directives": 256,
        "max_directives_per_location": 16,
        "max_arguments": 512,
        "max_variables": 256,
        "max_input_depth": 16,
        "max_input_items": 2048,
        "max_string_length": 16384,
        "max_cost": 100000,
        "max_batch_size": 4,
        "max_variables_bytes": 65536,
        "max_variables_depth": 16,
        "allow_introspection": True,
        "allow_typename": True,
        "allowed_operations": ("query", "mutation", "subscription"),
    },
}


def get_preset(name: str) -> GraphQLPolicy:
    """Return a named immutable policy preset."""

    if type(name) is not str or name not in _PRESET_VALUES:
        raise _invalid_policy("unknown policy preset", "preset")
    return GraphQLPolicy(**_PRESET_VALUES[name])


def normalize_policy(policy: Optional[object] = None, preset: Optional[str] = None, **options: Any) -> GraphQLPolicy:
    """Resolve a custom policy or preset plus validated field overrides."""

    if policy is not None and preset is not None:
        raise _invalid_policy("policy and preset cannot be combined", "preset")
    if preset is not None:
        resolved = get_preset(preset)
    elif policy is None:
        resolved = GraphQLPolicy()
    elif isinstance(policy, GraphQLPolicy):
        resolved = policy
    elif isinstance(policy, Mapping):
        values = dict(policy)
        valid_policy_names = {field.name for field in dataclasses.fields(GraphQLPolicy)}
        for key in values:
            if key not in valid_policy_names:
                raise _invalid_policy("unknown policy option " + repr(str(key)), str(key))
        resolved = GraphQLPolicy(**values)
    else:
        raise _invalid_policy("policy must be a GraphQLPolicy, mapping, or None", "policy")

    if options:
        valid_names = {field.name for field in dataclasses.fields(GraphQLPolicy)}
        for key in options:
            if key not in valid_names:
                raise _invalid_policy("unknown policy option " + repr(str(key)), str(key))
        resolved = dataclasses.replace(resolved, **options)
    return resolved


PRESET_NAMES = tuple(sorted(_PRESET_VALUES))
