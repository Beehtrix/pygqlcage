"""GraphQL executable-document tree and public result models."""
from __future__ import annotations

from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Any, Dict, Mapping, Optional, Tuple, Union

from ._immutable import harden_frozen_dataclass


@dataclass(frozen=True)
class TypeRef:
    """A GraphQL type reference in a variable definition."""

    kind: str
    name: Optional[str] = None
    of_type: Optional["TypeRef"] = None
    position: int = 0


@dataclass(frozen=True)
class ObjectValueField:
    name: str
    value: "Value"
    position: int = 0


@dataclass(frozen=True)
class Value:
    """A GraphQL input value.

    Number values retain their source literal as a string so auditing never
    depends on binary floating-point rounding.
    """

    kind: str
    value: Any = None
    position: int = 0


@dataclass(frozen=True)
class Argument:
    name: str
    value: Value
    position: int = 0


@dataclass(frozen=True)
class Directive:
    name: str
    arguments: Tuple[Argument, ...] = ()
    position: int = 0


@dataclass(frozen=True)
class VariableDefinition:
    name: str
    type_ref: TypeRef
    default_value: Optional[Value] = None
    directives: Tuple[Directive, ...] = ()
    position: int = 0


@dataclass(frozen=True)
class SelectionSet:
    selections: Tuple["Selection", ...] = ()
    position: int = 0


@dataclass(frozen=True)
class Field:
    name: str
    alias: Optional[str] = None
    arguments: Tuple[Argument, ...] = ()
    directives: Tuple[Directive, ...] = ()
    selection_set: Optional[SelectionSet] = None
    position: int = 0


@dataclass(frozen=True)
class FragmentSpread:
    name: str
    directives: Tuple[Directive, ...] = ()
    position: int = 0


@dataclass(frozen=True)
class InlineFragment:
    type_condition: Optional[str]
    directives: Tuple[Directive, ...] = ()
    selection_set: SelectionSet = field(default_factory=SelectionSet)
    position: int = 0


Selection = Union[Field, FragmentSpread, InlineFragment]


@dataclass(frozen=True)
class OperationDefinition:
    operation_type: str
    name: Optional[str]
    variable_definitions: Tuple[VariableDefinition, ...]
    directives: Tuple[Directive, ...]
    selection_set: SelectionSet
    position: int = 0


@dataclass(frozen=True)
class FragmentDefinition:
    name: str
    type_condition: str
    directives: Tuple[Directive, ...]
    selection_set: SelectionSet
    position: int = 0


Definition = Union[OperationDefinition, FragmentDefinition]


@dataclass(frozen=True)
class Document:
    definitions: Tuple[Definition, ...]
    bytes_length: int
    token_count: int


@harden_frozen_dataclass
@dataclass(frozen=True)
class GraphQLFinding:
    """One security or conformance finding."""

    code: str
    message: str
    position: Optional[int] = None
    line: Optional[int] = None
    column: Optional[int] = None
    severity: str = "high"
    details: Mapping[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        object.__setattr__(self, "details", MappingProxyType(dict(self.details)))

    def to_dict(self) -> Dict[str, Any]:
        output: Dict[str, Any] = {
            "code": self.code,
            "message": self.message,
            "severity": self.severity,
        }
        if self.line is not None:
            output["line"] = self.line
        if self.column is not None:
            output["column"] = self.column
        if self.position is not None:
            output["position"] = self.position
        if self.details:
            output["details"] = dict(self.details)
        return output


@harden_frozen_dataclass
@dataclass(frozen=True)
class GraphQLStats:
    """Input, expansion, and cost measurements."""

    bytes: int = 0
    tokens: int = 0
    operations: int = 0
    fragments: int = 0
    fields: int = 0
    expanded_fields: int = 0
    aliases: int = 0
    fragment_spreads: int = 0
    directives: int = 0
    arguments: int = 0
    variables: int = 0
    root_fields: int = 0
    duplicate_fields: int = 0
    max_depth_observed: int = 0
    max_input_depth_observed: int = 0
    input_items: int = 0
    cost: int = 0
    findings: int = 0
    batch_size: int = 1

    def to_dict(self) -> Dict[str, int]:
        return {
            "bytes": self.bytes,
            "tokens": self.tokens,
            "operations": self.operations,
            "fragments": self.fragments,
            "fields": self.fields,
            "expanded_fields": self.expanded_fields,
            "aliases": self.aliases,
            "fragment_spreads": self.fragment_spreads,
            "directives": self.directives,
            "arguments": self.arguments,
            "variables": self.variables,
            "root_fields": self.root_fields,
            "duplicate_fields": self.duplicate_fields,
            "max_depth_observed": self.max_depth_observed,
            "max_input_depth_observed": self.max_input_depth_observed,
            "input_items": self.input_items,
            "cost": self.cost,
            "findings": self.findings,
            "batch_size": self.batch_size,
        }


@harden_frozen_dataclass
@dataclass(frozen=True)
class GraphQLAuditReport:
    """Non-mutating audit result returned by audit and validation APIs."""

    safe: bool
    findings: Tuple[GraphQLFinding, ...]
    stats: GraphQLStats

    def __post_init__(self) -> None:
        object.__setattr__(self, "findings", tuple(self.findings))

    def to_dict(self) -> Dict[str, Any]:
        return {
            "safe": self.safe,
            "findings": [finding.to_dict() for finding in self.findings],
            "stats": self.stats.to_dict(),
        }


@harden_frozen_dataclass
@dataclass(frozen=True)
class GraphQLRequestAuditReport:
    """Audit result for one JSON GraphQL HTTP request payload."""

    safe: bool
    findings: Tuple[GraphQLFinding, ...]
    stats: GraphQLStats
    item_reports: Tuple[GraphQLAuditReport, ...] = ()
    batch_size: int = 1

    def __post_init__(self) -> None:
        object.__setattr__(self, "findings", tuple(self.findings))
        object.__setattr__(self, "item_reports", tuple(self.item_reports))

    def to_dict(self) -> Dict[str, Any]:
        return {
            "safe": self.safe,
            "findings": [finding.to_dict() for finding in self.findings],
            "stats": self.stats.to_dict(),
            "batch_size": self.batch_size,
            "items": [report.to_dict() for report in self.item_reports],
        }
