"""Public API and immutable model tests."""
from __future__ import annotations

import dataclasses
import unittest

from pygqlcage import (
    CODE,
    PRESET_NAMES,
    GraphQLAuditReport,
    GraphQLFinding,
    GraphQLPolicy,
    GraphQLStats,
    GqlCageError,
    audit_graphql,
    get_preset,
    is_safe_graphql,
    validate_graphql,
)
from pygqlcage.errors import PYGQLCAGE_ERROR_CODES as ERROR
from helpers import GqlCageTestCase, codes


class PublicApiTests(GqlCageTestCase):
    def test_safe_simple_query(self):
        report = audit_graphql("{ viewer { id } }")
        self.assertTrue(report.safe)
        self.assertEqual(report.findings, ())
        self.assertEqual(report.stats.operations, 1)
        self.assertEqual(report.stats.fields, 2)

    def test_validate_returns_report_when_safe(self):
        report = validate_graphql("{ a }")
        self.assertIsInstance(report, GraphQLAuditReport)
        self.assertTrue(report.safe)

    def test_validate_raises_typed_error_when_unsafe(self):
        with self.assertRaises(GqlCageError) as caught:
            validate_graphql("{ __schema { types { name } } }")
        self.assertEqual(caught.exception.code, ERROR["INTROSPECTION_BLOCKED"])
        self.assertIn("details", dir(caught.exception))

    def test_is_safe_true(self):
        self.assertTrue(is_safe_graphql("{ a }"))

    def test_is_safe_false(self):
        self.assertFalse(is_safe_graphql("{ __type(name: \"Query\") { name } }"))

    def test_bytes_input(self):
        self.assertTrue(audit_graphql(b"{ a }").safe)

    def test_bytearray_input(self):
        self.assertTrue(audit_graphql(bytearray(b"{ a }")).safe)

    def test_memoryview_input(self):
        view = memoryview(b"{ a }")
        self.assertTrue(audit_graphql(view).safe)

    def test_released_memoryview_is_typed_error(self):
        view = memoryview(b"{ a }")
        view.release()
        report = audit_graphql(view)
        self.assertFalse(report.safe)
        self.assertIn(ERROR["INVALID_INPUT"], codes(report))

    def test_invalid_input_type_is_typed_error(self):
        report = audit_graphql({"query": "{ a }"})
        self.assertFalse(report.safe)
        self.assertIn(ERROR["INVALID_INPUT"], codes(report))

    def test_invalid_utf8_bytes(self):
        report = audit_graphql(b"{ a\xff }")
        self.assertFalse(report.safe)
        self.assertIn(ERROR["INVALID_UTF8"], codes(report))

    def test_unpaired_surrogate_text(self):
        report = audit_graphql("{ a\ud800 }")
        self.assertFalse(report.safe)
        self.assertIn(ERROR["INVALID_UNICODE"], codes(report))

    def test_max_bytes(self):
        report = audit_graphql("{ a }", max_bytes=2)
        self.assertFalse(report.safe)
        self.assertIn(ERROR["MAX_BYTES"], codes(report))

    def test_error_code_registry_is_stable(self):
        self.assertEqual(CODE["FRAGMENT_CYCLE"], "PYGQLCAGE_FRAGMENT_CYCLE")
        self.assertEqual(CODE["SDL_NOT_ALLOWED"], "PYGQLCAGE_SDL_NOT_ALLOWED")
        self.assertIn("MAX_FINDINGS", CODE)

    def test_report_to_dict_shape(self):
        output = audit_graphql("{ a }").to_dict()
        self.assertEqual(set(output), {"safe", "findings", "stats"})
        self.assertIn("cost", output["stats"])

    def test_presets_exist(self):
        self.assertEqual(PRESET_NAMES, ("internal", "public", "strict"))
        for name in PRESET_NAMES:
            self.assertIsInstance(get_preset(name), GraphQLPolicy)

    def test_unknown_preset_rejected(self):
        with self.assertRaises(GqlCageError):
            get_preset("missing")

    def test_policy_and_preset_cannot_combine(self):
        with self.assertRaises(GqlCageError):
            audit_graphql("{ a }", policy=GraphQLPolicy(), preset="strict")

    def test_unknown_policy_option_rejected(self):
        with self.assertRaises(GqlCageError):
            audit_graphql("{ a }", no_such_option=1)

    def test_policy_mapping_accepted(self):
        report = audit_graphql("{ a{b} }", policy={"max_depth": 1})
        self.assertFalse(report.safe)
        self.assertIn(ERROR["MAX_DEPTH"], codes(report))

    def test_policy_with_overrides(self):
        policy = GraphQLPolicy().with_overrides(max_depth=2)
        self.assertEqual(policy.max_depth, 2)
        self.assertEqual(GraphQLPolicy().max_depth, 10)

    def test_dataclasses_replace_policy(self):
        policy = dataclasses.replace(GraphQLPolicy(), max_depth=3)
        self.assertEqual(policy.max_depth, 3)

    def test_policy_mutation_blocked(self):
        policy = GraphQLPolicy()
        with self.assertRaises(dataclasses.FrozenInstanceError):
            policy.max_depth = 1

    def test_policy_object_setattr_blocked(self):
        policy = GraphQLPolicy()
        with self.assertRaises(dataclasses.FrozenInstanceError):
            object.__setattr__(policy, "max_depth", 1)

    def test_report_mutation_blocked(self):
        report = audit_graphql("{ a }")
        with self.assertRaises(dataclasses.FrozenInstanceError):
            object.__setattr__(report, "safe", False)

    def test_stats_mutation_blocked(self):
        report = audit_graphql("{ a }")
        with self.assertRaises(dataclasses.FrozenInstanceError):
            object.__setattr__(report.stats, "cost", 0)

    def test_finding_details_immutable(self):
        finding = GraphQLFinding("X", "message", details={"a": 1})
        with self.assertRaises(TypeError):
            finding.details["a"] = 2

    def test_report_findings_tuple(self):
        report = audit_graphql("{ __schema { types { name } } }")
        self.assertIsInstance(report.findings, tuple)

    def test_max_findings_sentinel(self):
        query = "{ " + " ".join("a%d: login" % index for index in range(30)) + " }"
        report = audit_graphql(query, max_aliases=1, max_aliases_per_field=1, max_duplicate_fields=0, max_findings=2)
        self.assertFalse(report.safe)
        self.assertIn(ERROR["MAX_FINDINGS"], codes(report))
        self.assertLessEqual(len(report.findings), 2)

    def test_audit_does_not_raise_for_malformed_query(self):
        report = audit_graphql("{ a ")
        self.assertFalse(report.safe)
        self.assertTrue(report.findings)

    def test_validate_propagates_parse_error_code(self):
        with self.assertRaises(GqlCageError) as caught:
            validate_graphql("{ a ")
        self.assertTrue(caught.exception.code.startswith("PYGQLCAGE_"))

    def test_stats_object_type(self):
        self.assertIsInstance(audit_graphql("{ a }").stats, GraphQLStats)


class PolicyValidationTests(unittest.TestCase):
    pass


def _make_invalid_policy_test(field_name, value):
    def test(self):
        with self.assertRaises(GqlCageError):
            GraphQLPolicy(**{field_name: value})
    return test


_INVALID_POLICY_CASES = [
    ("max_bytes", 0),
    ("max_bytes", True),
    ("max_tokens", 0),
    ("max_depth", 0),
    ("max_fragment_spreads", 0),
    ("max_expanded_fields", 0),
    ("max_aliases", 0),
    ("max_aliases_per_field", 0),
    ("max_root_fields", 0),
    ("max_operations", 0),
    ("max_directives", 0),
    ("max_directives_per_location", 0),
    ("max_arguments", 0),
    ("max_variables", 0),
    ("max_input_items", 0),
    ("max_string_length", 0),
    ("max_cost", 0),
    ("max_findings", -1),
    ("max_batch_size", 0),
    ("max_variables_bytes", 0),
    ("max_duplicate_fields", -1),
    ("max_input_depth", -1),
    ("max_variables_depth", -1),
    ("allow_introspection", 1),
    ("allow_typename", 0),
    ("block_dangerous_names", "yes"),
    ("allowed_operations", ()),
    ("allowed_operations", ("query", "invalid")),
    ("allowed_operations", ("query", 1)),
    ("max_bytes", 4294967296),
]

for _index, (_field, _value) in enumerate(_INVALID_POLICY_CASES):
    setattr(PolicyValidationTests, "test_invalid_policy_%02d" % _index, _make_invalid_policy_test(_field, _value))


if __name__ == "__main__":
    unittest.main()
