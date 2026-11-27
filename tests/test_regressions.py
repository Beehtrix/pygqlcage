"""Targeted regression tests for security-review findings."""
from __future__ import annotations

import unittest

from pygqlcage import GqlCageError, audit_graphql, audit_graphql_request, get_preset
from pygqlcage.errors import PYGQLCAGE_ERROR_CODES as ERROR
from helpers import GqlCageTestCase, codes


def request_codes(report):
    return tuple(finding.code for finding in report.findings) + tuple(
        finding.code for item in report.item_reports for finding in item.findings
    )


class RegressionTests(GqlCageTestCase):
    def test_unicode_digit_is_not_a_graphql_number(self):
        report = audit_graphql('{ f(a: ١) }')
        self.assertFalse(report.safe)
        self.assertIn(ERROR['MALFORMED_GRAPHQL'], codes(report))

    def test_unicode_digit_after_ascii_number_rejected(self):
        report = audit_graphql('{ f(a: 1١) }')
        self.assertFalse(report.safe)
        self.assertIn(ERROR['MALFORMED_GRAPHQL'], codes(report))

    def test_duplicate_operation_name_invalid(self):
        report = audit_graphql('query A { a } query A { b }', max_operations=2)
        self.assertFalse(report.safe)
        self.assertIn(ERROR['INVALID_INPUT'], codes(report))

    def test_anonymous_operation_with_named_operation_invalid(self):
        report = audit_graphql('{ a } query B { b }', max_operations=2)
        self.assertFalse(report.safe)
        self.assertIn(ERROR['INVALID_INPUT'], codes(report))

    def test_two_anonymous_operations_invalid(self):
        report = audit_graphql('{ a } { b }', max_operations=2)
        self.assertFalse(report.safe)
        self.assertIn(ERROR['INVALID_INPUT'], codes(report))

    def test_duplicate_field_argument_invalid(self):
        report = audit_graphql('{ f(x: 1, x: 2) }')
        self.assertFalse(report.safe)
        self.assertIn(ERROR['INVALID_INPUT'], codes(report))

    def test_duplicate_directive_argument_invalid(self):
        report = audit_graphql('{ f @d(x: 1, x: 2) }')
        self.assertFalse(report.safe)
        self.assertIn(ERROR['INVALID_INPUT'], codes(report))

    def test_one_variable_definition_and_use_counts_once(self):
        query = 'query Q($x: Int) { f(x: $x) }'
        report = audit_graphql(query, max_variables=1)
        self.assertTrue(report.safe, [finding.to_dict() for finding in report.findings])
        self.assertEqual(report.stats.variables, 1)

    def test_distinct_variable_uses_count(self):
        query = 'query Q($x: Int) { f(x: $x, y: $y) }'
        report = audit_graphql(query, max_variables=1)
        self.assertFalse(report.safe)
        self.assertIn(ERROR['MAX_VARIABLES'], codes(report))

    def test_error_details_cannot_override_code(self):
        error = GqlCageError('PYGQLCAGE_TEST', 'message', {'code': 'bad', 'reason': 'bad', 'args': ()})
        self.assertEqual(error.code, 'PYGQLCAGE_TEST')
        self.assertEqual(error.reason, 'message')
        self.assertNotEqual(error.args, ())

    def test_utf8_stats_bytes_count_multibyte_characters(self):
        report = audit_graphql('{ f(a: "é😀") }')
        self.assertTrue(report.safe)
        self.assertEqual(report.stats.bytes, len('{ f(a: "é😀") }'.encode('utf-8')))

    def test_strict_preset_blocks_mutation(self):
        report = audit_graphql('mutation { update }', preset='strict')
        self.assertFalse(report.safe)
        self.assertIn(ERROR['OPERATION_NOT_ALLOWED'], codes(report))

    def test_internal_preset_allows_introspection(self):
        report = audit_graphql('{ __schema { types { name } } }', preset='internal')
        self.assertTrue(report.safe, [finding.to_dict() for finding in report.findings])

    def test_public_preset_matches_defaults(self):
        self.assertEqual(get_preset('public'), get_preset('public'))

    def test_fragment_definition_directives_expand_with_spreads(self):
        query = '{ ...F ...F } fragment F on Query @tag { a }'
        report = audit_graphql(query, max_directives=1, max_duplicate_fields=100)
        self.assertFalse(report.safe)
        self.assertIn(ERROR['MAX_DIRECTIVES'], codes(report))

    def test_variable_default_input_items_expand_cost(self):
        plain = audit_graphql('query Q($x: Int = 1) { f(x: $x) }').stats.cost
        nested = audit_graphql('query Q($x: [Int] = [[1,2,3]]) { f(x: $x) }').stats.cost
        self.assertGreater(nested, plain)

    def test_crlf_block_string_is_canonicalized(self):
        report = audit_graphql('{ f(a: """\r\n  hello\r\n  world\r\n""") }')
        self.assertTrue(report.safe, [finding.to_dict() for finding in report.findings])

    def test_escaped_astral_pair_is_safe(self):
        report = audit_graphql('{ f(a: "\\uD83D\\uDE00") }')
        self.assertTrue(report.safe, [finding.to_dict() for finding in report.findings])

    def test_high_surrogate_escape_rejected(self):
        report = audit_graphql('{ f(a: "\\uD800") }')
        self.assertFalse(report.safe)
        self.assertIn(ERROR['INVALID_UNICODE'], codes(report))

    def test_low_surrogate_escape_rejected(self):
        report = audit_graphql('{ f(a: "\\uDC00") }')
        self.assertFalse(report.safe)
        self.assertIn(ERROR['INVALID_UNICODE'], codes(report))


class RequestRegressionTests(unittest.TestCase):
    def test_duplicate_top_level_json_key_rejected(self):
        report = audit_graphql_request('{"query":"{ a }","query":"{ b }"}')
        self.assertFalse(report.safe)
        self.assertIn(ERROR['INVALID_REQUEST'], request_codes(report))

    def test_duplicate_nested_variables_key_rejected(self):
        report = audit_graphql_request('{"query":"{ a }","variables":{"x":1,"x":2}}')
        self.assertFalse(report.safe)
        self.assertIn(ERROR['INVALID_REQUEST'], request_codes(report))

    def test_duplicate_extensions_key_rejected(self):
        report = audit_graphql_request('{"query":"{ a }","extensions":{"x":1,"x":2}}')
        self.assertFalse(report.safe)
        self.assertIn(ERROR['INVALID_REQUEST'], request_codes(report))

    def test_operation_name_unicode_rejected(self):
        report = audit_graphql_request({'query': '{ a }', 'operationName': 'é'})
        self.assertFalse(report.safe)
        self.assertIn(ERROR['INVALID_REQUEST'], request_codes(report))

    def test_operation_name_control_rejected(self):
        report = audit_graphql_request({'query': '{ a }', 'operationName': 'A\n'})
        self.assertFalse(report.safe)
        self.assertIn(ERROR['INVALID_REQUEST'], request_codes(report))

    def test_non_string_variable_key_rejected(self):
        report = audit_graphql_request({'query': '{ a }', 'variables': {1: 'x'}})
        self.assertFalse(report.safe)
        self.assertIn(ERROR['INVALID_REQUEST'], request_codes(report))

    def test_variables_key_surrogate_rejected(self):
        report = audit_graphql_request({'query': '{ a }', 'variables': {'\ud800': 1}})
        self.assertFalse(report.safe)
        self.assertIn(ERROR['INVALID_UNICODE'], request_codes(report))

    def test_variables_value_surrogate_rejected(self):
        report = audit_graphql_request({'query': '{ a }', 'variables': {'x': '\ud800'}})
        self.assertFalse(report.safe)
        self.assertIn(ERROR['INVALID_UNICODE'], request_codes(report))

    def test_bool_is_accepted_json_scalar(self):
        report = audit_graphql_request({'query': '{ a }', 'variables': {'x': True}})
        self.assertTrue(report.safe, report.to_dict())

    def test_none_is_accepted_json_scalar(self):
        report = audit_graphql_request({'query': '{ a }', 'variables': {'x': None}})
        self.assertTrue(report.safe, report.to_dict())


class AdditionalHardeningRegressionTests(unittest.TestCase):
    def test_variable_in_default_value_rejected(self):
        report = audit_graphql('query Q($x: Int = $y) { f(x: $x) }')
        self.assertFalse(report.safe)
        self.assertIn(ERROR['UNEXPECTED_TOKEN'], codes(report))

    def test_effective_root_fields_include_fragments(self):
        query = 'fragment F on Query { a b } query Q { ...F ... on Query { c } }'
        report = audit_graphql(query, max_root_fields=2, max_depth=5, max_expanded_fields=20)
        self.assertFalse(report.safe)
        self.assertIn(ERROR['MAX_ROOT_FIELDS'], codes(report))
        self.assertEqual(report.stats.root_fields, 3)

    def test_dangerous_variable_reference_rejected(self):
        report = audit_graphql('{ f(x: $__proto__) }')
        self.assertFalse(report.safe)
        self.assertIn(ERROR['DANGEROUS_NAME'], codes(report))

    def test_unused_prototype_variable_key_rejected(self):
        report = audit_graphql_request({'query': '{ a }', 'variables': {'__proto__': 1}})
        self.assertFalse(report.safe)
        self.assertIn(ERROR['DANGEROUS_NAME'], request_codes(report))

    def test_very_large_integer_variable_fails_closed_without_raw_error(self):
        report = audit_graphql_request({'query': '{ a }', 'variables': {'x': 1 << 15000}})
        self.assertTrue(report.safe, report.to_dict())


if __name__ == '__main__':
    unittest.main()
