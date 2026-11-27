"""String, number, Unicode, and input-value boundary tests."""
from __future__ import annotations

import unittest

from pygqlcage import audit_graphql
from pygqlcage.errors import PYGQLCAGE_ERROR_CODES as ERROR
from pygqlcage.lexer import tokenize_graphql
from helpers import GqlCageTestCase, codes


class ValidStringTests(GqlCageTestCase):
    pass


_VALID_STRING_CASES = [
    '""',
    '"a"',
    '"hello world"',
    '"\\\""',
    '"\\\\"',
    '"\\/"',
    '"\\b"',
    '"\\f"',
    '"\\n"',
    '"\\r"',
    '"\\t"',
    '"\\u0000"',
    '"\\u0009"',
    '"\\u0041"',
    '"\\u00E9"',
    '"\\u2603"',
    '"\\uD83D\\uDE00"',
    '"unicode é snow ☃"',
    '"tab\traw"',
    '"delete\x7fraw"',
    '"line\\nfeed"',
    '"quoted \\"text\\""',
    '"slashes \\\\ /"',
    '"emoji 😀"',
    '"\\uD834\\uDD1E"',
    '"\\uD83C\\uDFFB"',
]

def _make_valid_string_test(query):
    def test(self):
        self.assertSafe(query)
    return test


for _index, _literal in enumerate(_VALID_STRING_CASES):
    setattr(ValidStringTests, 'test_valid_string_%02d' % _index, _make_valid_string_test('{ f(a: ' + _literal + ') }'))


class InvalidStringTests(GqlCageTestCase):
    pass


_INVALID_STRING_CASES = [
    '"',
    '"unterminated',
    '"line\nfeed"',
    '"line\rfeed"',
    '"bad\\qescape"',
    '"bad\\xescape"',
    '"bad\\u"',
    '"bad\\u0"',
    '"bad\\u00"',
    '"bad\\u000"',
    '"bad\\u000g"',
    '"bad\\uZZZZ"',
    '"\\uD800"',
    '"\\uDBFF"',
    '"\\uDC00"',
    '"\\uDFFF"',
    '"\\uD800\\u0041"',
    '"\\uD800x"',
    '"\\uD800\\uD800"',
    '"\\uDC00\\uD800"',
    '"nul\x00raw"',
    '"bell\x07raw"',
]


def _make_invalid_string_test(query):
    def test(self):
        report = audit_graphql(query, max_bytes=10000)
        self.assertFalse(report.safe)
        self.assertTrue(any(code in {
            ERROR["UNTERMINATED_STRING"],
            ERROR["INVALID_STRING_ESCAPE"],
            ERROR["INVALID_UNICODE"],
            ERROR["MALFORMED_GRAPHQL"],
        } for code in [finding.code for finding in report.findings]), [finding.to_dict() for finding in report.findings])
    return test


for _index, _literal in enumerate(_INVALID_STRING_CASES):
    setattr(InvalidStringTests, 'test_invalid_string_%02d' % _index, _make_invalid_string_test('{ f(a: ' + _literal + ') }'))


class StringLengthTests(GqlCageTestCase):
    pass


def _make_string_length_test(length):
    def test(self):
        literal = '"' + ('x' * length) + '"'
        query = '{ f(a: ' + literal + ') }'
        self.assertUnsafeCode(query, ERROR["MAX_STRING_LENGTH"], max_string_length=length - 1)
    return test


for _length in (2, 3, 8, 32, 128, 512, 1024):
    setattr(StringLengthTests, 'test_string_length_%04d' % _length, _make_string_length_test(_length))


class BlockStringTests(unittest.TestCase):
    pass


def _token_string_value(literal):
    tokens = tokenize_graphql('{ f(a: ' + literal + ') }', 1000, 10000)
    strings = [token.value for token in tokens if token.kind == 'STRING']
    return strings[0] if strings else None


_BLOCK_CASES = [
    ('""""""', ''),
    ('"""a"""', 'a'),
    ('"""hello world"""', 'hello world'),
    ('"""\nhello\n"""', 'hello'),
    ('"""\n  hello\n  world\n"""', 'hello\nworld'),
    ('"""\n\n  hello\n\n"""', 'hello'),
    ('"""first\n  second"""', 'first\nsecond'),
    ('"""a\\"""b"""', 'a"""b'),
        ('"""\\"""\\"""\\""" """', '""""""""" '),
    ('"""\r\n  hello\r\n  world\r\n"""', 'hello\nworld'),
    ('"""tabs\n\tvalue"""', 'tabs\nvalue'),
    ('"""snow ☃ emoji 😀"""', 'snow ☃ emoji 😀'),
]


def _make_block_test(literal, expected):
    def test(self):
        self.assertEqual(_token_string_value(literal), expected)
    return test


for _index, (_literal, _expected) in enumerate(_BLOCK_CASES):
    setattr(BlockStringTests, 'test_block_string_%02d' % _index, _make_block_test(_literal, _expected))


class BlockStringAuditTests(GqlCageTestCase):
    def test_block_string_query_safe(self):
        self.assertSafe('{ f(a: """hello""") }')

    def test_block_string_length_limit(self):
        self.assertUnsafeCode('{ f(a: """hello world""") }', ERROR["MAX_STRING_LENGTH"], max_string_length=3)

    def test_unterminated_block_string(self):
        report = audit_graphql('{ f(a: """hello) }')
        self.assertFalse(report.safe)
        self.assertIn(ERROR["UNTERMINATED_STRING"], codes(report))

    def test_escaped_triple_quote_is_not_terminator(self):
        report = audit_graphql('{ f(a: """a\\"""b""") }')
        self.assertTrue(report.safe, [finding.to_dict() for finding in report.findings])

    def test_four_quotes_unterminated(self):
        report = audit_graphql('{ f(a: """" ) }')
        self.assertFalse(report.safe)
        self.assertIn(ERROR["UNTERMINATED_STRING"], codes(report))


class NumberTests(GqlCageTestCase):
    pass


_VALID_NUMBERS = ['0', '-0', '1', '-1', '12345678901234567890', '0.1', '-0.1', '1e1', '1E+1', '1e-1', '-2.5e+10', '3E-2']
_INVALID_NUMBERS = ['00', '01', '-01', '1.', '1e', '1e+', '1e-', '-', '1..2', '1abc', '1e+x', '--1']


def _make_valid_number_test(number):
    def test(self):
        self.assertSafe('{ f(a: ' + number + ') }')
    return test


def _make_invalid_number_test(number):
    def test(self):
        report = audit_graphql('{ f(a: ' + number + ') }')
        self.assertFalse(report.safe)
        self.assertIn(ERROR["INVALID_NUMBER"], codes(report))
    return test


for _index, _number in enumerate(_VALID_NUMBERS):
    setattr(NumberTests, 'test_valid_number_%02d' % _index, _make_valid_number_test(_number))
for _index, _number in enumerate(_INVALID_NUMBERS):
    setattr(NumberTests, 'test_invalid_number_%02d' % _index, _make_invalid_number_test(_number))


class InputValueTests(GqlCageTestCase):
    def test_input_item_limit_list(self):
        query = '{ f(x: [1,2,3,4]) }'
        self.assertUnsafeCode(query, ERROR["MAX_INPUT_ITEMS"], max_input_items=2)

    def test_input_item_limit_object(self):
        query = '{ f(x: {a: 1, b: 2, c: 3}) }'
        self.assertUnsafeCode(query, ERROR["MAX_INPUT_ITEMS"], max_input_items=2)

    def test_duplicate_input_object_key(self):
        query = '{ f(x: {a: 1, a: 2}) }'
        self.assertUnsafeCode(query, ERROR["MAX_DUPLICATE_FIELDS"], max_duplicate_fields=1000)

    def test_nested_duplicate_input_object_key(self):
        query = '{ f(x: {a: {b: 1, b: 2}}) }'
        self.assertUnsafeCode(query, ERROR["MAX_DUPLICATE_FIELDS"], max_duplicate_fields=1000)

    def test_variable_type_depth_limit(self):
        query = 'query Q($x: [[[Int]]]) { f(x: $x) }'
        self.assertUnsafeCode(query, ERROR["MAX_INPUT_DEPTH"], max_input_depth=2)

    def test_variable_type_depth_allowed(self):
        query = 'query Q($x: [[[Int]]]) { f(x: $x) }'
        self.assertSafe(query, max_input_depth=3)

    def test_input_depth_includes_directive_arguments(self):
        query = '{ f @d(x: [[[1]]]) }'
        self.assertUnsafeCode(query, ERROR["MAX_INPUT_DEPTH"], max_input_depth=2)

    def test_variable_default_depth(self):
        query = 'query Q($x: [Int] = [[[1]]]) { f(x: $x) }'
        self.assertUnsafeCode(query, ERROR["MAX_INPUT_DEPTH"], max_input_depth=2)

    def test_empty_list_safe(self):
        self.assertSafe('{ f(x: []) }')

    def test_empty_object_safe(self):
        self.assertSafe('{ f(x: {}) }')

    def test_deep_mixed_input_safe_when_allowed(self):
        query = '{ f(x: {a: [{b: [1, {c: true}]}]}) }'
        report = self.assertSafe(query)
        self.assertGreaterEqual(report.stats.max_input_depth_observed, 4)

    def test_enum_input(self):
        self.assertSafe('{ f(x: SOME_ENUM) }')

    def test_negative_float_input(self):
        self.assertSafe('{ f(x: -1.25e+4) }')

    def test_variable_input(self):
        self.assertSafe('query Q($x: Int) { f(x: $x) }')


class UnicodeInputTests(GqlCageTestCase):
    pass


def _make_surrogate_test(query):
    def test(self):
        report = audit_graphql(query)
        self.assertFalse(report.safe)
        self.assertIn(ERROR["INVALID_UNICODE"], codes(report))
    return test


for _index, _query in enumerate([
    '{ a\ud800 }',
    '{ a\udfff }',
    '\ud800{ a }',
    '{ f(a: "x") }\udfff',
]):
    setattr(UnicodeInputTests, 'test_unpaired_source_surrogate_%02d' % _index, _make_surrogate_test(_query))


if __name__ == '__main__':
    unittest.main()
