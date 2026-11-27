"""Shared test helpers."""
from __future__ import annotations

import unittest

from pygqlcage import audit_graphql


def loose_options():
    return {
        "max_bytes": 1000000,
        "max_tokens": 200000,
        "max_depth": 1000,
        "max_fragment_spreads": 10000,
        "max_expanded_fields": 200000,
        "max_aliases": 10000,
        "max_aliases_per_field": 1000,
        "max_duplicate_fields": 10000,
        "max_root_fields": 10000,
        "max_operations": 100,
        "max_directives": 10000,
        "max_directives_per_location": 1000,
        "max_arguments": 10000,
        "max_variables": 10000,
        "max_input_depth": 1000,
        "max_input_items": 100000,
        "max_string_length": 100000,
        "max_cost": 100000000,
        "allowed_operations": ("query", "mutation", "subscription"),
        "max_findings": 1000,
    }


def codes(report):
    return tuple(finding.code for finding in report.findings)


class GqlCageTestCase(unittest.TestCase):
    def assertSafe(self, query, **options):
        merged = loose_options()
        merged.update(options)
        report = audit_graphql(query, **merged)
        self.assertTrue(report.safe, [finding.to_dict() for finding in report.findings])
        return report

    def assertUnsafeCode(self, query, code, **options):
        merged = loose_options()
        merged.update(options)
        report = audit_graphql(query, **merged)
        self.assertFalse(report.safe, query[:120])
        self.assertIn(code, codes(report), [finding.to_dict() for finding in report.findings])
        return report

    def assertDefaultUnsafeCode(self, query, code, **options):
        report = audit_graphql(query, **options)
        self.assertFalse(report.safe, query[:120])
        self.assertIn(code, codes(report), [finding.to_dict() for finding in report.findings])
        return report
