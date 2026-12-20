"""Regression tests for strict security-report validation."""

import importlib.util
import sys
import unittest
from pathlib import Path


def load_report_module():
    """Load the sibling report generator without requiring a package install."""
    path = Path(__file__).with_name("generate_html_report.py")
    spec = importlib.util.spec_from_file_location("generate_html_report_under_test", path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


REPORT = load_report_module()


def finding(
    *,
    severity="HIGH",
    classification_severity="High",
    confidence="Firm",
    exploitable="Yes",
    rationale=None,
    title="Public API authentication bypass",
):
    """Build one parsed finding with isolated Classification and Rationale tables."""
    rationale = rationale or """
| Factor | Rating | Evidence |
|---|---|---|
| Impact | High | Sensitive write |
| Exploitability | Practical | One request |
| Exposure | Public | External API |
| Complexity | Low | No chain |
| **Severity** | **High** | Step 3 |
"""
    classification = f"""
| Attribute | Value |
|---|---|
| Severity | {classification_severity} |
| Confidence | {confidence} |
| Exploitable | {exploitable} |
| Vulnerability Type | Missing Authentication |
"""
    return REPORT.ParsedFinding(
        finding_id="AUTH-001",
        severity=severity,
        title=title,
        body="",
        sections={
            "classification": classification,
            "severity rationale": rationale,
        },
        # A later table must never override Classification values.
        kv_tables={"Severity": "High (verified) OR Medium (not verified)"},
    )


class SeverityAlignmentTests(unittest.TestCase):
    """Verify the v4.70 no-noise and severity-alignment contract."""

    def test_valid_finding_passes(self):
        """A synchronized Firm finding should pass."""
        self.assertEqual(
            REPORT.validate_severity_alignment(
                [finding()], {"AUTH-001": "High"}
            ),
            [],
        )

    def test_later_table_does_not_override_classification(self):
        """Burp/impact tables with Severity keys must not overwrite Classification."""
        issues = REPORT.validate_severity_alignment(
            [finding()], {"AUTH-001": "High"}
        )
        self.assertFalse(any("Classification Severity" in issue for issue in issues))

    def test_requires_all_four_severity_factors(self):
        """A final band without the four factors must fail."""
        issues = REPORT.validate_severity_alignment(
            [
                finding(
                    rationale="""
| Factor | Rating | Evidence |
|---|---|---|
| **Severity** | **High** | Unsupported |
"""
                )
            ],
            {"AUTH-001": "High"},
        )
        for factor in ("Impact", "Exploitability", "Exposure", "Complexity"):
            self.assertTrue(any(factor in issue for issue in issues), issues)

    def test_rejects_non_exploitable_detailed_finding(self):
        """Detailed Findings require Exploitable: Yes."""
        issues = REPORT.validate_severity_alignment(
            [finding(exploitable="No")], {"AUTH-001": "High"}
        )
        self.assertTrue(any("Exploitable: Yes" in issue for issue in issues))

    def test_rejects_legacy_confidence(self):
        """Legacy High(code) confidence is not a canonical report value."""
        issues = REPORT.validate_severity_alignment(
            [finding(confidence="High (code)")], {"AUTH-001": "High"}
        )
        self.assertTrue(any("Firm or Confirmed" in issue for issue in issues))

    def test_requires_register_and_classification_severity(self):
        """Both report surfaces must contain severity."""
        issues = REPORT.validate_severity_alignment(
            [finding(classification_severity="")], {}
        )
        self.assertTrue(any("Classification table missing Severity" in i for i in issues))
        self.assertTrue(any("Checklist missing Severity" in i for i in issues))

    def test_canonical_checklist_is_parsed(self):
        """The current Security Verification Checklist heading must be recognized."""
        markdown = """
## Security Verification Checklist
| ID | Severity | Exploitable |
|---|---|---|
| AUTH-001 | High | Yes |
"""
        self.assertEqual(
            REPORT.parse_register_severity(markdown), {"AUTH-001": "High"}
        )
        self.assertEqual(
            REPORT.parse_register_exploitable(markdown), {"AUTH-001": "Yes"}
        )

    def test_cve_ids_are_not_parsed_as_findings(self):
        """Dependency/CVE finding IDs remain disabled after SCA removal."""
        self.assertIsNone(REPORT.extract_finding_id("[CVE-001]"))


if __name__ == "__main__":
    unittest.main()
"""Regression tests for strict security-report validation."""

import importlib.util
import sys
import unittest
from pathlib import Path


def load_report_module():
    """Load the sibling report generator without requiring a package install."""
    path = Path(__file__).with_name("generate_html_report.py")
    spec = importlib.util.spec_from_file_location("generate_html_report_under_test", path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


REPORT = load_report_module()


def finding(
    *,
    severity="HIGH",
    classification_severity="High",
    confidence="Firm",
    exploitable="Yes",
    rationale=None,
    title="Public API authentication bypass",
):
    """Build one parsed finding with isolated Classification and Rationale tables."""
    rationale = rationale or """
| Factor | Rating | Evidence |
|---|---|---|
| Impact | High | Sensitive write |
| Exploitability | Practical | One request |
| Exposure | Public | External API |
| Complexity | Low | No chain |
| **Severity** | **High** | Step 3 |
"""
    classification = f"""
| Attribute | Value |
|---|---|
| Severity | {classification_severity} |
| Confidence | {confidence} |
| Exploitable | {exploitable} |
| Vulnerability Type | Missing Authentication |
"""
    return REPORT.ParsedFinding(
        finding_id="AUTH-001",
        severity=severity,
        title=title,
        body="",
        sections={
            "classification": classification,
            "severity rationale": rationale,
        },
        # A later table must never override Classification values.
        kv_tables={"Severity": "High (verified) OR Medium (not verified)"},
    )


class SeverityAlignmentTests(unittest.TestCase):
    """Verify the v4.70 no-noise and severity-alignment contract."""

    def test_valid_finding_passes(self):
        """A synchronized Firm finding should pass."""
        self.assertEqual(
            REPORT.validate_severity_alignment(
                [finding()], {"AUTH-001": "High"}
            ),
            [],
        )

    def test_later_table_does_not_override_classification(self):
        """Burp/impact tables with Severity keys must not overwrite Classification."""
        issues = REPORT.validate_severity_alignment(
            [finding()], {"AUTH-001": "High"}
        )
        self.assertFalse(any("Classification Severity" in issue for issue in issues))

    def test_requires_all_four_severity_factors(self):
        """A final band without the four factors must fail."""
        issues = REPORT.validate_severity_alignment(
            [
                finding(
                    rationale="""
| Factor | Rating | Evidence |
|---|---|---|
| **Severity** | **High** | Unsupported |
"""
                )
            ],
            {"AUTH-001": "High"},
        )
        for factor in ("Impact", "Exploitability", "Exposure", "Complexity"):
            self.assertTrue(any(factor in issue for issue in issues), issues)

    def test_rejects_non_exploitable_detailed_finding(self):
        """Detailed Findings require Exploitable: Yes."""
        issues = REPORT.validate_severity_alignment(
            [finding(exploitable="No")], {"AUTH-001": "High"}
        )
        self.assertTrue(any("Exploitable: Yes" in issue for issue in issues))

    def test_rejects_legacy_confidence(self):
        """Legacy High(code) confidence is not a canonical report value."""
        issues = REPORT.validate_severity_alignment(
            [finding(confidence="High (code)")], {"AUTH-001": "High"}
        )
        self.assertTrue(any("Firm or Confirmed" in issue for issue in issues))

    def test_requires_register_and_classification_severity(self):
        """Both report surfaces must contain severity."""
        issues = REPORT.validate_severity_alignment(
            [finding(classification_severity="")], {}
        )
        self.assertTrue(any("Classification table missing Severity" in i for i in issues))
        self.assertTrue(any("Checklist missing Severity" in i for i in issues))

    def test_canonical_checklist_is_parsed(self):
        """The current Security Verification Checklist heading must be recognized."""
        markdown = """
## Security Verification Checklist
| ID | Severity | Exploitable |
|---|---|---|
| AUTH-001 | High | Yes |
"""
        self.assertEqual(
            REPORT.parse_register_severity(markdown), {"AUTH-001": "High"}
        )
        self.assertEqual(
            REPORT.parse_register_exploitable(markdown), {"AUTH-001": "Yes"}
        )

    def test_cve_ids_are_not_parsed_as_findings(self):
        """Dependency/CVE finding IDs remain disabled after SCA removal."""
        self.assertIsNone(REPORT.extract_finding_id("[CVE-001]"))


if __name__ == "__main__":
    unittest.main()
