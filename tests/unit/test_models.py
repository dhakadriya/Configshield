"""Unit tests for ConfigShield Pydantic domain models."""

from __future__ import annotations

import json

from configshield.models import (
    AssessmentStatus,
    AssetCriticality,
    AssetInfo,
    CheckCondition,
    CollectionStatus,
    CollectorResult,
    ComplianceReference,
    Finding,
    PolicyRule,
    RiskBreakdown,
    RuleEvaluationResult,
    ScanResult,
    ScanStatus,
    ScanSummary,
    Severity,
)


def test_models_serialize_cleanly_to_json() -> None:
    """All core domain models dump to valid JSON with serialized enums and timestamps."""
    asset = AssetInfo(
        asset_id="linux:kali-vm",
        hostname="kali-vm",
        os_name="Linux",
        distribution="Kali GNU/Linux",
        distribution_version="2024.4",
        distribution_id="kali",
        kernel_version="6.8.11-amd64",
        architecture="x86_64",
        python_version="3.11.9",
        execution_user="kali",
        effective_uid=1000,
        is_privileged=False,
        criticality=AssetCriticality.HIGH,
        importance_score=75,
    )
    rule = PolicyRule(
        rule_id="LINUX-SSH-001",
        title="Disable SSH Root Login",
        description="Direct SSH root login should be disabled.",
        category="SSH Configuration",
        severity=Severity.HIGH,
        evidence_source="ssh_config",
        check_condition=CheckCondition(
            operator="equals",
            setting="PermitRootLogin",
            expected_value="no",
        ),
        expected_value="no",
        remediation="Set PermitRootLogin no in /etc/ssh/sshd_config.",
        compliance_reference=[ComplianceReference(framework="CIS", reference="5.2.10")],
    )
    breakdown = RiskBreakdown(
        severity_score=80.0,
        exposure_score=60.0,
        asset_importance_score=75.0,
        evidence_confidence_score=100.0,
        composite_score=77.0,
        risk_label=Severity.HIGH,
    )
    finding = Finding(
        finding_id="FND-LINUX-SSH-001",
        rule_id=rule.rule_id,
        asset_id=asset.asset_id,
        title=rule.title,
        category=rule.category,
        description=rule.description,
        observed_value="yes",
        expected_value="no",
        evidence_source=rule.evidence_source,
        evidence_details={"method": "sshd_T"},
        severity=rule.severity,
        risk_score=77.0,
        risk_breakdown=breakdown,
        compliance_references=rule.compliance_reference,
        remediation=rule.remediation,
    )
    scan = ScanResult(
        scan_id="scan-001",
        status=ScanStatus.COMPLETED,
        asset=asset,
        collector_results={
            "ssh_config": CollectorResult(
                collector_name="ssh_collector",
                evidence_source="ssh_config",
                status=CollectionStatus.COLLECTED,
                success=True,
                data={"sshd_installed": True},
            )
        },
        evaluations=[
            RuleEvaluationResult(
                rule_id=rule.rule_id,
                title=rule.title,
                category=rule.category,
                severity=rule.severity,
                evidence_source=rule.evidence_source,
                status=AssessmentStatus.FAIL,
                observed_value="yes",
                expected_value="no",
                reason="PermitRootLogin is 'yes', expected 'no'.",
                evidence_confidence=100,
            )
        ],
        findings=[finding],
        summary=ScanSummary(total_checks=1, failed_checks=1),
    )

    payload = json.dumps(scan.model_dump(mode="json"))
    decoded = json.loads(payload)
    assert decoded["asset"]["hostname"] == "kali-vm"
    assert decoded["findings"][0]["status"] == "FAIL"
    assert decoded["findings"][0]["risk_score"] == 77.0
