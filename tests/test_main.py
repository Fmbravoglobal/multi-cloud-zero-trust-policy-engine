"""
Unit tests for Multi-Cloud Zero Trust Policy Engine.
Tests cover risk scoring, access decisions, and API endpoints.
"""

import sys
import os
import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from app.main import calculate_risk_score, make_decision, AccessRequest


def make_request(**overrides):
    defaults = dict(
        user="test.user@corp.com",
        cloud_provider="aws",
        role="developer",
        action="s3:GetObject",
        resource="s3://my-bucket",
        ip_address="10.0.0.1",
        device_trusted=True,
        mfa_enabled=True,
        geo_location="United States",
        workload_type="human",
        tags=[],
    )
    defaults.update(overrides)
    return AccessRequest(**defaults)


class TestRiskScoring:

    def test_trusted_mfa_us_user_low_risk(self):
        req = make_request()
        score, reasons = calculate_risk_score(req)
        assert score < 40, f"Expected low risk, got {score}"

    def test_no_mfa_increases_score(self):
        req_mfa = make_request(mfa_enabled=True)
        req_no_mfa = make_request(mfa_enabled=False)
        score_mfa, _ = calculate_risk_score(req_mfa)
        score_no_mfa, _ = calculate_risk_score(req_no_mfa)
        assert score_no_mfa > score_mfa
        assert any("MFA" in r for r in calculate_risk_score(req_no_mfa)[1])

    def test_untrusted_device_increases_score(self):
        req = make_request(device_trusted=False)
        score, reasons = calculate_risk_score(req)
        assert score >= 20
        assert any("untrusted device" in r for r in reasons)

    def test_non_us_geography_increases_score(self):
        req = make_request(geo_location="North Korea")
        score, reasons = calculate_risk_score(req)
        assert score >= 20
        assert any("geography" in r for r in reasons)

    def test_admin_role_increases_score(self):
        req = make_request(role="AdminUser")
        score, reasons = calculate_risk_score(req)
        assert any("high-privilege" in r for r in reasons)

    def test_owner_role_increases_score(self):
        req = make_request(role="SubscriptionOwner")
        score, reasons = calculate_risk_score(req)
        assert any("high-privilege" in r for r in reasons)

    def test_delete_action_flagged(self):
        req = make_request(action="s3:DeleteObject")
        score, reasons = calculate_risk_score(req)
        assert any("sensitive action" in r for r in reasons)

    def test_kms_decrypt_flagged(self):
        req = make_request(action="kms.decrypt")
        score, reasons = calculate_risk_score(req)
        assert any("sensitive action" in r for r in reasons)

    def test_iam_passrole_flagged(self):
        req = make_request(action="iam:PassRole")
        score, reasons = calculate_risk_score(req)
        assert any("sensitive action" in r for r in reasons)

    def test_iam_resource_flagged_aws(self):
        req = make_request(cloud_provider="aws", resource="arn:aws:iam::123:role/admin")
        score, reasons = calculate_risk_score(req)
        assert any("identity resource" in r for r in reasons)

    def test_gcp_service_account_flagged(self):
        req = make_request(cloud_provider="gcp", resource="projects/x/serviceAccount/sa@x.iam")
        score, reasons = calculate_risk_score(req)
        assert any("gcp sensitive" in r for r in reasons)

    def test_azure_keyvault_flagged(self):
        req = make_request(cloud_provider="azure", resource="vaults/my-keyvault", action="get")
        score, reasons = calculate_risk_score(req)
        assert any("azure privileged" in r for r in reasons)

    def test_service_workload_reduces_score(self):
        req_human = make_request(workload_type="human")
        req_service = make_request(workload_type="service")
        score_human, _ = calculate_risk_score(req_human)
        score_service, _ = calculate_risk_score(req_service)
        assert score_service <= score_human

    def test_score_never_negative(self):
        req = make_request(workload_type="service", mfa_enabled=True, device_trusted=True)
        score, _ = calculate_risk_score(req)
        assert score >= 0

    def test_unknown_provider_flagged(self):
        req = make_request(cloud_provider="unknown_cloud")
        score, reasons = calculate_risk_score(req)
        assert any("unknown cloud provider" in r for r in reasons)

    def test_multiple_risk_factors_accumulate(self):
        req = make_request(
            mfa_enabled=False,
            device_trusted=False,
            geo_location="Russia",
            role="AdminUser",
            action="delete",
            resource="arn:aws:iam::123:role/admin",
        )
        score, _ = calculate_risk_score(req)
        assert score >= 70


class TestMakeDecision:

    def test_score_below_40_is_allow(self):
        assert make_decision(0) == "ALLOW"
        assert make_decision(39) == "ALLOW"

    def test_score_40_to_69_is_challenge(self):
        assert make_decision(40) == "CHALLENGE"
        assert make_decision(69) == "CHALLENGE"

    def test_score_70_plus_is_deny(self):
        assert make_decision(70) == "DENY"
        assert make_decision(100) == "DENY"


class TestAPIIntegration:

    def test_evaluate_endpoint_returns_decision(self):
        from fastapi.testclient import TestClient
        from app.main import app

        client = TestClient(app)
        payload = {
            "user": "test@corp.com",
            "cloud_provider": "aws",
            "role": "developer",
            "action": "s3:GetObject",
            "resource": "s3://bucket",
            "ip_address": "10.0.0.1",
            "device_trusted": True,
            "mfa_enabled": True,
            "geo_location": "United States",
        }
        response = client.post("/evaluate", json=payload)
        assert response.status_code == 200
        data = response.json()
        assert "decision" in data
        assert data["decision"] in ["ALLOW", "CHALLENGE", "DENY"]
        assert "risk_score" in data
        assert "reasons" in data

    def test_root_endpoint_alive(self):
        from fastapi.testclient import TestClient
        from app.main import app

        client = TestClient(app)
        response = client.get("/")
        assert response.status_code == 200
