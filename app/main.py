from fastapi import FastAPI
from pydantic import BaseModel
from typing import List, Optional

app = FastAPI(
    title="Multi-Cloud Zero Trust Policy Engine",
    description="Risk-based Zero Trust policy engine for AWS, GCP, and Azure access evaluation.",
    version="2.0.0"
)


class AccessRequest(BaseModel):
    user: str
    cloud_provider: str
    role: str
    action: str
    resource: str
    ip_address: str
    device_trusted: bool
    mfa_enabled: bool
    geo_location: str
    workload_type: Optional[str] = "human"
    tags: Optional[List[str]] = []


def calculate_risk_score(request: AccessRequest) -> tuple[int, List[str]]:
    score = 0
    reasons = []

    provider = request.cloud_provider.lower()

    if not request.mfa_enabled:
        score += 25
        reasons.append("MFA not enabled")

    if not request.device_trusted:
        score += 20
        reasons.append("untrusted device")

    if request.geo_location.lower() not in ["united states", "usa", "us"]:
        score += 20
        reasons.append("access from non-standard geography")

    if "admin" in request.role.lower() or "owner" in request.role.lower():
        score += 20
        reasons.append("high-privilege role requested")

    sensitive_actions = [
        "delete",
        "setiampolicy",
        "kms.decrypt",
        "iam:passrole",
        "storage.objects.delete",
        "roleassignments/write",
        "microsoft.authorization",
        "keyvault"
    ]
    if any(action in request.action.lower() for action in sensitive_actions):
        score += 25
        reasons.append("sensitive action requested")

    sensitive_resources = [
        "iam",
        "kms",
        "secrets",
        "serviceaccount",
        "storage",
        "s3",
        "compute",
        "ec2",
        "keyvault",
        "microsoft.storage",
        "microsoft.compute",
        "microsoft.authorization"
    ]
    if any(resource in request.resource.lower() for resource in sensitive_resources):
        score += 15
        reasons.append("sensitive resource targeted")

    if provider == "aws":
        if "iam" in request.resource.lower():
            score += 10
            reasons.append("aws identity resource access")
    elif provider == "gcp":
        if "serviceaccount" in request.resource.lower() or "cloudkms" in request.resource.lower():
            score += 10
            reasons.append("gcp sensitive identity or key resource access")
    elif provider == "azure":
        if "keyvault" in request.resource.lower() or "roleassignments" in request.action.lower():
            score += 10
            reasons.append("azure privileged identity or secret access")
    else:
        score += 15
        reasons.append("unsupported or unknown cloud provider")

    if request.workload_type and request.workload_type.lower() == "service":
        score -= 10
        reasons.append("service workload adjustment")

    return max(score, 0), reasons


def make_decision(score: int) -> str:
    if score >= 70:
        return "DENY"
    if score >= 40:
        return "CHALLENGE"
    return "ALLOW"


@app.get("/")
def root():
    return {"message": "Multi-Cloud Zero Trust Policy Engine is running"}


@app.post("/evaluate")
def evaluate_access(request: AccessRequest):
    score, reasons = calculate_risk_score(request)
    decision = make_decision(score)

    return {
        "user": request.user,
        "cloud_provider": request.cloud_provider,
        "resource": request.resource,
        "action": request.action,
        "risk_score": score,
        "decision": decision,
        "reasons": reasons
    }