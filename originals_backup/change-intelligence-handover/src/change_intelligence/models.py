from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Optional


@dataclass  #ـ dataclass طريقة سريعة تعمل بيها "استمارة": حاجة بتشيل بيانات مرتبة بأسماء خانات، من غير ما تكتب كود زيادة.
class ChangeEvent:
    event_id: str
    timestamp: datetime
    actor: str
    source_ip: Optional[str]
    event_name: str
    resource_type: str
    resource_id: str
    request_params: dict = field(default_factory=dict)
    error_code: Optional[str] = None

@dataclass
class DiffItem:
    op: str  # "+" يعني اتضاف، "-" يعني اتشال
    path: str  # الجزء اللي اتغير، مثلاً "ingress"
    value: str  # التفاصيل، مثلاً "tcp/22 from 0.0.0.0/0"


class Severity(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


@dataclass
class RiskContext:
    sensitivity: str = "unknown"      # من Tag Sensitivity: high / medium / low
    environment: str = "lab"          # من Tag Environment: prod / staging / dev / lab
    reachable_privilege: int = 0      # صلاحية الـ Role اللي بقى متاح (0-30)، هتيجي من الدور 3
    internet_facing: bool = False     # السيرفر مكشوف للإنترنت فعلاً؟

@dataclass
class RiskScore:
    exposure: int
    privilege: int
    data_sensitivity: int
    environment: int
    total: int
    severity: Severity
    reasons: list[str]




@dataclass
class Incident:
    incident_id: str
    changes: list[ChangeEvent]
    diffs: list[DiffItem]
    risk: RiskScore
    root_cause: ChangeEvent
    timeline: list[str]
    summary: str
    recommended_fix: list[str]
    findings: list[dict] = field(default_factory=list)               # من الدور 2 (GuardDuty)
    new_attack_paths: list[list[str]] = field(default_factory=list)  # من الدور 3