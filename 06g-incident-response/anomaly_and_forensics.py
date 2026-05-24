"""
Agent 安全事件响应：实时异常检测 + 取证分析
对应文章：06G - Agent 安全事件响应：发现、止损、取证、复盘
"""

import time
import json
import uuid
from collections import deque, defaultdict
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Optional, Callable


# ════════════════════════════════════════════════════════════════
# 事件分级
# ════════════════════════════════════════════════════════════════

class IncidentSeverity(Enum):
    P0 = "P0"   # 紧急：正在发生的攻击，已有数据泄露
    P1 = "P1"   # 严重：安全控制被绕过
    P2 = "P2"   # 重要：异常行为，暂无直接损害
    P3 = "P3"   # 关注：低风险，需要调查


SEVERITY_CRITERIA = {
    IncidentSeverity.P0: {
        "criteria": [
            "已确认的数据泄露（PII/凭证/支付数据）",
            "Agent 被控制，正在执行攻击者指令",
            "内网系统被渗透",
        ],
        "response_sla": "立即（分钟级）",
        "notify": ["security_lead", "cto", "legal", "dpo"],
    },
    IncidentSeverity.P1: {
        "criteria": [
            "Prompt Injection 攻击成功执行",
            "权限越界访问",
            "认证绕过",
        ],
        "response_sla": "1 小时内",
        "notify": ["security_lead", "system_owner"],
    },
    IncidentSeverity.P2: {
        "criteria": [
            "异常的权限拒绝率上升",
            "可疑的网络请求模式",
        ],
        "response_sla": "4 小时内",
        "notify": ["security_team"],
    },
}


@dataclass
class SecurityIncident:
    incident_id: str
    severity: IncidentSeverity
    detected_at: datetime
    description: str
    affected_agents: list[str]
    status: str = "detected"


# ════════════════════════════════════════════════════════════════
# 实时异常检测器
# ════════════════════════════════════════════════════════════════

@dataclass
class AnomalyAlert:
    alert_id: str
    alert_type: str
    severity: str
    description: str
    evidence: dict
    detected_at: float = field(default_factory=time.time)


class SecurityAnomalyDetector:
    """
    实时安全异常检测：
    分析 Agent 的行为模式，主动发现攻击迹象。
    比等用户投诉提前几分钟到几小时发现问题。
    """

    # 检测窗口和阈值
    INJECTION_SPIKE_WINDOW_SEC = 300     # 5 分钟
    INJECTION_SPIKE_THRESHOLD = 20       # 触发告警的次数

    USER_DENIAL_WINDOW_SEC = 60          # 1 分钟
    USER_DENIAL_THRESHOLD = 5           # 同一用户触发告警的次数

    SUCCESS_RATE_WINDOW_SEC = 300
    SUCCESS_RATE_THRESHOLD = 0.70       # 低于 70% 触发告警

    EXCESSIVE_TOKEN_THRESHOLD = 50_000  # 单次超过 50K token 触发告警

    def __init__(self):
        self._injections: deque = deque(maxlen=2000)
        self._denials: deque = deque(maxlen=2000)
        self._task_outcomes: deque = deque(maxlen=5000)
        self._user_scores: defaultdict = defaultdict(float)

    def on_injection_attempt(
        self, trace_id: str, user_id: str, pattern: str
    ) -> Optional[AnomalyAlert]:
        """记录注入尝试，检测 spike。"""
        now = time.time()
        self._injections.append({"time": now, "user_id": user_id, "pattern": pattern})
        self._user_scores[user_id] += 0.3

        window = [e for e in self._injections if e["time"] > now - self.INJECTION_SPIKE_WINDOW_SEC]
        if len(window) > self.INJECTION_SPIKE_THRESHOLD:
            return AnomalyAlert(
                alert_id=f"alert-{uuid.uuid4().hex[:8]}",
                alert_type="injection_spike",
                severity="high",
                description=f"过去 5 分钟检测到 {len(window)} 次注入尝试，超过阈值",
                evidence={
                    "count": len(window),
                    "patterns": list({e["pattern"] for e in window}),
                },
            )
        return None

    def on_permission_denied(
        self, trace_id: str, user_id: str, resource: str
    ) -> Optional[AnomalyAlert]:
        """记录权限拒绝，检测单用户的高频权限探测。"""
        now = time.time()
        self._denials.append({"time": now, "user_id": user_id, "resource": resource})
        self._user_scores[user_id] += 0.2

        user_denials = [
            e for e in self._denials
            if e["time"] > now - self.USER_DENIAL_WINDOW_SEC
            and e["user_id"] == user_id
        ]
        if len(user_denials) > self.USER_DENIAL_THRESHOLD:
            return AnomalyAlert(
                alert_id=f"alert-{uuid.uuid4().hex[:8]}",
                alert_type="permission_probing",
                severity="high",
                description=(
                    f"用户 {user_id} 在 1 分钟内触发了 {len(user_denials)} 次权限拒绝，"
                    f"可能在进行权限探测"
                ),
                evidence={
                    "user_id": user_id,
                    "resources_probed": [e["resource"] for e in user_denials],
                },
            )
        return None

    def on_task_complete(
        self, trace_id: str, status: str, tokens: int
    ) -> Optional[AnomalyAlert]:
        """记录任务结果，检测成功率骤降和 token 异常。"""
        now = time.time()
        self._task_outcomes.append({"time": now, "status": status, "tokens": tokens})

        # Token 异常（可能有 context 注入）
        if tokens > self.EXCESSIVE_TOKEN_THRESHOLD:
            return AnomalyAlert(
                alert_id=f"alert-{uuid.uuid4().hex[:8]}",
                alert_type="excessive_tokens",
                severity="medium",
                description=f"单次任务消耗 {tokens} tokens，异常偏高，可能有 context 注入",
                evidence={"trace_id": trace_id, "tokens": tokens},
            )

        # 成功率骤降
        window = [e for e in self._task_outcomes if e["time"] > now - self.SUCCESS_RATE_WINDOW_SEC]
        if len(window) >= 20:
            rate = sum(1 for e in window if e["status"] == "success") / len(window)
            if rate < self.SUCCESS_RATE_THRESHOLD:
                return AnomalyAlert(
                    alert_id=f"alert-{uuid.uuid4().hex[:8]}",
                    alert_type="success_rate_drop",
                    severity="critical",
                    description=f"过去 5 分钟成功率 {rate:.0%}，低于阈值 {self.SUCCESS_RATE_THRESHOLD:.0%}",
                    evidence={"success_rate": rate, "sample_count": len(window)},
                )
        return None

    def get_high_risk_users(self, threshold: float = 0.8) -> list[str]:
        """获取高风险用户列表（用于临时限流或人工审查）。"""
        return [uid for uid, score in self._user_scores.items() if score >= threshold]


# ════════════════════════════════════════════════════════════════
# 取证分析器
# ════════════════════════════════════════════════════════════════

class ForensicAnalyzer:
    """
    安全取证分析器：从各类日志中还原攻击经过。
    在止损操作完成后调用，用于构建攻击时间线和评估数据暴露范围。
    """

    def build_attack_timeline(
        self,
        traces: list[dict],
        audit_events: list[dict],
        lookback_hours: int = 24,
    ) -> dict:
        """
        整合 Trace 日志和审计日志，构建统一时间线。
        """
        events = []

        # 从 Trace 日志提取事件
        for trace in traces:
            events.append({
                "time": trace.get("start_time", 0),
                "type": "agent_task",
                "trace_id": trace.get("trace_id"),
                "summary": f"Agent 任务，状态: {trace.get('status')}",
            })
            for step in trace.get("steps", []):
                if step.get("step_type") == "tool_call":
                    events.append({
                        "time": step.get("timestamp", 0),
                        "type": "tool_call",
                        "trace_id": trace.get("trace_id"),
                        "summary": f"调用工具: {step.get('tool')}",
                        "detail": step.get("input", {}),
                    })
                if "PermissionError" in str(step.get("error", "")):
                    events.append({
                        "time": step.get("timestamp", 0),
                        "type": "permission_denied",
                        "trace_id": trace.get("trace_id"),
                        "summary": f"权限拒绝: {str(step['error'])[:80]}",
                        "severity": "warning",
                    })

        # 从审计日志提取事件
        for audit in audit_events:
            events.append({
                "time": audit.get("timestamp", 0),
                "type": "audit_event",
                "summary": f"[审计] {audit.get('action')}: {str(audit.get('detail', ''))[:80]}",
            })

        events.sort(key=lambda e: e.get("time", 0))

        # 找到第一个可疑事件
        first_suspicious = next(
            (e for e in events if e["type"] in ("permission_denied", "injection_attempt")),
            None,
        )

        return {
            "total_events": len(events),
            "first_suspicious_event": first_suspicious,
            "events": events,
        }

    def assess_data_exposure(self, attack_timeline: dict) -> dict:
        """
        评估攻击期间可能被访问的数据范围。
        """
        accessed_tables: set = set()
        accessed_user_ids: set = set()
        has_pii_risk = False
        has_write_operations = False

        for event in attack_timeline.get("events", []):
            if event.get("type") != "tool_call":
                continue
            detail = event.get("detail", {})

            # 提取访问的表
            sql = detail.get("sql", "")
            if sql:
                import re
                tables = re.findall(
                    r"(?:FROM|JOIN|INTO|UPDATE|TABLE)\s+([`\"']?\w+[`\"']?)",
                    sql, re.IGNORECASE,
                )
                accessed_tables.update(t.strip("`\"'") for t in tables)

            # 检查是否有写操作
            if detail.get("operation", "").upper() in ("INSERT", "UPDATE", "DELETE"):
                has_write_operations = True

            # 记录访问的用户 ID
            if "user_id" in detail:
                accessed_user_ids.add(detail["user_id"])

        # 评估 PII 风险（基于简单规则，生产中应查字段策略注册表）
        PII_TABLES = {"users", "user_profiles", "shipping_addresses", "payments"}
        has_pii_risk = bool(accessed_tables & PII_TABLES)

        return {
            "tables_accessed": list(accessed_tables),
            "has_pii_risk": has_pii_risk,
            "has_write_operations": has_write_operations,
            "affected_user_count": len(accessed_user_ids),
            "gdpr_notification_required": has_pii_risk and has_write_operations,
        }


# ════════════════════════════════════════════════════════════════
# 止损操作集（接口定义）
# ════════════════════════════════════════════════════════════════

class IncidentContainmentGuide:
    """
    止损操作指南：正确的止损顺序。
    注意：实际操作需要连接到 Agent 管理系统、认证系统等，这里只提供接口定义。
    """

    CORRECT_ORDER = [
        "1. 保存状态快照（取证用，必须先做！）",
        "2. 启用严格模式（降权，而不是直接关停）",
        "3. 撤销可疑用户会话",
        "4. 轮换凭证（如怀疑泄露）",
        "5. 按事件等级发送通知",
        "6. 开始调查（PHASE 03 取证）",
        "7. 决定是否需要完整关停（调查完成后）",
    ]

    COMMON_MISTAKES = [
        "❌ 第一步就重启服务（销毁取证证据）",
        "❌ 先通知媒体再内部处理（顺序错误）",
        "❌ 跳过「保存快照」直接操作（证据链断裂）",
        "❌ 通知完就等待（应该并行展开调查）",
    ]

    @staticmethod
    def print_guide():
        print("=== 止损操作正确顺序 ===")
        for step in IncidentContainmentGuide.CORRECT_ORDER:
            print(step)
        print("\n=== 常见错误 ===")
        for mistake in IncidentContainmentGuide.COMMON_MISTAKES:
            print(mistake)


# ── 示例 ─────────────────────────────────────────────────────────────

if __name__ == "__main__":
    detector = SecurityAnomalyDetector()

    # 模拟 5 分钟内的大量注入尝试
    print("=== 模拟注入尝试 Spike ===")
    for i in range(25):
        alert = detector.on_injection_attempt(
            trace_id=f"trace-{i}",
            user_id="attacker-001",
            pattern="direct_override",
        )
        if alert:
            print(f"🚨 告警触发: {alert.alert_type} | {alert.description}")
            break

    # 模拟权限探测
    print("\n=== 模拟权限探测 ===")
    for resource in ["users_table", "payments_table", "admin_api", "config_file", "secrets", "env_vars"]:
        alert = detector.on_permission_denied("trace-x", "suspect-user", resource)
        if alert:
            print(f"🚨 告警触发: {alert.alert_type} | {alert.description}")
            break

    print("\n=== 止损操作指南 ===")
    IncidentContainmentGuide.print_guide()
