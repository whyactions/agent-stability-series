"""
Agent 合规检查：等保 2.0 + GDPR
对应文章：06E - Agent 的数据安全：从脱敏体系到合规落地
"""

import time
import uuid
from datetime import datetime, timedelta
from typing import Optional


# ════════════════════════════════════════════════════════════════
# GDPR 合规管理器
# ════════════════════════════════════════════════════════════════

class GDPRComplianceManager:
    """
    GDPR 合规管理器。
    关键要求：数据最小化、保留期限制、被遗忘权。
    """

    # 任务→必要字段映射（数据最小化原则）
    TASK_REQUIRED_FIELDS: dict[str, set] = {
        "order_status_query": {"order_id", "order_status", "estimated_delivery"},
        "refund_query":       {"order_id", "refund_status", "refund_amount"},
        "account_help":       {"user_id", "user_name", "email"},
    }

    # 数据保留策略
    RETENTION_POLICY = {
        "trace_logs":      {"standard": 30, "error": 90, "pii_anonymize_after": 30},
        "session_history": {"active": "session_end", "completed_days": 7},
        "audit_logs":      {"retention_days": 730, "format": "pii_anonymized"},
    }

    def check_data_minimization(self, fields_requested: set, task: str) -> dict:
        """
        检查是否遵守数据最小化原则。
        如果请求的字段超出任务需要，记录违规。
        """
        required = self.TASK_REQUIRED_FIELDS.get(task, set())
        unnecessary = fields_requested - required

        return {
            "compliant": len(unnecessary) == 0,
            "unnecessary_fields": list(unnecessary),
            "recommendation": (
                f"移除以下字段的查询: {unnecessary}" if unnecessary
                else "符合数据最小化原则"
            ),
        }

    def handle_deletion_request(self, user_id: str) -> dict:
        """
        处理用户的「被遗忘权」请求（GDPR Article 17）。
        必须在 72 小时内完成处理。

        删除点：
          1. Trace 日志中的用户数据（通常匿名化，而不是物理删除）
          2. 会话历史
          3. 向量数据库中的用户数据（RAG 场景）
          4. 缓存中的用户数据
        """
        tasks = []

        # 模拟各删除步骤（生产中调用实际的存储系统）
        tasks.append({
            "target": "trace_logs",
            "action": "anonymized",
            "description": "将 Trace 日志中的 user_id 替换为匿名标识符",
            "estimated_count": 1250,
        })
        tasks.append({
            "target": "session_history",
            "action": "deleted",
            "description": "删除所有会话记录",
            "estimated_count": 47,
        })
        tasks.append({
            "target": "vector_db",
            "action": "deleted",
            "description": "从向量数据库删除用户相关文档",
            "estimated_count": 12,
        })

        return {
            "user_id": user_id,
            "request_id": str(uuid.uuid4()),
            "requested_at": datetime.utcnow().isoformat(),
            "deadline": (datetime.utcnow() + timedelta(hours=72)).isoformat(),
            "status": "processing",
            "tasks": tasks,
        }

    def get_retention_policy(self) -> dict:
        """返回数据保留策略（用于合规文档和系统配置）。"""
        return self.RETENTION_POLICY


# ════════════════════════════════════════════════════════════════
# 等保 2.0 合规检查器
# ════════════════════════════════════════════════════════════════

@dataclass_workaround = None  # 避免 import dataclass 重复

class DengBaoComplianceChecker:
    """
    等保 2.0 合规检查器（第三级）。
    针对 Agent 系统的关键安全要求检查。
    """

    def run_full_check(self, agent_config: dict) -> dict:
        """运行完整的等保合规检查，返回检查报告。"""
        issues = []
        issues.extend(self._check_access_control(agent_config))
        issues.extend(self._check_audit_logging(agent_config.get("logging", {})))
        issues.extend(self._check_data_integrity(agent_config.get("data", {})))

        critical = [i for i in issues if i["level"] == "critical"]
        high = [i for i in issues if i["level"] == "high"]

        return {
            "standard": "等保 2.0 三级",
            "checked_at": datetime.utcnow().isoformat(),
            "status": (
                "NOT_COMPLIANT" if critical else
                "PARTIAL" if high else
                "COMPLIANT"
            ),
            "critical_count": len(critical),
            "high_count": len(high),
            "issues": issues,
        }

    def _check_access_control(self, cfg: dict) -> list[dict]:
        issues = []
        # 8.1.3.1：用户身份鉴别
        if not cfg.get("requires_authentication"):
            issues.append({
                "requirement": "8.1.3.1",
                "level": "critical",
                "description": "Agent 接口缺少身份鉴别",
                "remediation": "为 Agent API 添加认证机制（JWT/OAuth2）",
            })
        # 8.1.3.3：登录失败限制
        if not cfg.get("rate_limiting_enabled"):
            issues.append({
                "requirement": "8.1.3.3",
                "level": "high",
                "description": "缺少登录失败限制（rate limiting）",
                "remediation": "添加 rate limiting，限制单 IP 的失败次数",
            })
        return issues

    def _check_audit_logging(self, cfg: dict) -> list[dict]:
        issues = []
        # 8.1.4.1：启用安全审计
        if not cfg.get("audit_enabled"):
            issues.append({
                "requirement": "8.1.4.1",
                "level": "critical",
                "description": "未启用安全审计日志",
                "remediation": "接入审计日志系统，记录所有 Agent 操作",
            })
        # 8.1.4.3：审计日志防篡改
        if not cfg.get("audit_log_tamper_proof"):
            issues.append({
                "requirement": "8.1.4.3",
                "level": "high",
                "description": "审计日志未做防篡改保护",
                "remediation": "使用 append-only 存储，或引入日志签名机制",
            })
        # 8.1.4.4：审计日志保留期（≥180 天）
        retention_days = cfg.get("audit_retention_days", 0)
        if retention_days < 180:
            issues.append({
                "requirement": "8.1.4.4",
                "level": "high",
                "description": f"审计日志保留期 {retention_days} 天不足（要求 ≥ 180 天）",
                "remediation": "将审计日志保留期延长至 180 天以上",
            })
        return issues

    def _check_data_integrity(self, cfg: dict) -> list[dict]:
        issues = []
        # 8.1.6.1：数据传输加密
        if not cfg.get("encryption_in_transit"):
            issues.append({
                "requirement": "8.1.6.1",
                "level": "critical",
                "description": "数据传输未加密",
                "remediation": "强制 HTTPS/TLS 1.2+，禁止明文传输",
            })
        return issues


# ── 示例 ─────────────────────────────────────────────────────────────

if __name__ == "__main__":
    import json

    # GDPR 数据最小化检查
    gdpr = GDPRComplianceManager()
    result = gdpr.check_data_minimization(
        fields_requested={"order_id", "order_status", "phone", "email"},
        task="order_status_query",
    )
    print("=== GDPR 数据最小化检查 ===")
    print(json.dumps(result, ensure_ascii=False, indent=2))

    # 等保合规检查
    checker = DengBaoComplianceChecker()
    report = checker.run_full_check({
        "requires_authentication": True,
        "rate_limiting_enabled": False,  # 缺失
        "logging": {
            "audit_enabled": True,
            "audit_log_tamper_proof": False,  # 缺失
            "audit_retention_days": 90,  # 不足
        },
        "data": {
            "encryption_in_transit": True,
        },
    })
    print("\n=== 等保 2.0 合规检查 ===")
    print(json.dumps(report, ensure_ascii=False, indent=2))
