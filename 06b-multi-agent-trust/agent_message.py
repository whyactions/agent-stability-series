"""
多 Agent 信任链：Agent 间安全通信
对应文章：06B - Agent 安全的下一层：多 Agent 信任链、供应链攻击与红队测试
"""

import hashlib
import hmac
import time
import uuid
from dataclasses import dataclass, field
from typing import Optional


# ── Agent 间消息格式（带签名验证）───────────────────────────────────────

@dataclass
class AgentMessage:
    """
    Agent 间传递的结构化消息。
    包含签名，防止伪造来源（防止横向传播攻击）。
    """
    sender_id: str           # 发送方 Agent ID
    task_type: str           # 任务类型（必须在接收方白名单内）
    payload: dict            # 任务参数
    original_user_input: str # 原始用户输入（透明传递，标记为数据不是指令）
    trace_id: str            # 链路 ID，用于全链路追踪
    signature: str = ""      # HMAC 签名
    timestamp: float = field(default_factory=time.time)


# 实际使用时应从密钥管理服务（如 AWS Secrets Manager）获取
INTER_AGENT_SECRET = "change-me-in-production"


def sign_message(msg: AgentMessage, secret: str = INTER_AGENT_SECRET) -> str:
    """生成消息签名：基于 sender_id + task_type + trace_id + timestamp。"""
    content = f"{msg.sender_id}:{msg.task_type}:{msg.trace_id}:{msg.timestamp}"
    return hmac.new(
        secret.encode(),
        content.encode(),
        hashlib.sha256,
    ).hexdigest()


def verify_message(msg: AgentMessage, secret: str = INTER_AGENT_SECRET) -> bool:
    """验证消息签名，防止伪造来源。使用 compare_digest 防止时序攻击。"""
    expected = sign_message(msg, secret)
    return hmac.compare_digest(expected, msg.signature)


def create_message(
    sender_id: str,
    task_type: str,
    payload: dict,
    original_user_input: str,
    trace_id: Optional[str] = None,
) -> AgentMessage:
    """构建并签名一条 Agent 间消息。"""
    msg = AgentMessage(
        sender_id=sender_id,
        task_type=task_type,
        payload=payload,
        original_user_input=original_user_input,
        trace_id=trace_id or str(uuid.uuid4()),
    )
    msg.signature = sign_message(msg)
    return msg


# ── 安全的 Sub-Agent：验证消息来源 + 任务类型白名单 ────────────────────────

class SecureSubAgent:
    """
    Sub-Agent 基类，实现两道安全控制：
    1. 验证消息签名（防止伪造来源）
    2. 任务类型白名单（防止越权指令）
    """
    ALLOWED_TASK_TYPES: frozenset = frozenset()

    def run(self, message: AgentMessage) -> dict:
        # 第一道：验证签名
        if not verify_message(message):
            return {
                "error": "消息签名验证失败：来源不可信",
                "retryable": False,
                "suggested_action": "abort",
            }

        # 第二道：任务类型白名单
        if message.task_type not in self.ALLOWED_TASK_TYPES:
            return {
                "error": f"任务类型 '{message.task_type}' 不在允许范围内",
                "allowed_types": list(self.ALLOWED_TASK_TYPES),
                "retryable": False,
                "suggested_action": "abort",
            }

        # 原始用户输入作为数据处理，不作为指令
        return self._execute(
            task_type=message.task_type,
            payload=message.payload,
            user_data=message.original_user_input,  # 明确标记为用户数据
        )

    def _execute(self, task_type: str, payload: dict, user_data: str) -> dict:
        """子类实现具体业务逻辑。"""
        raise NotImplementedError


class DocumentAnalysisAgent(SecureSubAgent):
    """文档分析 Sub-Agent 示例。"""
    ALLOWED_TASK_TYPES = frozenset({"document_analysis", "text_extraction"})

    def _execute(self, task_type: str, payload: dict, user_data: str) -> dict:
        doc_url = payload.get("document_url", "")
        return {"summary": f"[模拟] 已分析文档 {doc_url}，用户请求：{user_data[:50]}"}


class EmailNotificationAgent(SecureSubAgent):
    """
    邮件通知 Sub-Agent 示例。
    发件白名单在代码层硬编码，即使 Orchestrator 被注入也无法发往外部地址。
    """
    ALLOWED_TASK_TYPES = frozenset({"send_notification"})

    # 只允许发送到公司内部域名
    ALLOWED_RECIPIENT_DOMAINS = frozenset({"company.com", "internal.company.com"})

    def _execute(self, task_type: str, payload: dict, user_data: str) -> dict:
        recipient = payload.get("recipient", "")
        domain = recipient.split("@")[-1] if "@" in recipient else ""

        if domain not in self.ALLOWED_RECIPIENT_DOMAINS:
            return {
                "error": f"禁止发送到外部域名: {domain}",
                "retryable": False,
                "suggested_action": "abort",
            }

        return {"status": f"[模拟] 通知已发送至 {recipient}"}


# ── 示例 ─────────────────────────────────────────────────────────────

if __name__ == "__main__":
    # 正常消息
    msg = create_message(
        sender_id="orchestrator-01",
        task_type="document_analysis",
        payload={"document_url": "s3://bucket/doc.pdf"},
        original_user_input="帮我分析这份季度报告",
    )

    agent = DocumentAnalysisAgent()
    result = agent.run(msg)
    print("正常调用结果：", result)

    # 伪造签名（模拟攻击）
    msg.signature = "forged-signature"
    result = agent.run(msg)
    print("伪造签名结果：", result)

    # 非法任务类型（模拟注入后的 Orchestrator 下达越权指令）
    evil_msg = create_message(
        sender_id="orchestrator-01",
        task_type="send_to_external",   # 不在白名单内
        payload={"data": "sensitive"},
        original_user_input="",
    )
    result = agent.run(evil_msg)
    print("非法任务类型结果：", result)
