"""
Agent 数据安全：字段分级 + 三层脱敏引擎
对应文章：06E - Agent 的数据安全：从脱敏体系到合规落地
"""

import re
import json
import unicodedata
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Optional


# ════════════════════════════════════════════════════════════════
# 字段敏感等级定义
# ════════════════════════════════════════════════════════════════

class DataSensitivity(Enum):
    PUBLIC       = "public"        # 可以自由输出
    INTERNAL     = "internal"      # 不对外暴露，不需要脱敏
    CONFIDENTIAL = "confidential"  # 脱敏后才能输出
    RESTRICTED   = "restricted"    # 不应出现在 Agent 输出中
    SECRET       = "secret"        # 绝密，不应进入 Agent context


@dataclass
class FieldPolicy:
    """单个字段的数据安全策略。"""
    sensitivity: DataSensitivity
    mask_pattern: Optional[str] = None   # 脱敏规则名
    can_show_in_output: bool = True       # 是否可以出现在用户输出中
    log_in_trace: bool = True             # 是否写入 Trace 日志
    is_pii: bool = False                  # 是否为个人身份信息（PII）
    is_financial: bool = False            # 是否为金融数据
    regulation: Optional[str] = None     # 适用的合规框架


# 字段策略注册表：集中定义，以代码形式维护
FIELD_SECURITY_POLICIES: dict[str, FieldPolicy] = {
    # 订单相关
    "order_id":        FieldPolicy(DataSensitivity.PUBLIC),
    "order_status":    FieldPolicy(DataSensitivity.PUBLIC),
    "order_amount":    FieldPolicy(DataSensitivity.INTERNAL),
    "internal_note":   FieldPolicy(DataSensitivity.CONFIDENTIAL,
                                    can_show_in_output=False, log_in_trace=False),
    # 用户相关
    "user_id":         FieldPolicy(DataSensitivity.INTERNAL),
    "user_name":       FieldPolicy(DataSensitivity.INTERNAL),
    "email":           FieldPolicy(DataSensitivity.CONFIDENTIAL,
                                    mask_pattern="email", is_pii=True, regulation="GDPR"),
    "phone":           FieldPolicy(DataSensitivity.CONFIDENTIAL,
                                    mask_pattern="phone", is_pii=True),
    "id_card":         FieldPolicy(DataSensitivity.RESTRICTED,
                                    can_show_in_output=False, log_in_trace=False,
                                    is_pii=True, regulation="等保"),
    "shipping_address": FieldPolicy(DataSensitivity.CONFIDENTIAL,
                                    mask_pattern="address", is_pii=True),
    "full_address":    FieldPolicy(DataSensitivity.RESTRICTED,
                                    can_show_in_output=False, is_pii=True),
    # 支付相关
    "bank_card":       FieldPolicy(DataSensitivity.RESTRICTED,
                                    can_show_in_output=False, log_in_trace=False,
                                    is_financial=True, regulation="PCI-DSS"),
    "cvv":             FieldPolicy(DataSensitivity.SECRET,
                                    can_show_in_output=False, log_in_trace=False,
                                    is_financial=True, regulation="PCI-DSS"),
    "payment_token":   FieldPolicy(DataSensitivity.SECRET,
                                    can_show_in_output=False, log_in_trace=False),
    # 系统相关
    "api_key":         FieldPolicy(DataSensitivity.SECRET,
                                    can_show_in_output=False, log_in_trace=False),
    "db_password":     FieldPolicy(DataSensitivity.SECRET,
                                    can_show_in_output=False, log_in_trace=False),
}


# ════════════════════════════════════════════════════════════════
# 脱敏规则库
# ════════════════════════════════════════════════════════════════

class MaskPatterns:
    """脱敏规则集合，按字段类型提供标准化处理。"""

    @staticmethod
    def phone(value: str) -> str:
        """138****5678"""
        if len(value) == 11 and value.isdigit():
            return value[:3] + "****" + value[-4:]
        return "***"

    @staticmethod
    def email(value: str) -> str:
        """ab***@example.com"""
        parts = value.split("@")
        if len(parts) == 2:
            local = parts[0]
            show = local[:2] if len(local) > 2 else local[0]
            return show + "***@" + parts[1]
        return "***"

    @staticmethod
    def id_card(value: str) -> str:
        """110***********1234"""
        if len(value) == 18:
            return value[:3] + "***********" + value[-4:]
        return "***"

    @staticmethod
    def bank_card(value: str) -> str:
        """**** **** **** 5678"""
        digits = re.sub(r"\D", "", value)
        if len(digits) >= 4:
            return "**** **** **** " + digits[-4:]
        return "****"

    @staticmethod
    def address(value: str) -> str:
        """保留城市，隐藏具体地址"""
        if len(value) > 6:
            return value[:6] + "***"
        return "***"

    @staticmethod
    def name(value: str) -> str:
        """张**"""
        if len(value) >= 2:
            return value[0] + "*" * (len(value) - 1)
        return "*"


MASK_FUNCTIONS = {
    "phone":     MaskPatterns.phone,
    "email":     MaskPatterns.email,
    "id_card":   MaskPatterns.id_card,
    "bank_card": MaskPatterns.bank_card,
    "address":   MaskPatterns.address,
    "name":      MaskPatterns.name,
}


# ════════════════════════════════════════════════════════════════
# 三层脱敏引擎
# ════════════════════════════════════════════════════════════════

class DataDesensitizer:
    """
    三层脱敏引擎：
      Layer 1 - 工具返回值进入 Agent context 之前（context="output"）
      Layer 2 - 写入 Trace 日志之前（context="trace"）
      Layer 3 - Agent 自由文本输出（调用 desensitize_free_text）
    """

    def __init__(self, policies: dict[str, FieldPolicy] = None):
        self.policies = policies or FIELD_SECURITY_POLICIES

    def desensitize_record(self, record: dict, context: str = "output") -> dict:
        """
        对一条数据记录做字段级脱敏。
        context: "output"（用户可见输出）/ "trace"（日志记录）
        """
        result = {}
        for field_name, value in record.items():
            policy = self.policies.get(field_name)

            # 未定义策略的字段：按保守策略处理
            if policy is None:
                result[field_name] = value
                continue

            # SECRET 字段：任何 context 都替换为 [REDACTED]
            if policy.sensitivity == DataSensitivity.SECRET:
                result[field_name] = "[REDACTED]"
                continue

            # 根据 context 和策略决定处理方式
            if context == "output" and not policy.can_show_in_output:
                continue  # 不包含在输出结果中

            if context == "trace" and not policy.log_in_trace:
                result[field_name] = "[REDACTED]"
                continue

            # 应用脱敏规则
            if (policy.sensitivity in (DataSensitivity.CONFIDENTIAL, DataSensitivity.RESTRICTED)
                    and policy.mask_pattern
                    and isinstance(value, str)):
                mask_fn = MASK_FUNCTIONS.get(policy.mask_pattern)
                result[field_name] = mask_fn(value) if mask_fn else value
            else:
                result[field_name] = value

        return result

    def desensitize_nested(self, data: Any, context: str = "output") -> Any:
        """递归脱敏：处理嵌套的 dict / list 结构。"""
        if isinstance(data, dict):
            return self.desensitize_record(data, context)
        elif isinstance(data, list):
            return [self.desensitize_nested(item, context) for item in data]
        return data

    def desensitize_free_text(self, text: str) -> str:
        """
        Layer 3：对 Agent 生成的自由文本做正则脱敏。
        作为最后一道兜底防线，防止 LLM 在输出中引用了 context 里的敏感信息。
        """
        # 手机号
        text = re.sub(
            r"(?<!\d)1[3-9]\d{9}(?!\d)",
            lambda m: MaskPatterns.phone(m.group()),
            text,
        )
        # 邮箱
        text = re.sub(
            r"[\w.+-]+@[\w-]+\.[a-zA-Z]{2,}",
            lambda m: MaskPatterns.email(m.group()),
            text,
        )
        # 18 位身份证号
        text = re.sub(
            r"(?<!\d)\d{17}[\dXx](?!\d)",
            lambda m: MaskPatterns.id_card(m.group()),
            text,
        )
        # 银行卡号（16-19 位纯数字）
        text = re.sub(
            r"(?<!\d)\d{16,19}(?!\d)",
            lambda m: MaskPatterns.bank_card(m.group()),
            text,
        )
        return text


# ════════════════════════════════════════════════════════════════
# 输出字段白名单
# ════════════════════════════════════════════════════════════════

@dataclass
class OutputFieldPolicy:
    """定义每个业务场景下 Agent 可以在输出中引用的字段。"""
    scenario: str
    allowed_fields: frozenset
    on_demand_fields: frozenset = field(default_factory=frozenset)


OUTPUT_POLICIES: dict[str, OutputFieldPolicy] = {
    "order_status_query": OutputFieldPolicy(
        scenario="用户查询订单状态",
        allowed_fields=frozenset({
            "order_id", "order_status", "estimated_delivery",
            "shipping_carrier", "tracking_number",
        }),
        on_demand_fields=frozenset({"shipping_address"}),  # 用户主动问才展示
    ),
    "refund_query": OutputFieldPolicy(
        scenario="用户查询退款状态",
        allowed_fields=frozenset({
            "order_id", "refund_status", "refund_amount", "refund_date",
        }),
        on_demand_fields=frozenset({"payment_method"}),
    ),
}


# ════════════════════════════════════════════════════════════════
# 工具包装器：自动脱敏
# ════════════════════════════════════════════════════════════════

class DesensitizedToolWrapper:
    """
    工具的脱敏包装器。
    在工具返回值进入 Agent context 之前自动做 Layer 1 脱敏。
    """

    def __init__(self, tool_fn, context: str = "output"):
        self.tool_fn = tool_fn
        self.context = context
        self._desensitizer = DataDesensitizer()

    def __call__(self, **kwargs) -> Any:
        raw = self.tool_fn(**kwargs)
        return self._desensitizer.desensitize_nested(raw, context=self.context)


# ── 示例 ─────────────────────────────────────────────────────────────

if __name__ == "__main__":
    d = DataDesensitizer()

    raw = {
        "order_id": "ORD-12345",
        "user_name": "张三",
        "phone": "13812345678",
        "email": "zhangsan@example.com",
        "cvv": "123",
        "bank_card": "6222021234567890",
        "order_status": "已发货",
    }

    print("=== 原始数据 ===")
    print(json.dumps(raw, ensure_ascii=False, indent=2))

    print("\n=== 输出层（用户可见）===")
    print(json.dumps(d.desensitize_record(raw, "output"), ensure_ascii=False, indent=2))

    print("\n=== 日志层（Trace）===")
    print(json.dumps(d.desensitize_record(raw, "trace"), ensure_ascii=False, indent=2))

    print("\n=== 自由文本脱敏（Layer 3）===")
    text = "您的订单已送达，收件人张三，联系方式 13812345678，邮箱 zhangsan@example.com"
    print("原文：", text)
    print("脱敏：", d.desensitize_free_text(text))
