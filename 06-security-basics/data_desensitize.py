"""
Agent 安全基础：数据脱敏
对应文章：06 - Agent 的安全边界：哪种攻击最难防
"""

import re


# ── 脱敏规则定义 ─────────────────────────────────────────────────────

SENSITIVE_PATTERNS = {
    "phone": (
        r"(?<!\d)1[3-9]\d{9}(?!\d)",
        lambda m: m.group()[:3] + "****" + m.group()[-4:],
    ),
    "id_card": (
        r"(?<!\d)\d{17}[\dXx](?!\d)",
        lambda m: m.group()[:3] + "***********" + m.group()[-4:],
    ),
    "bank_card": (
        r"(?<!\d)\d{16,19}(?!\d)",
        lambda m: "**** **** **** " + m.group()[-4:],
    ),
    "email": (
        r"[\w.+-]+@[\w-]+\.[a-zA-Z]{2,}",
        lambda m: m.group().split("@")[0][:2] + "***@" + m.group().split("@")[1],
    ),
}


def desensitize(text: str, fields: list[str] = None) -> str:
    """
    对文本做脱敏处理。
    fields: 需要脱敏的字段类型列表；为 None 时对所有类型脱敏。
    """
    patterns = {
        k: v for k, v in SENSITIVE_PATTERNS.items()
        if fields is None or k in fields
    }
    for field_name, (pattern, replacer) in patterns.items():
        text = re.sub(pattern, replacer, text)
    return text


def desensitize_record(record: dict, context: str = "output") -> dict:
    """
    对一条数据记录按字段策略进行脱敏。
    context: "output"（用户可见输出）/ "trace"（日志记录）

    字段处理规则（与 06E 的 FIELD_SECURITY_POLICIES 配合使用）：
    - output: 移除 RESTRICTED/SECRET 字段，脱敏 CONFIDENTIAL 字段
    - trace:  SECRET 字段替换为 [REDACTED]，其余保留脱敏版本
    """
    from typing import Any

    # 绝对不应出现在任何输出中的字段
    SECRET_FIELDS = {"cvv", "password", "api_key", "db_connection_str", "payment_token"}
    # 不应出现在用户输出中的字段
    RESTRICTED_FIELDS = {"id_card", "full_address", "bank_card"}
    # 需要脱敏后才能出现的字段
    CONFIDENTIAL_FIELDS = {"phone", "email", "shipping_address"}

    result = {}
    for key, value in record.items():
        if key in SECRET_FIELDS:
            if context == "trace":
                result[key] = "[REDACTED]"
            # output 模式下直接丢弃（不进入结果）
            continue
        if key in RESTRICTED_FIELDS:
            if context == "output":
                continue  # 不包含在输出中
            result[key] = "[REDACTED]"
            continue
        if key in CONFIDENTIAL_FIELDS and isinstance(value, str):
            result[key] = desensitize(value)
        else:
            result[key] = value

    return result


# ── 示例 ─────────────────────────────────────────────────────────────

if __name__ == "__main__":
    # 测试自由文本脱敏
    raw_text = "联系人张三，手机 13812345678，邮箱 zhangsan@example.com"
    print("原始：", raw_text)
    print("脱敏：", desensitize(raw_text))

    # 测试记录脱敏
    raw_record = {
        "order_id": "ORD-12345",
        "user_name": "张三",
        "phone": "13812345678",
        "email": "zhangsan@example.com",
        "bank_card": "6222021234567890123",
        "cvv": "123",
    }
    print("\n原始记录：", raw_record)
    print("输出脱敏：", desensitize_record(raw_record, "output"))
    print("日志脱敏：", desensitize_record(raw_record, "trace"))
