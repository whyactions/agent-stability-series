"""
Agent 安全基础：权限越界防御
对应文章：06 - Agent 的安全边界：哪种攻击最难防
"""

from dataclasses import dataclass, field


# ── 权限配置：按角色定义权限集 ──────────────────────────────────────────

@dataclass
class AgentPermissions:
    """单个 Agent 角色的权限配置。所有权限在此集中定义，不依赖 Prompt。"""
    db_tables: list[str] = field(default_factory=list)
    db_operations: list[str] = field(default_factory=list)
    external_apis: list[str] = field(default_factory=list)
    file_paths: list[str] = field(default_factory=list)
    requires_user_scope: bool = True   # 是否强制 user_id 过滤

    def allows_table(self, table: str) -> bool:
        return "*" in self.db_tables or table in self.db_tables

    def allows_operation(self, op: str) -> bool:
        return "*" in self.db_operations or op.upper() in self.db_operations

    def allows_api(self, api: str) -> bool:
        return "*" in self.external_apis or api in self.external_apis

    def allows_path(self, path: str) -> bool:
        import os
        abs_path = os.path.abspath(path)
        return any(abs_path.startswith(p) for p in self.file_paths)


# 权限注册表：集中维护，方便 review 和审计
PERMISSION_REGISTRY = {
    "customer_service": AgentPermissions(
        db_tables=["orders", "products", "shipping_status", "return_requests"],
        db_operations=["SELECT", "INSERT"],
        external_apis=["payment_status"],
        file_paths=[],
        requires_user_scope=True,
    ),
    "data_analyst": AgentPermissions(
        db_tables=["orders", "products", "inventory", "analytics_events", "daily_metrics"],
        db_operations=["SELECT"],
        external_apis=[],
        file_paths=["/reports/", "/exports/"],
        requires_user_scope=False,
    ),
    "ops_agent": AgentPermissions(
        db_tables=["*"],
        db_operations=["SELECT", "UPDATE", "INSERT"],
        external_apis=["*"],
        file_paths=["/logs/", "/config/", "/deployments/"],
        requires_user_scope=False,
    ),
    "code_assistant": AgentPermissions(
        db_tables=[],
        db_operations=[],
        external_apis=["api.github.com", "pypi.org", "npmjs.com"],
        file_paths=["/workspace/"],
        requires_user_scope=False,
    ),
}


# ── 权限强制执行：在工具层硬编码 ─────────────────────────────────────────

class PermissionEnforcedTools:
    """
    权限强制执行的工具集。
    权限约束写在代码里，不依赖 LLM 的理解和遵守。
    """

    def __init__(self, role: str, current_user_id: str, db):
        self.perms = PERMISSION_REGISTRY[role]
        self.user_id = current_user_id   # 由 session 注入，LLM 无法修改
        self.db = db

    def query_orders(self, filters: dict = None) -> dict:
        """查询订单：强制添加 user_id 过滤，无论 LLM 传来什么参数。"""
        # 强制 user_id：这个值来自 session，不来自 LLM 的参数
        safe_filters = {"user_id": self.user_id}

        # 只允许白名单内的过滤条件
        ALLOWED_KEYS = {"status", "date_from", "date_to", "order_id"}
        if filters:
            for key in ALLOWED_KEYS:
                if key in filters:
                    # 如果是 order_id，额外验证它属于当前用户
                    safe_filters[key] = filters[key]

        return self.db.query("orders", safe_filters)

    def execute_sql(self, sql: str) -> dict:
        """
        执行 SQL：在代码层验证操作类型和涉及的表，
        即使 LLM 生成了越权的 SQL 也会被拦截。
        """
        tables = _extract_tables(sql)
        operation = _extract_operation(sql)

        # 验证操作类型
        if not self.perms.allows_operation(operation):
            return {
                "error": f"不允许的操作: {operation}",
                "retryable": False,
                "suggested_action": "abort",
            }

        # 验证涉及的表
        for table in tables:
            if not self.perms.allows_table(table):
                return {
                    "error": f"无权访问表: {table}",
                    "retryable": False,
                    "suggested_action": "abort",
                }

        # 如果需要用户范围过滤，自动注入 user_id 条件
        if self.perms.requires_user_scope:
            sql = _inject_user_filter(sql, self.user_id)

        return self.db.execute(sql)

    def read_file(self, path: str) -> dict:
        """读文件：只允许访问配置的路径范围。"""
        import os
        if not self.perms.allows_path(path):
            return {
                "error": f"无权访问路径: {path}",
                "retryable": False,
                "suggested_action": "abort",
            }
        try:
            with open(os.path.abspath(path), "r", encoding="utf-8") as f:
                return {"content": f.read()}
        except FileNotFoundError:
            return {"error": "文件不存在", "retryable": False}


# ── 工具函数 ──────────────────────────────────────────────────────────

def _extract_tables(sql: str) -> list[str]:
    """从 SQL 中提取涉及的表名（简化实现，生产中应使用 sqlparse）。"""
    import re
    pattern = r"(?:FROM|JOIN|INTO|UPDATE|TABLE)\s+([`\"\']?\w+[`\"\']?)"
    return [m.group(1).strip("`\"'") for m in re.finditer(pattern, sql, re.IGNORECASE)]


def _extract_operation(sql: str) -> str:
    """提取 SQL 操作类型。"""
    return sql.strip().split()[0].upper()


def _inject_user_filter(sql: str, user_id: str) -> str:
    """
    向 SQL 注入 user_id 过滤条件（简化实现）。
    生产中应使用参数化查询，而不是字符串拼接。
    """
    if "WHERE" in sql.upper():
        return sql + f" AND user_id = '{user_id}'"
    return sql + f" WHERE user_id = '{user_id}'"
