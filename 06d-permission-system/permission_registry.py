"""
Agent 权限系统：权限矩阵 + 代码层强制执行
对应文章：06D - Agent 权限系统设计：让越权在代码层变成不可能
"""

import uuid
import time
import threading
from contextlib import contextmanager
from dataclasses import dataclass, field
from enum import Enum
from typing import Optional


# ════════════════════════════════════════════════════════════════
# 权限配置：集中定义，方便 review 和审计
# ════════════════════════════════════════════════════════════════

class AgentRole(Enum):
    CUSTOMER_SERVICE = "customer_service"
    DATA_ANALYST     = "data_analyst"
    OPS_ENGINEER     = "ops_engineer"
    CODE_ASSISTANT   = "code_assistant"


@dataclass
class PermissionSet:
    """单个 Agent 角色的完整权限配置。"""
    role: AgentRole
    # 数据库权限
    db_allowed_tables: frozenset = field(default_factory=frozenset)
    db_allowed_operations: frozenset = field(default_factory=frozenset)
    # 文件系统权限
    file_allowed_prefixes: list = field(default_factory=list)
    file_allowed_extensions: frozenset = field(default_factory=frozenset)
    file_write_allowed: bool = False
    # 外部 API 权限
    external_api_allowed_hosts: frozenset = field(default_factory=frozenset)
    # 是否强制限定在当前用户的数据范围
    requires_user_scope: bool = True


# ── 权限注册表（唯一真相来源）─────────────────────────────────────────

PERMISSION_REGISTRY: dict[AgentRole, PermissionSet] = {

    AgentRole.CUSTOMER_SERVICE: PermissionSet(
        role=AgentRole.CUSTOMER_SERVICE,
        db_allowed_tables=frozenset({
            "orders", "order_items", "products",
            "shipping_status", "return_requests",
        }),
        db_allowed_operations=frozenset({"SELECT", "INSERT"}),
        file_allowed_prefixes=[],
        file_write_allowed=False,
        external_api_allowed_hosts=frozenset({
            "payment-gateway.internal",
            "shipping-tracker.internal",
        }),
        requires_user_scope=True,
    ),

    AgentRole.DATA_ANALYST: PermissionSet(
        role=AgentRole.DATA_ANALYST,
        db_allowed_tables=frozenset({
            "orders", "order_items", "products",
            "inventory", "analytics_events", "daily_metrics",
        }),
        db_allowed_operations=frozenset({"SELECT"}),
        file_allowed_prefixes=["/reports/", "/exports/"],
        file_allowed_extensions=frozenset({".csv", ".xlsx", ".json"}),
        file_write_allowed=True,
        external_api_allowed_hosts=frozenset(),
        requires_user_scope=False,
    ),

    AgentRole.OPS_ENGINEER: PermissionSet(
        role=AgentRole.OPS_ENGINEER,
        db_allowed_tables=frozenset({"*"}),
        db_allowed_operations=frozenset({"SELECT", "UPDATE", "INSERT"}),
        file_allowed_prefixes=["/logs/", "/config/", "/deployments/"],
        file_allowed_extensions=frozenset({".log", ".yaml", ".json", ".conf"}),
        file_write_allowed=True,
        external_api_allowed_hosts=frozenset({"*"}),
        requires_user_scope=False,
    ),

    AgentRole.CODE_ASSISTANT: PermissionSet(
        role=AgentRole.CODE_ASSISTANT,
        db_allowed_tables=frozenset(),
        db_allowed_operations=frozenset(),
        file_allowed_prefixes=["/workspace/"],
        file_allowed_extensions=frozenset({
            ".py", ".js", ".ts", ".go", ".java",
            ".json", ".yaml", ".toml", ".md", ".txt",
        }),
        file_write_allowed=True,
        external_api_allowed_hosts=frozenset({
            "api.github.com", "pypi.org", "npmjs.com",
        }),
        requires_user_scope=False,
    ),
}


# ════════════════════════════════════════════════════════════════
# 工具层权限强制执行
# ════════════════════════════════════════════════════════════════

class PermissionError(Exception):
    """权限检查失败时抛出。"""
    pass


class PermissionEnforcedTools:
    """
    权限强制执行的工具集。
    所有权限约束写在代码里，不依赖 LLM 的理解。
    """

    def __init__(self, role: AgentRole, current_user_id: str):
        self.perms = PERMISSION_REGISTRY[role]
        self.user_id = current_user_id   # 由 session 注入，LLM 无法修改

    def _check_db_permission(self, tables: set, operation: str):
        """数据库操作权限检查。"""
        if not self.perms.db_allowed_operations or \
           (operation.upper() not in self.perms.db_allowed_operations and
            "*" not in self.perms.db_allowed_operations):
            raise PermissionError(f"不允许的操作类型: {operation}")

        if "*" not in self.perms.db_allowed_tables:
            unauthorized = tables - self.perms.db_allowed_tables
            if unauthorized:
                raise PermissionError(f"无权访问以下表: {unauthorized}")

    def query_orders(self, filters: dict = None) -> dict:
        """查询订单：强制 user_id 过滤。"""
        self._check_db_permission({"orders"}, "SELECT")

        # 强制：user_id 来自 session，不接受 LLM 传入
        safe_filters = {"user_id": self.user_id}
        ALLOWED_FILTER_KEYS = {"status", "date_from", "date_to", "order_id"}
        if filters:
            for key in ALLOWED_FILTER_KEYS:
                if key in filters:
                    safe_filters[key] = filters[key]

        # 如果 LLM 传了 order_id，验证它属于当前用户（通过双重 WHERE 条件）
        return {"query": "SELECT * FROM orders WHERE user_id = ? AND ...", "filters": safe_filters}

    def read_file(self, path: str) -> str:
        """读文件：路径白名单检查。"""
        import os
        abs_path = os.path.abspath(path)

        # 路径前缀检查
        if not any(abs_path.startswith(p) for p in self.perms.file_allowed_prefixes):
            raise PermissionError(f"无权访问路径: {path}（允许范围: {self.perms.file_allowed_prefixes}）")

        # 文件扩展名检查
        ext = os.path.splitext(path)[1].lower()
        if self.perms.file_allowed_extensions and ext not in self.perms.file_allowed_extensions:
            raise PermissionError(f"不允许访问的文件类型: {ext}")

        with open(abs_path, "r", encoding="utf-8") as f:
            return f.read()


# ════════════════════════════════════════════════════════════════
# 动态权限：临时提升，自动释放
# ════════════════════════════════════════════════════════════════

class DynamicPermissionContext:
    """线程本地的动态权限上下文。"""
    _local = threading.local()

    @classmethod
    def current(cls) -> dict:
        return getattr(cls._local, "context", {})

    @classmethod
    @contextmanager
    def elevated(cls, extra_permissions: dict, reason: str, approved_by: str):
        """
        临时权限提升。使用 context manager 确保权限在作用域结束后一定被释放。
        即使发生异常，权限也会回滚。
        """
        # 审计日志（生产中应写入结构化日志系统）
        print(f"[AUDIT] permission_elevation_start | reason={reason} | by={approved_by}")

        old_context = getattr(cls._local, "context", {})
        cls._local.context = {**old_context, **extra_permissions}
        try:
            yield
        finally:
            cls._local.context = old_context
            print(f"[AUDIT] permission_elevation_end | reason={reason}")


class TimeboxedPermission:
    """有时效和使用次数限制的权限令牌。"""

    def __init__(
        self,
        permission: str,
        valid_seconds: int,
        granted_by: str,
        max_uses: int = 1,
    ):
        self.permission = permission
        self.expires_at = time.time() + valid_seconds
        self.granted_by = granted_by
        self.max_uses = max_uses
        self.used_count = 0

    def is_valid(self) -> bool:
        return time.time() < self.expires_at and self.used_count < self.max_uses

    def consume(self) -> bool:
        if not self.is_valid():
            return False
        self.used_count += 1
        return True


class PermissionVault:
    """权限令牌保险库：存储人工审批后的临时授权令牌。"""

    def __init__(self):
        self._granted: dict[str, TimeboxedPermission] = {}

    def grant(
        self,
        agent_id: str,
        permission: str,
        valid_seconds: int,
        granted_by: str,
        max_uses: int = 1,
    ) -> str:
        """颁发权限令牌，返回 token。"""
        token = f"{agent_id}:{permission}:{uuid.uuid4().hex}"
        self._granted[token] = TimeboxedPermission(
            permission=permission,
            valid_seconds=valid_seconds,
            granted_by=granted_by,
            max_uses=max_uses,
        )
        return token

    def consume(self, token: str, required_permission: str) -> bool:
        """消费令牌。令牌使用后立即消耗一次，达到 max_uses 后失效。"""
        perm = self._granted.get(token)
        if not perm or perm.permission != required_permission:
            return False
        return perm.consume()


# ════════════════════════════════════════════════════════════════
# 权限使用情况审计分析
# ════════════════════════════════════════════════════════════════

def analyze_permission_waste(
    traces: list[dict],
    role: AgentRole,
) -> dict:
    """
    分析权限使用情况：找出配置了但从未使用的权限。
    traces: 从 Trace 日志加载的记录列表
    """
    perms = PERMISSION_REGISTRY[role]
    used_tables: set = set()
    used_apis: set = set()

    for trace in traces:
        for step in trace.get("steps", []):
            if step.get("step_type") != "tool_call":
                continue
            params = step.get("input", {})
            if "table" in params:
                used_tables.add(params["table"])
            if "endpoint" in params:
                used_apis.add(params["endpoint"])

    unused_tables = perms.db_allowed_tables - used_tables
    unused_apis = perms.external_api_allowed_hosts - used_apis

    recommendations = []
    if unused_tables and "*" not in unused_tables:
        recommendations.append({
            "action": "remove_table_permission",
            "tables": list(unused_tables),
            "suggestion": f"过去记录中从未使用，建议移除这些表的权限: {unused_tables}",
        })

    return {
        "role": role.value,
        "unused_tables": list(unused_tables),
        "unused_apis": list(unused_apis),
        "recommendations": recommendations,
    }


# ── 权限矩阵可视化（输出 Markdown 表格）──────────────────────────────

def render_permission_matrix() -> str:
    """将权限注册表渲染为 Markdown 表格，用于文档和 review。"""
    headers = ["角色", "DB 表", "DB 操作", "文件路径", "写入", "外部 API", "用户范围"]
    rows = []

    for role, perms in PERMISSION_REGISTRY.items():
        tables = ", ".join(sorted(perms.db_allowed_tables)) or "—"
        ops = ", ".join(sorted(perms.db_allowed_operations)) or "—"
        paths = ", ".join(perms.file_allowed_prefixes) or "—"
        write = "✅" if perms.file_write_allowed else "❌"
        apis = ", ".join(sorted(perms.external_api_allowed_hosts)) or "—"
        scope = "用户隔离" if perms.requires_user_scope else "全局"
        rows.append([role.value, tables, ops, paths, write, apis, scope])

    header = "| " + " | ".join(headers) + " |"
    sep = "| " + " | ".join(["---"] * len(headers)) + " |"
    data = "\n".join("| " + " | ".join(str(c) for c in row) + " |" for row in rows)
    return f"{header}\n{sep}\n{data}"


if __name__ == "__main__":
    print("=== 权限矩阵 ===")
    print(render_permission_matrix())

    print("\n=== 动态权限示例 ===")
    vault = PermissionVault()
    token = vault.grant(
        agent_id="agent-01",
        permission="access_payment_details",
        valid_seconds=300,
        granted_by="refund_workflow",
    )
    print(f"颁发令牌: {token[:30]}...")
    print(f"第一次消费: {vault.consume(token, 'access_payment_details')}")
    print(f"第二次消费（应失败）: {vault.consume(token, 'access_payment_details')}")
