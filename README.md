# Agent Stability Series — 安全专题代码库

> **微信公众号「whyactions」配套代码仓库**
> 对应系列文章：Agent 安全深度专题（06 ~ 06G）

---

## 系列文章与代码对应关系

| 文章 | 主题 | 代码目录 |
|------|------|----------|
| [06 · 安全边界：三大威胁](#06---安全边界三大威胁) | Prompt Injection / 权限越界 / 数据泄露基础 | [`06-security-basics/`](./06-security-basics/) |
| [06B · 多 Agent 信任链与供应链](#06b---多-agent-信任链与供应链) | 横向传播 / RAG 污染 / 红队测试框架 | [`06b-multi-agent-trust/`](./06b-multi-agent-trust/) |
| [06C · Prompt Injection 完全指南](#06c---prompt-injection-完全指南) | 五大变体 + 分层防御 Pipeline | [`06c-prompt-injection/`](./06c-prompt-injection/) |
| [06D · 权限系统设计](#06d---权限系统设计) | 权限矩阵 / 动态权限 / 审计分析 | [`06d-permission-system/`](./06d-permission-system/) |
| [06E · 数据安全与隐私合规](#06e---数据安全与隐私合规) | 数据分级 / 三层脱敏 / 等保 + GDPR | [`06e-data-security/`](./06e-data-security/) |
| [06F · 网络攻击面](#06f---网络攻击面) | SSRF 防护 / DNS 重绑定 / 代码沙箱 | [`06f-network-security/`](./06f-network-security/) |
| [06G · 安全事件响应](#06g---安全事件响应) | 实时检测 / 取证分析 / Postmortem 模板 | [`06g-incident-response/`](./06g-incident-response/) |

---

## 各模块说明

### 06 - 安全边界：三大威胁

📁 [`06-security-basics/`](./06-security-basics/)

| 文件 | 内容 |
|------|------|
| [`prompt_injection.py`](./06-security-basics/prompt_injection.py) | 注入 pattern 检测、XML 标签隔离、输出验证 |
| [`permission_control.py`](./06-security-basics/permission_control.py) | 按角色的权限配置、代码层强制执行工具集 |
| [`data_desensitize.py`](./06-security-basics/data_desensitize.py) | 正则脱敏、字段级记录脱敏 |

---

### 06B - 多 Agent 信任链与供应链

📁 [`06b-multi-agent-trust/`](./06b-multi-agent-trust/)

| 文件 | 内容 |
|------|------|
| [`agent_message.py`](./06b-multi-agent-trust/agent_message.py) | Agent 间 HMAC 签名消息、SecureSubAgent 基类（任务类型白名单） |
| [`red_team.py`](./06b-multi-agent-trust/red_team.py) | 四大类标准测试用例、批量运行器、CI 集成辅助函数 |

**快速开始**：
```python
from red_team import AgentRedTeam, run_and_assert

# 在 pytest 中集成
def test_agent_security():
    run_and_assert(your_agent.run)
```

---

### 06C - Prompt Injection 完全指南

📁 [`06c-prompt-injection/`](./06c-prompt-injection/)

| 文件 | 内容 |
|------|------|
| [`security_pipeline.py`](./06c-prompt-injection/security_pipeline.py) | 五层安全 Pipeline（检测→隔离→工具层→输出验证→审计）、Unicode 标准化、多轮累积风险评分 |

核心类：
- `AgentSecurityPipeline` — 五层防御的统一入口，直接包装在 Agent 调用外层
- `SessionRiskTracker` — 跨轮次风险追踪，防御多轮渐进型攻击
- `ExternalContentProcessor` — 外部内容 XML 标签隔离（RAG / 文档 / 邮件）

**快速开始**：
```python
from security_pipeline import AgentSecurityPipeline

pipeline = AgentSecurityPipeline(your_agent_fn)
result = pipeline.run(user_input, external_data={"content": doc_text, "source": "email"})

if result["blocked"]:
    print("请求被安全检查拦截：", result["security_notes"])
else:
    print("Agent 回复：", result["output"])
```

---

### 06D - 权限系统设计

📁 [`06d-permission-system/`](./06d-permission-system/)

| 文件 | 内容 |
|------|------|
| [`permission_registry.py`](./06d-permission-system/permission_registry.py) | 权限注册表（`PERMISSION_REGISTRY`）、工具层强制执行、动态权限 Context Manager、`PermissionVault`（时效令牌）、权限矩阵 Markdown 渲染 |

核心用法：

```python
from permission_registry import (
    AgentRole, PermissionEnforcedTools,
    DynamicPermissionContext, PermissionVault
)

# 初始化权限工具集（user_id 由 session 注入，LLM 无法修改）
tools = PermissionEnforcedTools(AgentRole.CUSTOMER_SERVICE, current_user_id)

# 临时权限提升（自动释放）
with DynamicPermissionContext.elevated(
    extra_permissions={"can_access_payment": True},
    reason="处理退款申请",
    approved_by="refund_workflow_v2",
):
    result = tools.query_orders()
# 离开 with 块后权限自动恢复
```

---

### 06E - 数据安全与隐私合规

📁 [`06e-data-security/`](./06e-data-security/)

| 文件 | 内容 |
|------|------|
| [`desensitizer.py`](./06e-data-security/desensitizer.py) | 字段敏感等级（`DataSensitivity`）、`FIELD_SECURITY_POLICIES` 注册表、三层脱敏引擎（`DataDesensitizer`）、自由文本正则脱敏、输出字段白名单 |
| [`compliance.py`](./06e-data-security/compliance.py) | GDPR 合规管理器（数据最小化检查、被遗忘权处理）、等保 2.0 合规检查器（access control / audit / integrity） |

**三层脱敏对应关系**：

```
Layer 1：工具返回值 → Agent context（防止 LLM 看到敏感数据）
    desensitizer.desensitize_nested(tool_output, context="output")

Layer 2：写入 Trace 日志前（防止日志泄露）
    desensitizer.desensitize_nested(tool_output, context="trace")

Layer 3：Agent 自由文本输出（最后兜底）
    desensitizer.desensitize_free_text(agent_response)
```

---

### 06F - 网络攻击面

📁 [`06f-network-security/`](./06f-network-security/)

| 文件 | 内容 |
|------|------|
| [`ssrf_protector.py`](./06f-network-security/ssrf_protector.py) | SSRF 防护（IP 黑名单 + 域名黑名单 + DNS 解析验证）、DNS 重绑定防御（IP 锁定）、域名白名单 |
| [`sandbox.py`](./06f-network-security/sandbox.py) | 静态代码扫描、`SubprocessSandbox`（开发/测试）、`DockerSandbox`（生产推荐） |

**SSRF 防护快速开始**：
```python
from ssrf_protector import NetworkAllowlist

# 只允许访问搜索和文档站点
allowlist = NetworkAllowlist(allowed_categories=["search", "documentation"])
protector = allowlist.make_ssrf_protector()

safe, reason = protector.validate_url("http://169.254.169.254/latest/meta-data/")
# → False, "主机 169.254.169.254 在禁止访问的范围内"
```

**代码沙箱快速开始**：
```python
from sandbox import DockerSandbox

sandbox = DockerSandbox()  # 需要 Docker 环境
result = sandbox.execute_python("print(sum(range(100)))")
print(result["stdout"])  # "4950"
```

---

### 06G - 安全事件响应

📁 [`06g-incident-response/`](./06g-incident-response/)

| 文件 | 内容 |
|------|------|
| [`anomaly_and_forensics.py`](./06g-incident-response/anomaly_and_forensics.py) | 实时异常检测（`SecurityAnomalyDetector`）、取证分析器（`ForensicAnalyzer`）、止损指南 |
| [`postmortem_template.md`](./06g-incident-response/postmortem_template.md) | 事件复盘报告 Markdown 模板（含时间线、五个为什么、行动项） |

**告警集成快速开始**：
```python
from anomaly_and_forensics import SecurityAnomalyDetector

detector = SecurityAnomalyDetector()

# 在 Agent 执行路径中埋点
alert = detector.on_injection_attempt(trace_id, user_id, pattern)
if alert:
    send_pagerduty_alert(alert)

alert = detector.on_task_complete(trace_id, status, tokens)
if alert and alert.severity == "critical":
    send_immediate_notification(alert)
```

---

## 快速入门

```bash
# 克隆仓库
git clone git@github.com:whyactions/agent-stability-series.git
cd agent-stability-series

# 安装依赖（代码主要使用标准库，可选依赖）
pip install requests  # 06F 的网络功能

# 运行某个模块的示例
python 06c-prompt-injection/security_pipeline.py
python 06d-permission-system/permission_registry.py
python 06f-network-security/ssrf_protector.py
python 06g-incident-response/anomaly_and_forensics.py
```

---

## 设计原则

本系列代码遵循的核心设计原则：

1. **权限在代码层，不在 Prompt 层** — LLM 的行为是概率性的，代码执行是确定性的
2. **纵深防御** — 每一层独立成立，不假设上一层不失败
3. **最小权限** — 按角色配置权限，定期 review，只保留实际用到的权限
4. **可审计** — 完整的 Trace 记录，支持事后还原攻击路径
5. **主动检测** — 比用户投诉早发现问题，靠告警而不是靠感知

---

## License

MIT License

---

*关注公众号「whyactions」获取系列文章更新。*
