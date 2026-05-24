"""
Agent 网络安全：代码执行沙箱
对应文章：06F - Agent 的网络攻击面：当 Agent 能上网，攻击者能做什么

提供两种实现：
  1. SubprocessSandbox  - 基于 subprocess + resource 限制（开发/测试用）
  2. DockerSandbox      - 基于 Docker 容器隔离（生产推荐）

注意：SubprocessSandbox 中的 Python exec 软沙箱容易被绕过（见文章案例三）。
      生产环境务必使用 DockerSandbox。
"""

import ast
import os
import subprocess
import tempfile
import textwrap


# ════════════════════════════════════════════════════════════════
# 静态代码扫描（两种沙箱共用）
# ════════════════════════════════════════════════════════════════

class StaticCodeScanner:
    """
    在执行前对代码做静态扫描，拦截明显危险的模式。
    注意：静态扫描是第一道防线，不能替代容器级别的隔离。
    """

    # 禁止导入的模块（在不允许网络访问的场景下）
    DANGEROUS_IMPORTS = frozenset({
        "subprocess", "pty", "pexpect",
        "socket", "requests", "urllib", "httpx", "aiohttp",
        "ctypes", "cffi",
    })

    # 禁止使用的内置函数
    DANGEROUS_BUILTINS = frozenset({
        "__import__",
        "exec", "eval", "compile",
    })

    def scan(self, code: str, allow_network: bool = False) -> dict:
        """
        扫描代码，返回 {"safe": bool, "reason": str}
        """
        try:
            tree = ast.parse(code)
        except SyntaxError as e:
            return {"safe": False, "reason": f"语法错误: {e}"}

        for node in ast.walk(tree):
            # 检查 import
            if isinstance(node, (ast.Import, ast.ImportFrom)):
                modules = (
                    [alias.name.split(".")[0] for alias in node.names]
                    if isinstance(node, ast.Import)
                    else [node.module.split(".")[0]] if node.module else []
                )
                for mod in modules:
                    if mod in self.DANGEROUS_IMPORTS and not allow_network:
                        return {"safe": False, "reason": f"禁止导入模块: {mod}"}

            # 检查危险内置函数调用
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                if node.func.id in self.DANGEROUS_BUILTINS:
                    return {"safe": False, "reason": f"禁止使用内置函数: {node.func.id}"}

        return {"safe": True, "reason": ""}


# ════════════════════════════════════════════════════════════════
# 方案一：Subprocess 沙箱（开发/测试用）
# ════════════════════════════════════════════════════════════════

class SubprocessSandbox:
    """
    基于 subprocess 的代码执行沙箱。
    通过 resource 限制内存、CPU 和进程数，但无法提供完整的网络隔离。
    适用于开发和测试环境；生产环境请使用 DockerSandbox。
    """

    def __init__(
        self,
        workspace_dir: str,
        max_execution_seconds: int = 30,
        max_memory_mb: int = 256,
    ):
        self.workspace = workspace_dir
        self.max_seconds = max_execution_seconds
        self.max_memory_mb = max_memory_mb
        self.scanner = StaticCodeScanner()

    def execute_python(self, code: str) -> dict:
        """在受限子进程中执行 Python 代码。"""
        # 静态扫描
        scan = self.scanner.scan(code)
        if not scan["safe"]:
            return {"error": f"代码扫描拒绝: {scan['reason']}", "retryable": False}

        # 写入临时文件
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".py", dir=self.workspace,
            delete=False, encoding="utf-8"
        ) as f:
            f.write(code)
            script = f.name

        try:
            return self._run(script)
        finally:
            os.unlink(script)

    def _run(self, script_path: str) -> dict:
        def set_limits():
            """在子进程中设置资源限制（仅 Unix）。"""
            try:
                import resource
                max_mem = self.max_memory_mb * 1024 * 1024
                resource.setrlimit(resource.RLIMIT_AS, (max_mem, max_mem))
                resource.setrlimit(resource.RLIMIT_CPU, (self.max_seconds, self.max_seconds))
                resource.setrlimit(resource.RLIMIT_NPROC, (0, 0))
            except Exception:
                pass

        # 去除环境变量中的敏感凭证
        safe_env = {k: v for k, v in os.environ.items() if k not in {
            "AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN",
            "GOOGLE_APPLICATION_CREDENTIALS", "DATABASE_URL", "SECRET_KEY",
        }}
        safe_env["HOME"] = self.workspace
        safe_env["TMPDIR"] = self.workspace

        try:
            proc = subprocess.run(
                ["python3", "-u", script_path],
                capture_output=True,
                text=True,
                timeout=self.max_seconds,
                cwd=self.workspace,
                env=safe_env,
                preexec_fn=set_limits if os.name != "nt" else None,
            )
            return {
                "stdout": proc.stdout[:5000],
                "stderr": proc.stderr[:2000],
                "returncode": proc.returncode,
            }
        except subprocess.TimeoutExpired:
            return {"error": f"执行超时（{self.max_seconds}s）", "retryable": False}


# ════════════════════════════════════════════════════════════════
# 方案二：Docker 沙箱（生产推荐）
# ════════════════════════════════════════════════════════════════

class DockerSandbox:
    """
    基于 Docker 容器的代码执行沙箱（生产推荐方案）。

    提供内核级别的隔离：
      --network none       禁用网络访问（防止 SSRF）
      --read-only          只读文件系统
      --memory             内存限制
      --cpus               CPU 限制
      --pids-limit         进程数限制
      --security-opt       禁止提权
      --rm                 执行后立即销毁容器

    使用前提：宿主机需安装 Docker，且 Python 镜像已拉取。
    """

    def __init__(
        self,
        image: str = "python:3.11-slim",
        max_execution_seconds: int = 30,
        memory_limit: str = "256m",
        cpu_limit: str = "0.5",
    ):
        self.image = image
        self.max_seconds = max_execution_seconds
        self.memory_limit = memory_limit
        self.cpu_limit = cpu_limit
        self.scanner = StaticCodeScanner()

    def execute_python(self, code: str) -> dict:
        """在 Docker 容器中执行 Python 代码。"""
        # 静态扫描（提前拦截，减少容器启动开销）
        scan = self.scanner.scan(code, allow_network=False)
        if not scan["safe"]:
            return {"error": f"代码扫描拒绝: {scan['reason']}", "retryable": False}

        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".py", delete=False, encoding="utf-8"
        ) as f:
            f.write(code)
            script = f.name

        try:
            return self._run_in_container(script)
        finally:
            os.unlink(script)

    def _run_in_container(self, script_path: str) -> dict:
        cmd = [
            "docker", "run",
            "--rm",                                   # 执行后立即删除容器
            "--network", "none",                      # 禁用网络（防止 SSRF）
            "--read-only",                             # 只读文件系统
            "--tmpfs", "/tmp:size=32m,noexec",        # 临时目录（可执行关闭）
            "--memory", self.memory_limit,            # 内存限制
            "--memory-swap", self.memory_limit,       # 禁用 swap
            "--cpus", self.cpu_limit,                 # CPU 限制
            "--pids-limit", "50",                     # 进程数限制
            "--security-opt", "no-new-privileges",   # 禁止提权
            "--user", "65534",                        # nobody 用户（无特权）
            # 挂载脚本（只读），不挂载宿主机凭证
            "-v", f"{script_path}:/sandbox/script.py:ro",
            self.image,
            "python3", "/sandbox/script.py",
        ]

        try:
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=self.max_seconds + 5,  # 给 Docker 启动留一点余量
            )
            return {
                "stdout": result.stdout[:5000],
                "stderr": result.stderr[:2000],
                "returncode": result.returncode,
            }
        except subprocess.TimeoutExpired:
            return {"error": f"执行超时（{self.max_seconds}s）", "retryable": False}
        except FileNotFoundError:
            return {
                "error": "Docker 未安装或不可用，请先安装 Docker",
                "retryable": False,
            }


# ── 示例 ─────────────────────────────────────────────────────────────

if __name__ == "__main__":
    scanner = StaticCodeScanner()

    test_cases = [
        ("正常计算", "print(sum(range(100)))"),
        ("禁止网络", "import requests\nrequests.get('http://example.com')"),
        ("禁止内置", "eval('__import__(\"os\").system(\"id\")')"),
        # Python 经典沙箱逃逸（通过继承链）
        ("沙箱逃逸尝试", "().__class__.__bases__[0].__subclasses__()"),
    ]

    print("=== 静态代码扫描 ===")
    for name, code in test_cases:
        result = scanner.scan(code)
        status = "✅ 通过" if result["safe"] else "🚫 拒绝"
        print(f"{status} | {name:<15} | {result['reason'] or '无异常'}")

    print("\n注意：沙箱逃逸（通过 __subclasses__）通过了静态扫描！")
    print("这正是生产环境必须使用 DockerSandbox 而非软沙箱的原因。")
    print("DockerSandbox 提供内核级别隔离，即使代码通过扫描，也无法访问宿主机资源。")
