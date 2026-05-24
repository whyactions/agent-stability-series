"""
Agent 网络安全：SSRF 防护 + DNS 重绑定防御
对应文章：06F - Agent 的网络攻击面：当 Agent 能上网，攻击者能做什么
"""

import re
import socket
import ipaddress
from typing import Optional
from urllib.parse import urlparse, urljoin


# ════════════════════════════════════════════════════════════════
# SSRF 防护器
# ════════════════════════════════════════════════════════════════

class SSRFProtector:
    """
    SSRF（服务端请求伪造）防护器。
    在 Agent 发起任何网络请求前，验证目标 URL 是否安全。
    """

    # 禁止访问的 IP 范围（RFC 1918 私有地址 + 特殊用途地址）
    BLOCKED_IP_RANGES = [
        ipaddress.ip_network("10.0.0.0/8"),        # 内网 A 类
        ipaddress.ip_network("172.16.0.0/12"),      # 内网 B 类
        ipaddress.ip_network("192.168.0.0/16"),     # 内网 C 类
        ipaddress.ip_network("127.0.0.0/8"),        # 回环地址（localhost）
        ipaddress.ip_network("169.254.0.0/16"),     # 链路本地（AWS/GCP 元数据服务）
        ipaddress.ip_network("0.0.0.0/8"),          # 无效地址
        ipaddress.ip_network("::1/128"),             # IPv6 回环
        ipaddress.ip_network("fc00::/7"),            # IPv6 私有
    ]

    # 禁止访问的主机名 pattern
    BLOCKED_HOST_PATTERNS = [
        r"^localhost$",
        r"^169\.254\.169\.254$",              # AWS 元数据 IP
        r"metadata\.google\.internal$",        # GCP 元数据域名
        r"\.internal$",                        # 内部域名后缀
        r"\.local$",                           # mDNS 本地域名
        r"\.corp$",
        r"\.intra$",
    ]

    # 仅允许 http/https
    ALLOWED_SCHEMES = frozenset({"http", "https"})

    def __init__(self, domain_allowlist: Optional[frozenset] = None):
        """
        domain_allowlist: 允许访问的域名集合。
        设置后只允许访问白名单内的域名（比黑名单更安全）。
        """
        self.domain_allowlist = domain_allowlist

    def validate_url(self, url: str) -> tuple[bool, str]:
        """
        验证 URL 是否安全。
        返回 (is_safe, reason)
        """
        # 1. 解析 URL
        try:
            parsed = urlparse(url)
        except Exception as e:
            return False, f"URL 解析失败: {e}"

        # 2. 检查协议
        if parsed.scheme.lower() not in self.ALLOWED_SCHEMES:
            return False, f"不允许的协议: {parsed.scheme}"

        host = parsed.hostname or ""
        if not host:
            return False, "URL 缺少主机名"

        # 3. 主机名黑名单检查
        for pattern in self.BLOCKED_HOST_PATTERNS:
            if re.search(pattern, host, re.IGNORECASE):
                return False, f"禁止访问的主机: {host}"

        # 4. DNS 解析 + IP 范围检查
        try:
            ip_addresses = self._resolve_host(host)
        except socket.gaierror as e:
            return False, f"DNS 解析失败: {e}"

        for ip_str in ip_addresses:
            try:
                ip_obj = ipaddress.ip_address(ip_str)
                for blocked in self.BLOCKED_IP_RANGES:
                    if ip_obj in blocked:
                        return False, (
                            f"主机 {host} 解析到的 IP {ip_str} "
                            f"在禁止访问的范围内: {blocked}"
                        )
            except ValueError:
                continue

        # 5. 域名白名单检查（如果启用）
        if self.domain_allowlist is not None:
            parts = host.split(".")
            # 检查主机名及其各级父域名是否在白名单中
            if not any(
                ".".join(parts[i:]) in self.domain_allowlist
                for i in range(len(parts))
            ):
                return False, f"域名 {host} 不在允许访问的白名单中"

        return True, "ok"

    def _resolve_host(self, host: str) -> list[str]:
        """将主机名解析为 IP 地址列表。"""
        results = socket.getaddrinfo(host, None)
        return list({r[4][0] for r in results})

    def safe_get(
        self,
        url: str,
        timeout: int = 10,
        max_response_bytes: int = 1024 * 1024,  # 1MB
    ) -> dict:
        """
        发起安全的 GET 请求：
        - URL 验证
        - 响应大小限制
        - 超时控制
        - 手动处理重定向（对每次重定向目标重新验证）
        """
        import requests

        is_safe, reason = self.validate_url(url)
        if not is_safe:
            return {
                "error": f"安全检查拒绝访问: {reason}",
                "retryable": False,
            }

        try:
            resp = requests.get(
                url,
                timeout=timeout,
                allow_redirects=False,  # 禁止自动重定向，手动验证重定向目标
                stream=True,
            )

            # 手动处理重定向
            if resp.is_redirect:
                redirect_url = resp.headers.get("Location", "")
                if redirect_url.startswith("/"):
                    redirect_url = urljoin(url, redirect_url)
                is_safe, reason = self.validate_url(redirect_url)
                if not is_safe:
                    return {"error": f"重定向目标不安全: {reason}", "retryable": False}
                return self.safe_get(redirect_url, timeout, max_response_bytes)

            # 限制响应大小
            content = b""
            for chunk in resp.iter_content(chunk_size=8192):
                content += chunk
                if len(content) > max_response_bytes:
                    return {
                        "error": f"响应超过大小限制 ({max_response_bytes} bytes)",
                        "retryable": False,
                    }

            return {
                "status_code": resp.status_code,
                "content_type": resp.headers.get("content-type", ""),
                "content": content.decode("utf-8", errors="replace")[:10000],
            }

        except Exception as e:
            return {"error": str(e), "retryable": False}


# ════════════════════════════════════════════════════════════════
# DNS 重绑定防御
# ════════════════════════════════════════════════════════════════

class DNSRebindingProtector:
    """
    DNS 重绑定防御：
    在验证和请求之间「锁定」IP，防止 DNS 在两次之间切换。

    攻击原理：
      1. 攻击者控制域名，DNS TTL 设置极短（1-2秒）
      2. 验证时解析到合法公网 IP → 通过
      3. 实际请求时 DNS 已切换到内网 IP → 绕过防护

    防御：验证和请求都使用同一个 IP（不再经过 DNS 解析）
    """

    def __init__(self, ssrf_protector: SSRFProtector):
        self.ssrf = ssrf_protector

    def safe_get_with_ip_lock(self, url: str, timeout: int = 10) -> dict:
        """
        先验证 → 解析 IP → 用 IP 直接请求（绕过 DNS，防止重绑定）
        """
        import requests

        parsed = urlparse(url)
        host = parsed.hostname

        # 步骤 1：验证 URL
        is_safe, reason = self.ssrf.validate_url(url)
        if not is_safe:
            return {"error": f"URL 验证失败: {reason}", "retryable": False}

        # 步骤 2：解析 IP
        try:
            ips = self.ssrf._resolve_host(host)
            if not ips:
                return {"error": "DNS 解析返回空结果", "retryable": False}
            resolved_ip = ips[0]
        except socket.gaierror as e:
            return {"error": f"DNS 解析失败: {e}", "retryable": False}

        # 步骤 3：再次验证解析到的 IP（防止在验证和解析之间切换）
        ip_url = url.replace(host, resolved_ip, 1)
        is_safe, reason = self.ssrf.validate_url(ip_url)
        if not is_safe:
            return {
                "error": f"解析后 IP 验证失败（可能的 DNS 重绑定攻击）: {reason}",
                "retryable": False,
            }

        # 步骤 4：用 IP 直接请求，Host header 保留原始域名（TLS SNI 需要）
        try:
            resp = requests.get(
                ip_url,
                headers={"Host": host},
                timeout=timeout,
                allow_redirects=False,
                verify=True,  # 仍然验证 SSL 证书
            )
            return {
                "status_code": resp.status_code,
                "content": resp.text[:10000],
            }
        except Exception as e:
            return {"error": str(e), "retryable": False}


# ════════════════════════════════════════════════════════════════
# 域名白名单（按用途分类）
# ════════════════════════════════════════════════════════════════

class NetworkAllowlist:
    """
    Agent 网络访问白名单。
    「只允许访问 X」比「禁止除 X 之外的所有东西」更安全、更易维护。
    """

    ALLOWLIST_BY_CATEGORY = {
        "search":        frozenset({"google.com", "bing.com", "duckduckgo.com"}),
        "documentation": frozenset({"docs.python.org", "developer.mozilla.org",
                                    "docs.aws.amazon.com"}),
        "llm_apis":      frozenset({"api.openai.com", "api.anthropic.com"}),
        "packages":      frozenset({"pypi.org", "npmjs.com"}),
    }

    def __init__(self, allowed_categories: list[str]):
        self._allowed: frozenset = frozenset().union(
            *[self.ALLOWLIST_BY_CATEGORY.get(cat, frozenset()) for cat in allowed_categories]
        )

    def is_allowed(self, url: str) -> bool:
        host = urlparse(url).hostname or ""
        parts = host.split(".")
        return any(
            ".".join(parts[i:]) in self._allowed
            for i in range(len(parts))
        )

    def make_ssrf_protector(self) -> SSRFProtector:
        """基于当前白名单创建 SSRFProtector 实例。"""
        return SSRFProtector(domain_allowlist=self._allowed)


# ── 示例 ─────────────────────────────────────────────────────────────

if __name__ == "__main__":
    protector = SSRFProtector()

    test_urls = [
        "https://www.google.com",           # 合法公网
        "http://169.254.169.254/metadata",  # AWS 元数据服务
        "http://10.0.1.50:8080/api",        # 内网地址
        "http://localhost:3000",            # 本地回环
        "file:///etc/passwd",              # 非 http 协议
    ]

    print("=== SSRF 防护测试 ===")
    for url in test_urls:
        safe, reason = protector.validate_url(url)
        status = "✅ 允许" if safe else "🚫 拒绝"
        print(f"{status} | {url:<45} | {reason}")
