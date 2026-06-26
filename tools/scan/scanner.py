"""
RG-SAM+ 基础信息收集扫描器

快速扫描目标 RG-SAM+ 服务器的关键信息：
    - 端口开放情况
    - Portal 页面状态
    - 接口可达性
    - JBoss JNP 服务
"""

import requests
import socket
import sys
from concurrent.futures import ThreadPoolExecutor


# 目标接口/路径
CHECK_PATHS = {
    "Portal 登录页": "/eportal/index.jsp",
    "InterFace.do": "/eportal/InterFace.do",
    "security.js": "/eportal/js/security.js",
    "login.js": "/eportal/js/admin/login.js",
    "自助服务": "/zzfw/module/scgroup/web/login_self.jsf",
}

# 常见端口
CHECK_PORTS = [80, 1099, 8080, 8443]


def check_http(target: str, port: int, path: str) -> tuple[str, int]:
    """检查 HTTP 路径"""
    url = f"http://{target}:{port}{path}"
    try:
        resp = requests.get(url, timeout=5, allow_redirects=False)
        return (path, resp.status_code)
    except:
        return (path, 0)


def scan_target(target: str):
    """对目标执行信息收集"""
    print(f"=== 目标: {target} ===\n")
    
    # 端口扫描
    print("[*] 端口扫描:")
    for port in CHECK_PORTS:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(2)
            result = s.connect_ex((target, port))
            status = "🟢 开放" if result == 0 else "🔴 关闭"
            print(f"    {port}/tcp: {status}")
    
    print()
    
    # HTTP 路径检查 (80端口)
    print(f"[*] HTTP 路径检查 (端口80):")
    with ThreadPoolExecutor(max_workers=5) as executor:
        futures = []
        for name, path in CHECK_PATHS.items():
            futures.append((name, executor.submit(check_http, target, 80, path)))
        
        for name, future in futures:
            path, status = future.result()
            status_str = f"HTTP {status}" if status > 0 else "❌ 不可达"
            print(f"    {name:20s} → {status_str}")


if __name__ == '__main__':
    if len(sys.argv) < 2:
        print("用法: python scanner.py <target_ip>")
        sys.exit(1)
    
    scan_target(sys.argv[1])
