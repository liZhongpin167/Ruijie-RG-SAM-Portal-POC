"""
Portal 认证 RSA 加密模拟器 — RG-SAM+ 前端登录

模拟浏览器 security.js + admin/login.js 中的加密流程:
    1. 密码翻转: password.split("").reverse().join("")
    2. charCodeAt + 补零 + 两两打包
    3. RSA 加密: c = m^e mod n
    4. 输出 hex 编码密文

前端 JS 参考:
    - http://<TARGET>/eportal/js/security.js
    - http://<TARGET>/eportal/js/admin/login.js
"""

import sys


def hex2dec(s: str) -> int:
    """十六进制字符串转十进制"""
    return int(s, 16)


def rsa_encrypt(message: int, e: int, n: int) -> int:
    """RSA 加密: c = m^e mod n"""
    return pow(message, e, n)


def encrypt_password(password: str, exp: str, mod: str) -> str:
    """
    完整的 Portal 密码加密流程
    
    Args:
        password: 明文密码
        exp: RSA 公钥指数 (hex 字符串, 来自 pageInfo 接口)
        mod: RSA 公钥模数 (hex 字符串, 来自 pageInfo 接口)
        
    Returns:
        加密后的 hex 字符串
    """
    # 1. 密码翻转
    reversed_pwd = password[::-1]
    print(f"[*] 翻转后: {reversed_pwd}")
    
    # 2. charCodeAt → hex → 补0 → 拼接
    hex_encoded = ""
    for ch in reversed_pwd:
        code = ord(ch)
        h = format(code, 'x')
        if len(h) == 1:
            h = "0" + h
        hex_encoded += h
    
    print(f"[*] hex编码: {hex_encoded}")
    
    # 3. 两两打包 (2字符 = 1字节 → 拼接)
    # JS 中: arr = []; for(i=0; i<hex_encoded.length/2; i++) arr[i] = parseInt(hex_encoded.substr(2*i,2), 16)
    # 然后 arr.join("") 成字符串
    
    # 4. 对打包后的数字进行 RSA 加密
    e = hex2dec(exp)
    n = hex2dec(mod)
    
    message = int(hex_encoded, 16)
    encrypted = rsa_encrypt(message, e, n)
    result = format(encrypted, 'x')
    
    print(f"[+] RSA 加密完成")
    print(f"[+] 密文: {result}")
    
    return result


def auto_login_url(username: str, encrypted_pwd: str, target: str) -> str:
    """构造 Portal 认证请求 URL"""
    return (
        f"http://{target}/eportal/InterFace.do?method=login"
        f"&userId={username}"
        f"&password={encrypted_pwd}"
        f"&service=&queryString=&operatorPwd=&operatorUserId=&validcode=&passwordEncrypt=true"
    )


if __name__ == '__main__':
    # 示例用法
    print("=== Portal RSA 加密模拟器 ===")
    print()
    
    # 这些值从 pageInfo 接口获取
    # 实际使用时要替换为真实值
    SAMPLE_EXP = "010001"  # 固定 RSA 公钥指数 (65537)
    SAMPLE_MOD = "..."      # RSA 公钥模数（很长，从 pageInfo 获取）
    
    print(f"公钥指数 e: {SAMPLE_EXP}")
    print(f"公钥模数 n: {SAMPLE_MOD[:32]}... (已截断)")
    print()
    
    test_pwd = "test123"
    print(f"测试密码: {test_pwd}")
    
    result = encrypt_password(test_pwd, SAMPLE_EXP, SAMPLE_MOD)
    print(f"\n登录 URL: {auto_login_url('test', result, '[TARGET]')}")
