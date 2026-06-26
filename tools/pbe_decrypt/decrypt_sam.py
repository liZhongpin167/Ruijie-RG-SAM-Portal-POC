"""
PBEWithMD5AndDES 解密工具 — RG-SAM+ Portal 认证系统

解密 selfUrl 中加密的 name（学号）和 password（密码）。

使用方法:
    python decrypt_sam.py <hex_encoded_string>
    
示例:
    python decrypt_sam.py b6e0a1c43d76c8e362ceb28c4c2636b6

算法参数（全部硬编码，全国通用）:
    - 密钥密码: "12"
    - Salt: \\xc7\\x73\\x21\\x8c\\x7e\\xc8\\xee\\x99
    - 迭代次数: 20
    - 算法: PBEWithMD5AndDES (Java JCE标准)
    - 加密: DES/CBC/PKCS5Padding

注意: 此工具仅用于授权的安全测试。
"""

import hashlib
import binascii
import sys


# ---- PBE 参数（固定硬编码） ----
PBE_PASSWORD = "12"
PBE_SALT = b'\xc7\x73\x21\x8c\x7e\xc8\xee\x99'
PBE_ITERATIONS = 20


def derive_key(password: str, salt: bytes, iterations: int) -> tuple[bytes, bytes]:
    """
    PBKDF1 (PBEWithMD5AndDES 密钥派生):
      D0 = HASH(password || salt)
      D1 = HASH(D0)
      D2 = HASH(D1)
      ...
      Di = HASH(Di-1)  共 iterations 次
    
      取结果的前 16 字节:
        - 前 8 字节 = DES Key
        - 后 8 字节 = DES IV
    """
    data = password.encode('utf-8') + salt
    for _ in range(iterations):
        data = hashlib.md5(data).digest()
    return data[:8], data[8:16]


def des_decrypt_block(block: bytes, key: bytes) -> bytes:
    """简易 DES 单块解密 (仅用于理解原理，实际建议用 pycryptodome)"""
    # 完整实现依赖 pycryptodome
    # python3 -m pip install pycryptodome
    from Crypto.Cipher import DES
    from Crypto.Util.Padding import unpad
    key_bytes, iv = derive_key(PBE_PASSWORD, PBE_SALT, PBE_ITERATIONS)
    cipher = DES.new(key_bytes, DES.MODE_CBC, iv)
    return unpad(cipher.decrypt(block), 8)


def decrypt(hex_data: str) -> str:
    """
    一键解密 PBEWithMD5AndDES 加密的 hex 字符串
    
    Args:
        hex_data: 十六进制编码的密文字符串
        
    Returns:
        解密后的明文字符串
    """
    try:
        from Crypto.Cipher import DES
        from Crypto.Util.Padding import unpad
    except ImportError:
        print("[-] 需要 pycryptodome: pip install pycryptodome")
        sys.exit(1)
    
    try:
        ciphertext = binascii.unhexlify(hex_data)
    except binascii.Error:
        try:
            ciphertext = binascii.a2b_base64(hex_data)
        except:
            print("[-] 无法解码输入，请提供 hex 或 base64 字符串")
            sys.exit(1)
    
    key_bytes, iv = derive_key(PBE_PASSWORD, PBE_SALT, PBE_ITERATIONS)
    cipher = DES.new(key_bytes, DES.MODE_CBC, iv)
    plaintext = unpad(cipher.decrypt(ciphertext), 8)
    return plaintext.decode('utf-8', errors='replace')


if __name__ == '__main__':
    if len(sys.argv) < 2:
        print("用法: python decrypt_sam.py <hex_encoded_string>")
        print("示例: python decrypt_sam.py b6e0a1c43d76c8e362ceb28c4c2636b6")
        sys.exit(1)
    
    encrypted = sys.argv[1]
    try:
        result = decrypt(encrypted)
        print(f"[+] 解密结果: {result}")
    except Exception as e:
        print(f"[-] 解密失败: {e}")
        print("[*] 提示: 确认输入是完整的 hex 密文（有时 selfUrl 中的 password 会被 URL 截断）")
