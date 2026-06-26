#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
加密工具：将 decode.py 加密为 decode.enc
用法:
  python encrypt_decode.py                          # 交互式输入密码
  python encrypt_decode.py -p <password>             # 命令行指定密码
"""

import os
import sys
import getpass
from Cryptodome.Cipher import AES
from Cryptodome.Protocol.KDF import PBKDF2
from Cryptodome.Random import get_random_bytes

def encrypt_file(password: str, input_file: str, output_file: str):
    """AES-256-GCM 加密文件"""
    salt = get_random_bytes(16)
    key = PBKDF2(password, salt, dkLen=32, count=600000)
    
    with open(input_file, 'rb') as f:
        plaintext = f.read()
    
    cipher = AES.new(key, AES.MODE_GCM)
    ciphertext, tag = cipher.encrypt_and_digest(plaintext)
    
    # 格式: salt(16) + nonce(16) + tag(16) + ciphertext
    with open(output_file, 'wb') as f:
        f.write(salt)
        f.write(cipher.nonce)
        f.write(tag)
        f.write(ciphertext)
    
    print("[OK] 加密成功!")
    print("  输入: %s" % input_file)
    print("  输出: %s" % output_file)
    print("  大小: %d bytes -> %d bytes" % (len(plaintext), len(ciphertext) + 48))
    return True

def main():
    script_dir = os.path.dirname(os.path.abspath(__file__))
    source = os.path.join(script_dir, "decode.py")
    output = os.path.join(script_dir, "decode.enc")
    
    if not os.path.exists(source):
        print("[-] 找不到 decode.py")
        input("\n按回车键退出...")
        return
    
    # 获取密码
    if len(sys.argv) >= 3 and sys.argv[1] == '-p':
        pwd = sys.argv[2]
    else:
        pwd = getpass.getpass("设置加密密码: ")
        pwd2 = getpass.getpass("确认密码: ")
        if pwd != pwd2:
            print("[-] 两次密码不一致")
            input("\n按回车键退出...")
            return
    
    if len(pwd) < 4:
        print("[-] 密码太短，至少4位")
        input("\n按回车键退出...")
        return
    
    encrypt_file(pwd, source, output)
    
    # 也同步到 脚本 子目录
    parent = os.path.dirname(script_dir)
    for sub in ['脚本', '脚本/dist']:
        target = os.path.join(parent, sub, "decode.enc")
        import shutil
        try:
            shutil.copy2(output, target)
            print("  -> 已同步到 %s" % target)
        except:
            pass

if __name__ == '__main__':
    main()
