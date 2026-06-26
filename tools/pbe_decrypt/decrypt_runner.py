#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
decode 解密运行器 v2
从 decode.enc 解密并在内存中执行
仅依赖: pycryptodome (pip install pycryptodome)
"""

import os
import sys
import getpass
import base64

def main():
    # 确定 decode.enc 路径（和本脚本在同一目录）
    script_dir = os.path.dirname(os.path.abspath(__file__))
    enc_file = os.path.join(script_dir, "decode.enc")
    
    if not os.path.exists(enc_file):
        print("[-] 找不到 decode.enc")
        print("[-] 请先运行 encrypt_decode.py 生成加密文件")
        pause()
        return
    
    # 获取密码
    if len(sys.argv) >= 3 and sys.argv[1] == '-p':
        pwd = sys.argv[2]
    else:
        pwd = getpass.getpass("输入解密密码: ")
    
    # 读取加密文件
    with open(enc_file, 'rb') as f:
        data = f.read()
    
    # 解析: salt(16) + nonce(16) + tag(16) + ciphertext
    salt = data[:16]
    nonce = data[16:32]
    tag = data[32:48]
    ciphertext = data[48:]
    
    # PBKDF2 派生密钥
    try:
        from Cryptodome.Cipher import AES
        from Cryptodome.Protocol.KDF import PBKDF2
    except ImportError:
        print("[-] 缺少 pycryptodome，请运行: pip install pycryptodome")
        pause()
        return
    
    key = PBKDF2(pwd, salt, dkLen=32, count=600000)
    
    # AES-GCM 解密
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    try:
        plaintext = cipher.decrypt_and_verify(ciphertext, tag)
    except (ValueError, KeyError):
        print("[-] 密码错误或文件损坏")
        pause()
        sys.exit(1)
    
    # 在内存中执行解密后的代码
    code = plaintext.decode('utf-8')
    sys.argv = [os.path.basename(enc_file)] + sys.argv[1:]
    
    # 过滤掉 -p 参数
    filtered_argv = []
    skip = False
    for a in sys.argv[1:]:
        if skip:
            skip = False
            continue
        if a == '-p':
            skip = True
            continue
        filtered_argv.append(a)
    sys.argv = [sys.argv[0]] + filtered_argv
    
    exec(code, {'__name__': '__main__', '__file__': os.path.abspath(enc_file)})

def pause():
    try:
        input("\n按回车键退出...")
    except:
        pass

if __name__ == '__main__':
    main()
