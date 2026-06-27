
---

## 📌 项目概况

研究 **RG-SAM+ Portal认证系统** 安全漏洞

| 严重性 | 漏洞 | 状态 |
|:------:|:----|:----:|
| 🔴 **致命** | **getOnlineUserInfo 未授权访问** — 空userIndex越权获取在线用户信息 | ✅ 已确认 |
| 🔴 **致命** | **PBEWithMD5AndDES 硬编码密钥** — 密钥'12'、固定salt、固定迭代，明文解密 | ✅ 已确认 |
| 🟡 **中危** | **认证凭据可重放** — Portal登录后session固化 | ✅ 已确认 |
| 🟢 **低危** | **UserIndex 可预测性** | ✅ 已确认 |

> ⚠️ **免责声明**：本仓库内容已获授权进行安全测试，请勿用于非法用途。

---

## 🔍 核心漏洞详解

### V-001：getOnlineUserInfo / freshOnlineUserInfo 未授权访问

**接口**: `/eportal/InterFace.do?method=getOnlineUserInfo`
**参数**: `userIndex=`（空字符串即可，加不加都会返回）
**危害**: GET请求即生效，浏览器直接打开URL就能拿到当前在线用户的加密凭据

#### 复现效果

**getOnlineUserInfo 接口**

![getOnlineUserInfo 接口探测](images/get_online_user_info.png)

**freshOnlineUserInfo 接口**（无需 userIndex）

![freshOnlineUserInfo 接口探测](images/fresh_online_user_info.png)

```
# 漏洞复现
curl "http://[TARGET]/eportal/InterFace.do?method=getOnlineUserInfo"
curl "http://[TARGET]/eportal/InterFace.do?method=freshOnlineUserInfo"
```

### V-002：PBEWithMD5AndDES 硬编码密钥

selfUrl中的 `name`（学号）和 `password` 使用 Java PBEWithMD5AndDES 加密：

| 参数 | 值 |
|:----|:----|
| 算法 | PBEWithMD5AndDES |
| 密钥密码 | `"12"`（硬编码，全国通用） |
| Salt | `\xc7\x73\x21\x8c\x7e\xc8\xee\x99`（固定8字节） |
| 迭代次数 | 20（固定） |
| 加密 | DES/CBC/PKCS5Padding |
| 编码 | Hex/Base64 |

**本质就是"似加密"** —— 三个参数全部写死，等于明文传输。

---

## 🛠️ 工具包

| 工具 | 说明 |
|:----|:------|
| `tools/pbe_decrypt/decrypt_sam.py` | PBEWithMD5AndDES 一键解密（核心） |
| `tools/pbe_decrypt/fresh_online_user_info.py` | freshOnlineUserInfo 接口探测 + 凭据提取 |
| `tools/pbe_decrypt/get_online_user_info.py` | getOnlineUserInfo 接口探测 + 凭据提取 |
| `tools/pbe_decrypt/pbe_decrypt_demo.py` | PBE 解密全过程演示脚本（3步逐步输出） |
| `tools/pocs/decode_tool_v5-指定服务器地址.py` | v5 变体 — 可手动指定 Portal 服务器地址 |
| `tools/pocs/decode_tool_v3-搭配用法.py` | v3 变体 — 搭配用法说明 |
| `tools/pocs/哈希解密.py` | 哈希解密辅助工具 |
| `tools/portal_login/portal_rsa_encrypt.py` | Portal RSA 加密模拟 |
| `tools/scan/scanner.py` | RG-SAM+ 基础信息收集扫描器 |
| `analysis/攻击链分析.md` | 攻击链与漏洞关联分析 |
| `analysis/PBEWithMD5AndDES 加密分析.md` | PBE 算法深度分析 |
| `analysis/Portal 前端 JS 加密逆向分析.md` | Portal 前端 JS 逆向笔记 |

####  运行效果
**decode_tool_v5 主界面**
![decode_tool_v5 主界面](images/decode_tool_v5.png) 
**decode_tool_v5 辅助界面**
![decode_tool_v5 辅助界面](images/decode_tool_v5-1.png)
**自助**
![自助界面](images/main.png)  
**凭借解密后的账号密码登入**
![凭密码登入](images/main2.png)
**这里可查看用户敏感信息**
 ![查看用户敏感信息](images/information.png)
**修改他人密码**
![修改他人密码](images/modifypassword.png) 
**解绑网络设备**
![解绑网络设备](images/networkcheck.png)
**解密**
![解绑网络设备](images/jiemi.png)
---

## 🧬 攻击链

```
外网/内网 → getOnlineUserInfo(空userIndex)
                         ↓
                    拿到 selfUrl
                         ↓
              PBEWithMD5AndDES 解密
              (密钥'12', salt固定, 迭代20)
                         ↓
                    学号 + 明文密码
                         ↓
                登录 → 自助服务 → 横向移动
```

---

## 🔗 相关

- 锐捷安全公告：[SQL注入漏洞 (CVSS 8.2) 2024-05-21](https://www.ruijie.com.cn/gy/xw-aqtg-gw/93375/)
- 锐捷安全公告：[任意文件下载漏洞 (CVSS 5.3) 2023-07-18](https://www.ruijie.com.cn/gy/xw-aqtg-zw/91840/)

---

## 🧑‍💻 作者

- **ZhongLiJan**
