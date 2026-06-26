# 校园网安全审计 — Campus Network Security Audit

> **RG-SAM+ Portal认证系统安全审计与漏洞分析**
> 重庆建筑工程职业学院 · 信息技术部授权测试（邹老师）

---

## 📋 项目概况

本项目对校内 **RG-SAM+ Portal认证系统** 进行了系统性安全审计，发现并验证了多个安全漏洞，包括：

| 严重性 | 漏洞 | 状态 |
|:------:|:----|:----:|
| 🔴 **致命** | **getOnlineUserInfo 未授权访问** — 空userIndex越权获取在线用户信息 | ⏳ 待修复 |
| 🔴 **致命** | **PBEWithMD5AndDES 硬编码密钥** — 密钥'12'、固定salt、固定迭代，明文解密 | ⏳ 待修复 |
| 🔴 **致命** | **freshOnlineUserInfo 同款越权** — 返回更完整的在线用户信息 | ⏳ 待修复 |
| 🟡 **高危** | **JBoss JNP 1099 反序列化面暴露** | ⏳ 待评估 |
| 🔵 **中危** | **认证凭据可重放** — Portal登录后session固化 | ✅ 已修复 |
| 🔵 **中危** | **弱密码可枚举** — 初始密码策略不足 | ✅ 已修复 |
| ⚪ **低危** | **UserIndex 明文泄露** | ⚪ 已评估 |
| 🔄 **跟进** | **modifyPass等接口无认证** | 🔄 跟进中 |

> ⚠️ **免责声明**：本仓库内容已获授权进行安全测试。所有漏洞已报告给学校信息技术部。请勿用于非法用途。

---

## 🔍 核心漏洞详解

### V-001：getOnlineUserInfo 未授权访问

**接口**: `/eportal/InterFace.do?method=getOnlineUserInfo`
**参数**: `userIndex=`（空字符串即可）
**危害**: GET请求即生效，浏览器直接打开URL就能拿到所有在线用户的加密凭据

```bash
# 只需一行curl
curl "http://[TARGET]/eportal/InterFace.do?method=getOnlineUserInfo&userIndex="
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
| `tools/pbe_decrypt/` | PBEWithMD5AndDES 一键解密工具 |
| `tools/portal_login/` | Portal RSA 加密模拟 + 自动登录 |
| `tools/pocs/` | 各漏洞 PoC 脚本 |
| `tools/scan/` | JNP/JBoss 探测与扫描 |
| `reports/` | 安全审计报告 |
| `analysis/` | 前端JS逆向、协议分析笔记 |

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
              Portal登录 → 自助服务 → 横向移动
```

这是锐捷官方从未披露的攻击链。从信息泄露到凭据还原到横向移动，一路畅通。

---

## 📄 报告

完整安全审计报告已提交至学校信息技术部。

---

## 🔗 相关

- 锐捷安全公告：[SQL注入漏洞 (CVSS 8.2) 2024-05-21](https://www.ruijie.com.cn/gy/xw-aqtg-gw/93375/)
- 锐捷安全公告：[任意文件下载漏洞 (CVSS 5.3) 2023-07-18](https://www.ruijie.com.cn/gy/xw-aqtg-zw/91840/)

---

## 🧑‍💻 作者

- **朱宇祺** — 重庆建筑工程职业学院 · 信息安全技术应用专业
- **小d** — AI安全研究助手

> 🏛️ 授权范围：重庆建筑工程职业学院 · 信息技术部 · 邹老师授权测试
> 📅 测试时间：2026年6月
