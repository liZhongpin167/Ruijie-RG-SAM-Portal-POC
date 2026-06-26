# Portal 前端 JS 加密逆向分析

## 概述

RG-SAM+ Portal 的登录密码使用前端 JavaScript 进行 RSA 加密后传输。
加密逻辑分布在两套 JS 文件中。

---

## JS 文件位置

| 文件 | 路径 |
|:----|:----|
| security.js | `/eportal/js/security.js` |
| admin/login.js | `/eportal/js/admin/login.js` |

---

## 加密流程

```
用户输入密码
        ↓
    password.split("").reverse().join("")   ← 密码翻转
        ↓
    遍历字符 → charCodeAt → 转 hex → 补0
        ↓
    拼接成 16 进制字符串
        ↓
    两两打包 (2 hex 字符 = 1 byte)
        ↓
    RSA 加密: c = m^e mod n
        ↓
    输出 hex 编码密文 → POST 登录
```

### 关键代码片段 (login.js)

```javascript
function encryptedPassword(password) {
    // 1. 密码翻转
    password = password.split("").reverse().join("");
    
    // 2. hex 编码
    var hexStr = "";
    for (var i = 0; i < password.length; i++) {
        var h = password.charCodeAt(i).toString(16);
        if (h.length == 1) h = "0" + h;
        hexStr += h;
    }
    
    // 3. 两两打包
    var arr = [];
    for (var j = 0; j < hexStr.length / 2; j++) {
        arr[j] = parseInt(hexStr.substr(2 * j, 2), 16);
    }
    var packed = arr.join("");
    
    // 4. RSA 加密
    var exp = $("#publicKey_exp").val();
    var mod = $("#publicKey_mod").val();
    return RSA.encrypt(packed, exp, mod);
}
```

---

## RSA 公钥获取

公钥通过 `pageInfo` 接口获取:

```http
GET /eportal/InterFace.do?method=pageInfo
```

返回内容中包含:
- `publicKey_exp`: RSA 公钥指数（hex）
- `publicKey_mod`: RSA 公钥模数（hex）

---

## 关键发现

1. **密码翻转**: 这是一个简单混淆，不是加密
2. **hex 编码**: charCodeAt 转 hex，也不是加密
3. **RSA 加密**: 只有这部分是真正的加密（需要私钥才能解密）
4. **公钥固定**: 同一设备所有用户公钥相同

> 前端加密在客户端是可逆向的，因此攻击者只要伪造前端 JS 即可构造任意登录请求。
> 真正的安全边界应该在服务端。
