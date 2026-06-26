# 鏍″洯缃戝畨鍏ㄥ璁℃姤鍛?
## 馃搵 鎶ュ憡淇℃伅

| 椤圭洰 | 鍐呭 |
|:----|:------|
| 瀹¤鐩爣 | 鏍″洯缃?RG-SAM+ Portal 璁よ瘉绯荤粺 |
| 鐩爣鍦板潃 | [鏍″洯缃戝唴缃?IP]锛堟牎鍐咃級 |
| 鎺堟潈鏂?| 瀛︽牎淇℃伅鎶€鏈儴 路 閭硅€佸笀 |
| 娴嬭瘯浜哄憳 | 鏈卞畤绁?|
| 娴嬭瘯鏃堕棿 | 2026骞?鏈?|
| 鎶ュ憡鐘舵€?| 鉁?宸叉彁浜?|

---

## 馃敶 涓ラ噸婕忔礊 (4涓?

### V-001: getOnlineUserInfo 鏈巿鏉冭闂?
**鎺ュ彛**: `GET /eportal/InterFace.do?method=getOnlineUserInfo&userIndex=`
**褰卞搷**: 鏈彁渚?userIndex 鍙傛暟鏃讹紝杩斿洖褰撳墠鍦ㄧ嚎鐢ㄦ埛鐨勫姞瀵嗗嚟鎹?**涓ラ噸鎬?*: 馃敶 鑷村懡
**鐘舵€?*: 鈴?寰呬慨澶?
**PoC**:
```bash
curl "http://[PORTAL_SERVER]/eportal/InterFace.do?method=getOnlineUserInfo&userIndex="
```

### V-002: PBEWithMD5AndDES 纭紪鐮佸瘑閽?
**璇︽儏**: selfUrl 涓殑瀛﹀彿鍜屽瘑鐮佷娇鐢?Java PBEWithMD5AndDES 鍔犲瘑
- 瀵嗛挜瀵嗙爜: "12"锛堢‖缂栫爜锛?- Salt: 鍥哄畾锛?瀛楄妭锛?- 杩唬娆℃暟: 20锛堝浐瀹氾級
**涓ラ噸鎬?*: 馃敶 鑷村懡
**鐘舵€?*: 鈴?寰呬慨澶?
### V-003: freshOnlineUserInfo 鏈巿鏉冭闂?
**鎺ュ彛**: `GET /eportal/InterFace.do?method=freshOnlineUserInfo&userIndex=`
**褰卞搷**: 涓?V-001 鍚屾瓒婃潈锛岃繑鍥炴洿瀹屾暣鐨勫湪绾跨敤鎴蜂俊鎭?**涓ラ噸鎬?*: 馃敶 鑷村懡
**鐘舵€?*: 鈴?寰呬慨澶?
### V-005: JBoss JNP 1099 绔彛鏆撮湶

**璇︽儏**: 1099绔彛杩愯 JBoss Naming Service (JNP)锛屽瓨鍦ㄥ弽搴忓垪鍖?RCE 闈?**涓ラ噸鎬?*: 馃煛 楂樺嵄
**鐘舵€?*: 鈴?寰呬慨澶?
---

## 馃煛 涓嵄婕忔礊

### V-004: 璁よ瘉鍑嵁鍙噸鏀?**鐘舵€?*: 鉁?宸蹭慨澶?
### V-006: 寮卞瘑鐮佸彲鏋氫妇
**鐘舵€?*: 鉁?宸蹭慨澶嶏紙寮哄埗寮哄瘑鐮佺瓥鐣ワ級

---

## 鈿?浣庡嵄婕忔礊

### V-007: UserIndex 鏄庢枃娉勯湶
**鐘舵€?*: 鈿?宸茶瘎浼帮紝鏆備笉澶勭悊

---

## 馃攧 璺熻繘涓?
### V-009: modifyPass 绛夋帴鍙ｆ棤璁よ瘉
**鐘舵€?*: 馃攧 璺熻繘涓?
---

## 鏀诲嚮閾炬€荤粨

```
getOnlineUserInfo(绌簎serIndex) 鈫?selfUrl 鈫?PBE瑙ｅ瘑 鈫?鏄庢枃瀵嗙爜 鈫?Portal鐧诲綍 鈫?妯悜绉诲姩
```

杩欐槸閿愭嵎瀹樻柟浠庢湭鍏紑鐨勬敾鍑婚摼銆傛牳蹇冮棶棰樺湪浜?
1. 璁よ瘉缂哄け锛歡etOnlineUserInfo 涓嶆牎楠岃韩浠?2. 瀵嗙爜瀛﹁鐢細PBE 鍙傛暟鍏ㄩ儴鍐欐锛屽舰鍚岃櫄璁?3. 淇℃伅杩囧害鏆撮湶锛歴elfUrl 浼犺緭鍔犲瘑鍑嵁

---

## 闄勫綍: 宸查獙璇佺殑鍦ㄧ嚎鎺ュ彛

| 鎺ュ彛鏂规硶 | 闇€瑕佽璇?| 澶囨敞 |
|:---------|:--------:|:-----|
| getOnlineUserInfo | 鉂?| 鑷村懡瓒婃潈 |
| freshOnlineUserInfo | 鉂?| 鍚屾瓒婃潈 |
| pageInfo | 鉂?| 杩斿洖 RSA 鍏挜 |
| registerNetWorkProtocol | 鉂?| 杩斿洖 ok |
| login | 鉁?| 姝ｅ父鐧诲綍 |
| logoutByUserIdAndPass | 鈿狅笍 | 闇€瀵嗙爜 |
| modifyPass | 鈿狅笍 | 寰呯‘璁?|
| cancelMacWithUserNameAndMac | 鈿狅笍 | 鍙В缁?MAC |
