"""
JBoss JNP 1099 绔彛鎺㈡祴 PoC

鎺㈡祴 RG-SAM+ 鏈嶅姟鍣ㄤ笂鐨?JBoss JNP 鏈嶅姟锛?099绔彛锛夈€?纭鍗忚鍚庡皾璇?JNP 鍙嶅簭鍒楀寲鍒╃敤锛堥渶 JBoss 瀹㈡埛绔?JAR锛夈€?
CVE 鍙傝€?
    - CVE-2010-0738: JBoss JMX 鎺у埗鍙板弽搴忓垪鍖?    - CVE-2015-7501: Apache Commons Collections 鍙嶅簭鍒楀寲

娉ㄦ剰: 鏍囧噯 JRMP 鍗忚 payload (ysoserial) 涓?JNP 涓嶅吋瀹癸紝
      闇€瑕?JBoss 瀹㈡埛绔?JAR 鎵嶈兘鏋勯€犳湁鏁?payload銆?"""

import socket
import struct
import sys


JNP_MAGIC = b'\x4a\x52\x4d\x49'  # JRMI 榄旀暟
JNP_VERSION = 2


def probe_jnp(target: str, port: int = 1099, timeout: int = 5) -> bool:
    """
    鎺㈡祴鐩爣鏄惁杩愯 JBoss JNP 鏈嶅姟
    
    Args:
        target: 鐩爣 IP
        port: 绔彛 (榛樿 1099)
        timeout: 瓒呮椂绉掓暟
        
    Returns:
        True 濡傛灉鏈嶅姟鏄?JNP
    """
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        sock.connect((target, port))
        
        # 鍙戦€?JNP 鍗忚鎺㈡祴璇锋眰
        # JNP 鍗忚鍩轰簬 JRMP锛屽彂閫侀瓟鏈瓧鑺傝幏鍙栨湇鍔＄鍝嶅簲
        probe_data = struct.pack('!I', JNP_MAGIC)
        
        sock.send(probe_data)
        response = sock.recv(4096)
        sock.close()
        
        print(f"[*] 鏀跺埌 {len(response)} 瀛楄妭鍝嶅簲")
        print(f"[*] 鍓?4瀛楄妭: {response[:64].hex()}")
        
        # 妫€鏌?JNP 鐗瑰緛: org.jnp.server.NamingServer_Stub
        if b'org.jnp.server' in response or b'NamingServer' in response:
            print(f"[+] 鉁?纭: JBoss JNP 鏈嶅姟杩愯涓?")
            print(f"    鍗忚: JNP (JBoss Naming Service)")
            return True
        else:
            print(f"[*] 绔彛寮€鏀句絾闈?JNP 鍗忚")
            return False
            
    except socket.timeout:
        print(f"[-] 杩炴帴瓒呮椂")
        return False
    except ConnectionRefusedError:
        print(f"[-] 杩炴帴琚嫆缁?)
        return False
    except Exception as e:
        print(f"[-] 閿欒: {e}")
        return False


def scan_port(target: str, port: int, timeout: int = 3) -> bool:
    """绠€鍗曠鍙ｆ壂鎻?""
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        result = sock.connect_ex((target, port))
        sock.close()
        return result == 0
    except:
        return False


if __name__ == '__main__':
    if len(sys.argv) < 2:
        print("鐢ㄦ硶: python jnp_poc.py <target_ip> [port]")
        print("绀轰緥: python jnp_poc.py [PORTAL_SERVER]")
        sys.exit(1)
    
    target = sys.argv[1]
    port = int(sys.argv[2]) if len(sys.argv) > 2 else 1099
    
    print(f"=== JBoss JNP 绔彛鎺㈡祴 ===")
    print(f"鐩爣: {target}:{port}")
    print()
    
    # Step 1: 绔彛鏄惁寮€鏀?    print(f"[*] 鎵弿绔彛 {port}...")
    if not scan_port(target, port):
        print(f"[-] 绔彛 {port} 鏈紑鏀?(鍙兘琚槻鐏鎷︽埅)")
        sys.exit(1)
    
    print(f"[+] 绔彛 {port} 寮€鏀?")
    
    # Step 2: 鍗忚璇嗗埆
    print(f"\n[*] 鍗忚璇嗗埆涓?..")
    is_jnp = probe_jnp(target, port)
    
    if is_jnp:
        print(f"\n[!] 璇ユ湇鍔″彲鑳藉瓨鍦ㄥ弽搴忓垪鍖栨紡娲?)
        print(f"    闇€瑕?JBoss 瀹㈡埛绔?JAR 鏋勯€?JNP 鍗忚 payload")
        print(f"    鍙傝€冨伐鍏? ysoserial (涓嶅吋瀹规爣鍑?JRMP payload)")
