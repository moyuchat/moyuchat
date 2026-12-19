# -*- coding: utf-8 -*-
"""
墨语｜MoYuChat 服务器 v9.0（可上市场版）
- WebSocket 帧重组（支持大文件/大消息跨 TCP 包传输）
- 密码加盐哈希存储，兼容旧版明文自动升级
- 限流 / 封禁 / 心跳 / 断线重连
- 管理命令（仅交互式终端启用）
"""

import socket
import json
import threading
import hashlib
import ipaddress
import base64
import time
import os
import sys
import signal
import urllib.parse
from collections import defaultdict
from datetime import datetime

print("=" * 55)
print("   🎋   墨语｜MoYuChat 服务器 v8.0")
print("=" * 55)

# ========== 配置（支持环境变量覆盖，便于部署） ==========
PORT = int(os.environ.get("PORT", "8080"))
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
# 反向代理（Render/Koyeb 等）下信任转发头，按真实客户端 IP 限流
TRUST_PROXY = os.environ.get(
    "MOYU_TRUST_PROXY", "1" if os.environ.get("RENDER") else "0"
) == "1"
ADMIN_PASSWORD = os.environ.get("MOYU_ADMIN_PASSWORD", "lym20141228")
ADMIN_USERS = [u.strip() for u in os.environ.get("MOYU_ADMINS", "momo,lucas").split(",") if u.strip()]
DATABASE_FILE = os.environ.get("MOYU_DB", "users.json")
MAX_ROOMS_PER_USER = 5
MAX_USERS = 100
SESSION_TTL = 24 * 3600  # 会话令牌有效期：24 小时（用于断线重连）

# ========== 限流配置 ==========
RATE_LIMIT = {
    'max_connections_per_ip': 10,
    'max_requests_per_minute': 120,
    'max_login_attempts': 5,
    'block_duration': 300,
    'login_block_duration': 600,
    'max_message_length': 5000,
    # 上传单文件上限：校验的是 base64 字符串长度（约为原始大小的 1.37 倍）
    # 50MB base64 ≈ 37MB 原始文件（高清原图 / 视频 / 文档均可覆盖）
    'max_file_size': 50 * 1024 * 1024,
    # 分块上传并发与生命周期限制（防止未完成上传残留撑爆内存）
    'max_transfers_per_user': 3,   # 每个用户同时进行的上传任务数
    'max_total_transfers': 60,     # 全服同时在途上传任务数
    'transfer_ttl': 180,           # 上传超时（秒），超时自动回收
    'max_meta_len': 2048,          # 文件信息 JSON 序列化后的最大长度
}

# ========== 密码哈希（SHA-256 + 随机盐） ==========
def hash_password(password: str, salt: str) -> str:
    return hashlib.sha256((salt + password).encode('utf-8')).hexdigest()

def new_salt() -> str:
    return os.urandom(8).hex()

def is_hashed(user: dict) -> bool:
    # 兼容旧版明文：新格式带 salt 且密码为 64 位十六进制
    return 'salt' in user and isinstance(user.get('password'), str) and len(user['password']) == 64

def verify_password(user: dict, password: str) -> bool:
    """校验密码；若命中旧版明文，自动升级为哈希并落盘。"""
    if is_hashed(user):
        return hash_password(password, user['salt']) == user['password']
    # 旧版明文
    if user.get('password') == password:
        user['salt'] = new_salt()
        user['password'] = hash_password(password, user['salt'])
        save_users(users_db)
        return True
    return False

# ========== 限流数据结构 + 线程锁 ==========
ip_connections = defaultdict(int)
ip_requests = defaultdict(list)
login_attempts = defaultdict(list)
blocked_ips = {}
LIMIT_LOCK = threading.RLock()  # 可重入：check_rate_limit 持锁时会调用 block_ip
CLEANUP_INTERVAL = 300  # 5分钟清理一次过期数据

# ========== 限流函数（线程安全） ==========
def is_ip_blocked(ip: str) -> bool:
    now = time.time()
    if ip in blocked_ips:
        if now < blocked_ips[ip]:
            return True
        else:
            with LIMIT_LOCK:
                blocked_ips.pop(ip, None)
    return False

def block_ip(ip: str, duration: int = None):
    if duration is None:
        duration = RATE_LIMIT['block_duration']
    unlock_time = time.time() + duration
    with LIMIT_LOCK:
        blocked_ips[ip] = unlock_time
    print(f"   🚫 封禁IP: {ip}，{duration}秒，解封时间: {time.ctime(unlock_time)}")

def inc_connection(ip: str):
    with LIMIT_LOCK:
        ip_connections[ip] += 1

def dec_connection(ip: str):
    with LIMIT_LOCK:
        if ip_connections[ip] > 0:
            ip_connections[ip] -= 1
            if ip_connections[ip] == 0:
                ip_connections.pop(ip, None)

def check_rate_limit(ip: str):
    if is_ip_blocked(ip):
        return False, "IP已被封禁"
    with LIMIT_LOCK:
        if ip_connections[ip] >= RATE_LIMIT['max_connections_per_ip']:
            block_ip(ip)
            return False, "连接数超限"
        now = time.time()
        valid_ts = [t for t in ip_requests[ip] if now - t < 60]
        ip_requests[ip] = valid_ts
        if len(ip_requests[ip]) >= RATE_LIMIT['max_requests_per_minute']:
            block_ip(ip)
            return False, "请求过于频繁"
        ip_requests[ip].append(now)
    return True, "OK"

def check_login_attempts(ip: str):
    if is_ip_blocked(ip):
        return False, "IP已被封禁"
    with LIMIT_LOCK:
        now = time.time()
        valid_ts = [t for t in login_attempts[ip] if now - t < 300]
        login_attempts[ip] = valid_ts
        if len(login_attempts[ip]) >= RATE_LIMIT['max_login_attempts']:
            block_ip(ip, RATE_LIMIT['login_block_duration'])
            return False, "登录尝试过多，封禁10分钟"
    return True, "OK"

def record_login_attempt(ip: str, success: bool):
    if success:
        return
    with LIMIT_LOCK:
        login_attempts[ip].append(time.time())

def clean_expired_records():
    """定时清理过期数据，防止内存泄漏"""
    while True:
        time.sleep(CLEANUP_INTERVAL)
        now = time.time()
        with LIMIT_LOCK:
            # 清理请求记录
            for ip in list(ip_requests.keys()):
                lst = [t for t in ip_requests[ip] if now - t < 60]
                if lst:
                    ip_requests[ip] = lst
                else:
                    ip_requests.pop(ip, None)
            # 清理登录记录
            for ip in list(login_attempts.keys()):
                lst = [t for t in login_attempts[ip] if now - t < 300]
                if lst:
                    login_attempts[ip] = lst
                else:
                    login_attempts.pop(ip, None)
            # 清理已过期的封禁
            for ip in list(blocked_ips.keys()):
                if now >= blocked_ips[ip]:
                    blocked_ips.pop(ip, None)
            # 清理过期会话令牌
            for tok in list(sessions.keys()):
                if sessions[tok].get('expires', 0) < now:
                    sessions.pop(tok, None)
            # 清理超时未完成的上传（发送方断线/卡死时防残留）
            for t in list(transfers.keys()):
                if now - transfers[t].get('last_active', 0) > RATE_LIMIT['transfer_ttl']:
                    transfers.pop(t, None)
            # 限制会话表规模：每个用户仅保留一枚最新的有效令牌
            newest = {}
            for tok, s in sessions.items():
                nm = s['username']
                if nm not in newest or newest[nm][1] < s.get('expires', 0):
                    newest[nm] = (tok, s.get('expires', 0))
            for tok in list(sessions.keys()):
                nm = sessions[tok]['username']
                if newest.get(nm, (None,))[0] != tok:
                    sessions.pop(tok, None)
        print(f"   🧹 内存清理完成，当前封禁IP: {len(blocked_ips)}")

# ========== 数据库 ==========
def load_users():
    if os.path.exists(DATABASE_FILE):
        try:
            with open(DATABASE_FILE, 'r', encoding='utf-8') as f:
                return json.load(f)
        except:
            return {"users": {}, "next_id": 1}
    return {"users": {}, "next_id": 1}

def save_users(users):
    with open(DATABASE_FILE, 'w', encoding='utf-8') as f:
        json.dump(users, f, ensure_ascii=False, indent=2)

users_db = load_users()

def ensure_admin():
    for admin in ADMIN_USERS:
        found = False
        for uid, info in users_db['users'].items():
            if info['username'] == admin:
                found = True
                break
        if not found:
            uid = str(users_db['next_id'])
            salt = new_salt()
            users_db['users'][uid] = {
                'username': admin,
                'password': hash_password(ADMIN_PASSWORD, salt),
                'salt': salt,
                'gender': '保密'
            }
            users_db['next_id'] += 1
            save_users(users_db)
            print(f"   [✓] 创建管理员: {admin}")

ensure_admin()

# ========== 工具函数 ==========
def get_local_ip():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except:
        return "127.0.0.1"

def encode(data):
    if isinstance(data, str):
        data = data.encode('utf-8')
    length = len(data)
    if length <= 125:
        header = bytes([0x81, length])
    elif length <= 65535:
        header = bytes([0x81, 126]) + length.to_bytes(2, 'big')
    else:
        header = bytes([0x81, 127]) + length.to_bytes(8, 'big')
    return header + data

class FrameReader:
    """按 WebSocket 协议把接收到的字节流切成完整帧（支持分片与断包续传）。"""

    def __init__(self):
        self.buffer = bytearray()
        self.fragment = None   # 正在累积的分片消息体（opcode 0x0 续帧）
        self.frag_opcode = None

    def feed(self, chunk: bytes):
        self.buffer.extend(chunk)

    def pop_messages(self):
        """从缓冲中解析出完整的逻辑消息。返回 [(kind, payload), ...]。
        kind 取值: 'text'/'binary'/'close'/'ping'/'pong'。"""
        out = []
        while True:
            m = self._parse_frame()
            if m is None:
                break
            opcode, fin, payload = m
            if opcode == 0x8:      # close
                out.append(('close', payload))
                continue
            if opcode == 0x9:      # ping -> 需回复 pong
                out.append(('ping', payload))
                continue
            if opcode == 0xA:      # pong，忽略
                out.append(('pong', payload))
                continue
            if opcode == 0x0:      # 续帧
                if self.fragment is not None:
                    self.fragment.extend(payload)
                if fin:
                    out.append((self.frag_opcode or 0x1, bytes(self.fragment)))
                    self.fragment = None
                    self.frag_opcode = None
                continue
            # 0x1 text / 0x2 binary
            if fin:
                out.append((opcode, bytes(payload)))
            else:
                self.fragment = bytearray(payload)
                self.frag_opcode = opcode
        return out

    def _parse_frame(self):
        buf = self.buffer
        if len(buf) < 2:
            return None
        b0, b1 = buf[0], buf[1]
        fin = (b0 & 0x80) != 0
        opcode = b0 & 0x0F
        masked = (b1 & 0x80) != 0
        length = b1 & 0x7F
        idx = 2
        if length == 126:
            if len(buf) < idx + 2:
                return None
            length = int.from_bytes(buf[idx:idx + 2], 'big')
            idx += 2
        elif length == 127:
            if len(buf) < idx + 8:
                return None
            length = int.from_bytes(buf[idx:idx + 8], 'big')
            idx += 8
        if masked:
            if len(buf) < idx + 4:
                return None
            mask = buf[idx:idx + 4]
            idx += 4
        else:
            mask = None
        if len(buf) < idx + length:
            return None
        payload = bytearray(buf[idx:idx + length])
        del buf[:idx + length]
        if mask:
            for i in range(len(payload)):
                payload[i] ^= mask[i % 4]
        return opcode, fin, bytes(payload)

def safe_send(ws, msg):
    try:
        # 大消息必须循环发完，否则 socket.send 会只发出部分字节导致截断
        ws.sendall(encode(json.dumps(msg)))
        return True
    except:
        return False

def get_client_ip(req, fallback):
    """从反向代理转发头解析真实客户端 IP；仅在 TRUST_PROXY 开启时使用。"""
    if not TRUST_PROXY:
        return fallback
    headers = {}
    for line in req.split('\r\n')[1:]:
        if ':' in line:
            k, v = line.split(':', 1)
            headers[k.strip().lower()] = v.strip()
    for name in ('cf-connecting-ip', 'x-real-ip'):
        candidate = headers.get(name)
        if candidate:
            try:
                ipaddress.ip_address(candidate)
                return candidate
            except ValueError:
                pass
    xff = headers.get('x-forwarded-for')
    if xff:
        for candidate in (p.strip() for p in xff.split(',')):
            try:
                ipaddress.ip_address(candidate)
                return candidate
            except ValueError:
                continue
    return fallback

# ========== 全局数据结构 ==========
rooms = {}
clients = {}
plaza_users = set()
room_counter = 0
plaza_muted_users = set()
sessions = {}   # session_token -> {username, gender, is_admin}（用于断线重连）
temp_admins = {}   # username -> 到期时间戳（临时管理员，可用于授予临时权限）
transfers = {}   # transfer_id -> {kind, meta, total, chunks, received, sender, room_id}（分块上传）
UPLOAD_CHUNK = 256 * 1024   # 每条分块消息的 base64 长度（约 180KB 二进制）

def broadcast_plaza(msg, exclude=None):
    for ws in list(plaza_users):
        if ws != exclude:
            safe_send(ws, msg)

def broadcast_all(msg):
    """向所有在线用户广播（无论是否在房间）。"""
    for ws in list(clients.keys()):
        safe_send(ws, msg)

def broadcast_room(room_id, msg, exclude=None):
    if room_id in rooms:
        for ws in list(rooms[room_id]['users'].keys()):
            if ws != exclude:
                safe_send(ws, msg)

def broadcast_context(room_id, msg, exclude=None):
    """按发送者当前所在环境（房间或广场）广播。"""
    if room_id:
        broadcast_room(room_id, msg, exclude)
    else:
        broadcast_plaza(msg, exclude)

def deliver_media_stream(room_id, kind, meta, data_b64, sender, exclude):
    """把 base64 数据按小块分发给接收者，避免单条大消息导致浏览器断连。"""
    parts = [data_b64[i:i + UPLOAD_CHUNK] for i in range(0, len(data_b64), UPLOAD_CHUNK)]
    tid = '%s_%d_%s' % (kind, int(time.time() * 1000), os.urandom(3).hex())
    broadcast_context(room_id, {
        'type': 'media_start', 'id': tid, 'kind': kind, 'meta': meta,
        'total': len(data_b64), 'chunks': len(parts), 'sender': sender, 'room_id': room_id
    }, exclude)
    for i, part in enumerate(parts):
        broadcast_context(room_id, {'type': 'media_chunk', 'id': tid, 'seq': i, 'data': part}, exclude)
    broadcast_context(room_id, {'type': 'media_end', 'id': tid}, exclude)
    return len(data_b64)

def get_room_list():
    lst = []
    for rid, info in rooms.items():
        lst.append({
            'id': rid,
            'name': info['name'],
            'has_password': bool(info['password']),
            'user_count': len(info['users']),
            'creator': info['creator']
        })
    return lst

def get_plaza_users():
    lst = []
    for ws in plaza_users:
        if ws in clients:
            lst.append({
                'username': clients[ws]['username'],
                'gender': clients[ws].get('gender', '未知')
            })
    return lst

def get_room_users(room_id):
    if room_id not in rooms:
        return []
    lst = []
    for ws, info in rooms[room_id]['users'].items():
        lst.append({
            'username': info['username'],
            'gender': info.get('gender', '未知'),
            'is_creator': info['username'] == rooms[room_id]['creator']
        })
    return lst

def is_admin_effective(username):
    """永久管理员 或 未过期的临时管理员。"""
    if username in ADMIN_USERS:
        return True
    exp = temp_admins.get(username)
    if exp and exp > time.time():
        return True
    if exp:
        temp_admins.pop(username, None)
    return False

def get_all_users():
    lst = []
    for ws, info in clients.items():
        lst.append({
            'username': info['username'],
            'is_admin': is_admin_effective(info['username']),
            'in_room': bool(info.get('room_id')),
            'gender': info.get('gender', '未知')
        })
    return lst

# ========== 命令行管理 ==========
def console_thread():
    # 非交互式环境（如后台服务/重定向）下跳过命令行管理，避免忙轮询
    try:
        if not sys.stdin or not sys.stdin.isatty():
            return
    except Exception:
        return
    while True:
        try:
            cmd = sys.stdin.readline().strip()
            if not cmd:
                continue
            if cmd == 'help':
                print("\n📖 可用命令:")
                print("  list          - 查看在线用户")
                print("  rooms         - 查看所有房间")
                print("  ban 用户名    - 踢出用户")
                print("  mute 用户名   - 禁言用户（广场）")
                print("  unmute 用户名 - 解除禁言")
                print("  say 消息      - 发送系统公告")
                print("  status        - 服务器状态")
                print("  blocklist     - 查看被封禁IP")
                print("  unblock IP    - 解封IP")
                print("  banip IP      - 封禁IP（1小时）")
                print("  banip_perm IP - 永久封禁IP")
                print("  cleanup       - 手动清理过期数据")
                print("  exit          - 退出服务器")
            elif cmd == 'list':
                print(f"\n👥 在线用户: {len(clients)} / {MAX_USERS}")
                print("  广场用户:")
                for ws in plaza_users:
                    if ws in clients:
                        muted = "🔇" if clients[ws]['username'] in plaza_muted_users else ""
                        print(f"    - {clients[ws]['username']} {muted}")
                for rid, room in rooms.items():
                    print(f"  房间 {room['name']} ({rid}):")
                    for ws, info in room['users'].items():
                        creator = "🏠" if info['username'] == room['creator'] else ""
                        muted = "🔇" if info['username'] in room['settings'].get('muted_users', []) else ""
                        print(f"    - {info['username']} {creator} {muted}")
            elif cmd == 'rooms':
                print(f"\n🏠 房间列表 ({len(rooms)}):")
                for rid, room in rooms.items():
                    print(f"  {rid}: {room['name']} (房主: {room['creator']}, {len(room['users'])}人)")
            elif cmd.startswith('ban '):
                username = cmd[4:].strip()
                target = None
                for ws, info in clients.items():
                    if info['username'] == username:
                        target = ws
                        break
                if target:
                    if target in plaza_users:
                        plaza_users.remove(target)
                    for rid, room in rooms.items():
                        if target in room['users']:
                            del room['users'][target]
                    safe_send(target, {'type': 'force_logout', 'message': '你被管理员踢出'})
                    _tok = clients[target].get('token')
                    if _tok:
                        sessions.pop(_tok, None)
                    del clients[target]
                    broadcast_plaza({'type': 'user_leave_plaza', 'username': username, 'plaza_users': get_plaza_users()})
                    print(f"   ✅ 已踢出: {username}")
                else:
                    print(f"   ❌ 用户 {username} 不存在")
            elif cmd.startswith('mute '):
                username = cmd[5:].strip()
                plaza_muted_users.add(username)
                broadcast_plaza({'type': 'system_message', 'message': f'🔇 用户 {username} 已被禁言'})
                print(f"   ✅ 已禁言: {username}")
            elif cmd.startswith('unmute '):
                username = cmd[7:].strip()
                plaza_muted_users.discard(username)
                broadcast_plaza({'type': 'system_message', 'message': f'🔊 用户 {username} 已解除禁言'})
                print(f"   ✅ 已解除: {username}")
            elif cmd.startswith('say '):
                msg = cmd[4:].strip()
                broadcast_plaza({'type': 'system_message', 'message': f'📢 {msg}'})
                print(f"   ✅ 已发送公告")
            elif cmd == 'status':
                print(f"\n📊 服务器状态:")
                print(f"  在线用户: {len(clients)} / {MAX_USERS}")
                print(f"  广场用户: {len(plaza_users)}")
                print(f"  房间数量: {len(rooms)}")
                print(f"  被封禁IP: {len(blocked_ips)}")
                print(f"  活跃IP数: {len(ip_connections)}")
            elif cmd == 'blocklist':
                print(f"\n🚫 被封禁IP列表 ({len(blocked_ips)}):")
                for ip, expire in blocked_ips.items():
                    remaining = int(expire - time.time())
                    if remaining > 86400:
                        print(f"  {ip} - 永久封禁")
                    else:
                        print(f"  {ip} - 剩余 {remaining} 秒")
            elif cmd.startswith('unblock '):
                ip = cmd[8:].strip()
                with LIMIT_LOCK:
                    if ip in blocked_ips:
                        del blocked_ips[ip]
                        print(f"   ✅ 已解封IP: {ip}")
                    else:
                        print(f"   ❌ IP {ip} 未被封禁")
            elif cmd.startswith('banip '):
                ip = cmd[6:].strip()
                if ip:
                    parts = ip.split('.')
                    if len(parts) == 4 and all(p.isdigit() and 0 <= int(p) <= 255 for p in parts):
                        block_ip(ip, 3600)
                        print(f"   ✅ 已封禁 IP: {ip}（1小时）")
                    else:
                        print(f"   ❌ 无效的 IP 格式: {ip}")
                else:
                    print(f"   ❌ 请指定 IP 地址")
            elif cmd.startswith('banip_perm '):
                ip = cmd[11:].strip()
                if ip:
                    parts = ip.split('.')
                    if len(parts) == 4 and all(p.isdigit() and 0 <= int(p) <= 255 for p in parts):
                        block_ip(ip, 86400 * 365)
                        print(f"   ✅ 已永久封禁 IP: {ip}")
                    else:
                        print(f"   ❌ 无效的 IP 格式: {ip}")
                else:
                    print(f"   ❌ 请指定 IP 地址")
            elif cmd == 'cleanup':
                clean_expired_records()
                print("   ✅ 手动清理完成")
            elif cmd == 'exit':
                print("服务器关闭中...")
                os._exit(0)
            else:
                print(f"未知命令: {cmd}，输入 help 查看帮助")
        except:
            pass

# ========== WebSocket 处理 ==========
def handle_client(c, addr):
    client_ip = addr[0]
    counted = False

    try:
        req = c.recv(4096).decode(errors='ignore')
        if not req:
            return

        # 反向代理下使用转发头中的真实客户端 IP；健康检查不参与限流
        client_ip = get_client_ip(req, client_ip)
        first_line = req.split('\r\n', 1)[0]
        parts = first_line.split()
        method = parts[0].upper() if parts else ''
        path = parts[1].split('?', 1)[0] if len(parts) > 1 else '/'
        is_health = path in ('/health', '/healthz', '/ping')

        # ★★★ 连接数+1（线程安全）★★★
        inc_connection(client_ip)
        counted = True

        if not is_health:
            if is_ip_blocked(client_ip):
                print(f"   🚫 拒绝被封禁IP: {client_ip}")
                return
            ok, msg = check_rate_limit(client_ip)
            if not ok:
                return

        if 'upgrade: websocket' in req.lower():
            key = ''
            for line in req.split('\r\n'):
                if line.lower().startswith('sec-websocket-key:'):
                    key = line.split(':', 1)[1].strip()
                    break
            
            if key:
                accept = base64.b64encode(
                    hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()
                ).decode()
                resp = (
                    "HTTP/1.1 101 Switching Protocols\r\n"
                    "Upgrade: websocket\r\n"
                    "Connection: Upgrade\r\n"
                    f"Sec-WebSocket-Accept: {accept}\r\n"
                    "\r\n"
                )
                c.sendall(resp.encode())
                print(f"   ✅ WebSocket 握手成功: {addr}")
            else:
                return
            
            reader = FrameReader()
            pending = []
            read_error = False
            while True:
                try:
                    if not pending:
                        data = c.recv(65536)
                        if not data:
                            break

                        reader.feed(data)
                        for kind, payload in reader.pop_messages():
                            if kind == 'ping':
                                safe_send(c, {'type': 'pong'})
                            elif kind == 'pong':
                                pass
                            elif kind == 'close':
                                read_error = True
                                break
                            else:
                                pending.append((kind, payload))
                        if read_error:
                            break
                        if not pending:
                            continue

                    kind, payload = pending.pop(0)
                    try:
                        decoded = payload.decode('utf-8')
                        msg = json.loads(decoded)
                    except Exception:
                        continue

                    ok, ratelimit_msg = check_rate_limit(client_ip)
                    if not ok:
                        safe_send(c, {'type': 'error', 'message': ratelimit_msg})
                        break

                    t = msg.get('type')
                    
                    # ====== 注册 ======
                    if t == 'register':
                        if len(clients) >= MAX_USERS:
                            safe_send(c, {'type': 'register_fail', 'message': f'服务器已满（{MAX_USERS}人）'})
                            continue
                        username = msg.get('username', '').strip()
                        password = msg.get('password', '')
                        gender = msg.get('gender', '未知')
                        if not username or not password:
                            safe_send(c, {'type': 'register_fail', 'message': '用户名密码不能为空'})
                            continue
                        if username in ADMIN_USERS:
                            safe_send(c, {'type': 'register_fail', 'message': '用户名已被保护'})
                            continue
                        existing = None
                        for uid, info in users_db['users'].items():
                            if info['username'] == username:
                                existing = uid
                                break
                        if existing:
                            safe_send(c, {'type': 'register_fail', 'message': '用户名已存在'})
                        else:
                            uid = str(users_db['next_id'])
                            salt = new_salt()
                            users_db['users'][uid] = {
                                'username': username,
                                'password': hash_password(password, salt),
                                'salt': salt,
                                'gender': gender,
                                'created_at': time.strftime('%Y-%m-%d %H:%M:%S')
                            }
                            users_db['next_id'] += 1
                            save_users(users_db)
                            safe_send(c, {'type': 'register_success', 'message': '注册成功'})
                            print(f"   [✓] 注册: {username}")
                    
                    # ====== 登录 ======
                    elif t == 'login':
                        username = msg.get('username', '').strip()
                        password = msg.get('password', '')
                        print(f"   [→] 登录: {username}")
                        
                        if len(clients) >= MAX_USERS:
                            safe_send(c, {'type': 'login_fail', 'message': f'服务器已满（{MAX_USERS}人）'})
                            print(f"   [✗] 服务器已满: {username}")
                            continue
                        
                        ok, msg = check_login_attempts(client_ip)
                        if not ok:
                            safe_send(c, {'type': 'login_fail', 'message': msg})
                            continue
                        
                        user_found = None
                        for uid, info in users_db['users'].items():
                            if info['username'] == username and verify_password(info, password):
                                user_found = uid
                                break
                        
                        if user_found:
                            info = users_db['users'][user_found]
                            is_admin = username in ADMIN_USERS
                            clients[c] = {
                                'user_id': user_found,
                                'username': username,
                                'gender': info['gender'],
                                'room_id': None,
                                'is_admin': is_admin
                            }
                            plaza_users.add(c)
                            record_login_attempt(client_ip, True)  # 登录成功清空记录
                            token = os.urandom(24).hex()
                            # 作废旧会话（同一账号仅保留当前令牌）
                            for _t in [k for k, v in sessions.items() if v.get('username') == username]:
                                sessions.pop(_t, None)
                            sessions[token] = {'username': username, 'gender': info['gender'], 'is_admin': is_admin, 'expires': time.time() + SESSION_TTL}
                            clients[c]['token'] = token
                            safe_send(c, {
                                'type': 'login_success',
                                'username': username,
                                'gender': info['gender'],
                                'is_admin': is_admin,
                                'token': token,
                                'plaza_users': get_plaza_users(),
                                'rooms': get_room_list()
                            })
                            broadcast_plaza({
                                'type': 'user_join_plaza',
                                'username': username,
                                'gender': info['gender'],
                                'plaza_users': get_plaza_users()
                            }, c)
                            print(f"   [✓] 登录成功: {username} ({len(clients)}人)")
                        else:
                            record_login_attempt(client_ip, False)
                            safe_send(c, {'type': 'login_fail', 'message': '用户名或密码错误'})
                    
                    # ====== 获取广场信息 ======
                    elif t == 'get_plaza_info':
                        safe_send(c, {
                            'type': 'plaza_info',
                            'plaza_users': get_plaza_users(),
                            'rooms': get_room_list()
                        })

                    # ====== 断线重连（会话令牌） ======
                    elif t == 'relogin':
                        token = msg.get('token')
                        sess = sessions.get(token)
                        if not sess or sess.get('expires', 0) < time.time():
                            sessions.pop(token, None)
                            safe_send(c, {'type': 'login_fail', 'message': '会话已过期，请重新登录'})
                            continue
                        sess['expires'] = time.time() + SESSION_TTL
                        if len(clients) >= MAX_USERS:
                            safe_send(c, {'type': 'login_fail', 'message': f'服务器已满（{MAX_USERS}人）'})
                            continue
                        username = sess['username']
                        clients[c] = {
                            'user_id': None,
                            'username': username,
                            'gender': sess.get('gender', '未知'),
                            'room_id': None,
                            'is_admin': sess.get('is_admin', False),
                            'token': token
                        }
                        plaza_users.add(c)
                        safe_send(c, {
                            'type': 'login_success',
                            'username': username,
                            'gender': clients[c]['gender'],
                            'is_admin': clients[c]['is_admin'],
                            'token': token,
                            'plaza_users': get_plaza_users(),
                            'rooms': get_room_list()
                        })
                        broadcast_plaza({
                            'type': 'user_join_plaza',
                            'username': username,
                            'gender': clients[c]['gender'],
                            'plaza_users': get_plaza_users()
                        }, c)
                        print(f"   [↻] 会话恢复: {username} ({len(clients)}人)")

                    # ====== 退出登录（作废会话） ======
                    elif t == 'logout':
                        _tok = msg.get('token')
                        if _tok:
                            sessions.pop(_tok, None)
                        if c in clients:
                            clients[c].pop('token', None)
                        safe_send(c, {'type': 'logged_out'})
                        print(f"   [↪] 退出登录: {clients[c]['username'] if c in clients else ''}")

                    # ====== 注销账号 ======
                    elif t == 'delete_account':
                        if c not in clients:
                            continue
                        username = clients[c]['username']
                        if username in ADMIN_USERS:
                            safe_send(c, {'type': 'error', 'message': '管理员账号不可注销'})
                            continue
                        # 移除会话令牌
                        _tok = clients[c].get('token')
                        if _tok:
                            sessions.pop(_tok, None)
                        # 从用户库删除
                        for uid in list(users_db['users'].keys()):
                            if users_db['users'][uid]['username'] == username:
                                del users_db['users'][uid]
                                break
                        save_users(users_db)
                        # 从所在房间移除（若为房主则解散）
                        rid = clients[c].get('room_id')
                        if rid and rid in rooms:
                            if rooms[rid]['creator'] == username:
                                broadcast_room(rid, {'type': 'room_disbanded', 'message': '房主注销，房间解散'})
                                for ws in list(rooms[rid]['users'].keys()):
                                    if ws in clients:
                                        clients[ws]['room_id'] = None
                                        plaza_users.add(ws)
                                        safe_send(ws, {'type': 'back_to_plaza'})
                                del rooms[rid]
                                broadcast_plaza({'type': 'room_list_update', 'rooms': get_room_list()})
                            else:
                                if rid in rooms and c in rooms[rid]['users']:
                                    del rooms[rid]['users'][c]
                                    broadcast_room(rid, {'type': 'user_leave_room', 'username': username, 'room_users': get_room_users(rid)})
                        # 从广场移除 + 广播
                        if c in plaza_users:
                            plaza_users.remove(c)
                            broadcast_plaza({'type': 'user_leave_plaza', 'username': username, 'plaza_users': get_plaza_users()})
                        del clients[c]
                        safe_send(c, {'type': 'account_deleted', 'message': '账号已注销'})
                        print(f"   [🗑️] 注销账号: {username}")
                        break

                    # ====== 管理员面板：获取在线用户 ======
                    elif t == 'admin_info':
                        if c not in clients or not is_admin_effective(clients[c]['username']):
                            safe_send(c, {'type': 'error', 'message': '无管理员权限'})
                            continue
                        safe_send(c, {'type': 'admin_info', 'users': get_all_users(), 'rooms': get_room_list()})

                    # ====== 管理员面板：授予临时管理员 ======
                    elif t == 'grant_admin':
                        if c not in clients or not is_admin_effective(clients[c]['username']):
                            safe_send(c, {'type': 'error', 'message': '无管理员权限'})
                            continue
                        admin = clients[c]['username']
                        target = (msg.get('target') or '').strip()
                        try:
                            duration = int(msg.get('duration', 30) or 30)
                        except Exception:
                            duration = 30
                        if not target or target == admin:
                            safe_send(c, {'type': 'error', 'message': '无效的授予对象'})
                            continue
                        if target in ADMIN_USERS:
                            safe_send(c, {'type': 'error', 'message': '该用户已是永久管理员'})
                            continue
                        target_ws = None
                        for ws_, info in clients.items():
                            if info['username'] == target:
                                target_ws = ws_
                                break
                        if not target_ws:
                            safe_send(c, {'type': 'error', 'message': f'用户 {target} 不在线'})
                            continue
                        temp_admins[target] = time.time() + duration
                        safe_send(target_ws, {'type': 'admin_granted', 'duration': duration, 'by': admin})
                        safe_send(c, {'type': 'success', 'message': f'已授予 {target} {duration} 秒临时管理员'})
                        broadcast_all({'type': 'system_message', 'message': f'🎖️ {admin} 授予 {target} {duration} 秒临时管理员'})
                        print(f"   [🎖️] {admin} 授予 {target} 临时管理员 {duration}s")

                    # ====== 管理员面板：踢出用户 ======
                    elif t == 'admin_kick':
                        if c not in clients or not is_admin_effective(clients[c]['username']):
                            safe_send(c, {'type': 'error', 'message': '无管理员权限'})
                            continue
                        admin = clients[c]['username']
                        target = (msg.get('target') or '').strip()
                        if not target or target == admin:
                            safe_send(c, {'type': 'error', 'message': '无效的目标'})
                            continue
                        if target in ADMIN_USERS:
                            safe_send(c, {'type': 'error', 'message': '不能踢出管理员'})
                            continue
                        kicked = False
                        for ws_, info in list(clients.items()):
                            if info['username'] == target:
                                if ws_ in plaza_users:
                                    plaza_users.remove(ws_)
                                for rid, room in rooms.items():
                                    if ws_ in room['users']:
                                        del room['users'][ws_]
                                _tok = clients[ws_].get('token')
                                if _tok:
                                    sessions.pop(_tok, None)
                                temp_admins.pop(target, None)
                                safe_send(ws_, {'type': 'force_logout', 'message': f'你被管理员 {admin} 踢出'})
                                del clients[ws_]
                                broadcast_plaza({'type': 'user_leave_plaza', 'username': target, 'plaza_users': get_plaza_users()})
                                safe_send(c, {'type': 'success', 'message': f'已踢出 {target}'})
                                print(f"   [🚫] {admin} 踢出 {target}")
                                kicked = True
                                break
                        if not kicked:
                            safe_send(c, {'type': 'error', 'message': f'用户 {target} 不在线'})

                    # ====== 管理员面板：广场禁言 / 解除 ======
                    elif t == 'admin_mute':
                        if c not in clients or not is_admin_effective(clients[c]['username']):
                            safe_send(c, {'type': 'error', 'message': '无管理员权限'})
                            continue
                        admin = clients[c]['username']
                        target = (msg.get('target') or '').strip()
                        unmute = bool(msg.get('unmute'))
                        if not target:
                            continue
                        if target in ADMIN_USERS:
                            safe_send(c, {'type': 'error', 'message': '不能禁言管理员'})
                            continue
                        if unmute:
                            plaza_muted_users.discard(target)
                            safe_send(c, {'type': 'success', 'message': f'已解除 {target} 禁言'})
                            broadcast_all({'type': 'system_message', 'message': f'🔊 {target} 已解除禁言'})
                        else:
                            plaza_muted_users.add(target)
                            safe_send(c, {'type': 'success', 'message': f'已禁言 {target}'})
                            broadcast_all({'type': 'system_message', 'message': f'🔇 {target} 已被 {admin} 禁言'})

                    # ====== 管理员面板：全网公告 ======
                    elif t == 'global_announcement':
                        if c not in clients or not is_admin_effective(clients[c]['username']):
                            safe_send(c, {'type': 'error', 'message': '无管理员权限'})
                            continue
                        admin = clients[c]['username']
                        text = (msg.get('text') or '').strip()
                        if not text:
                            safe_send(c, {'type': 'error', 'message': '公告内容不能为空'})
                            continue
                        broadcast_all({'type': 'system_message', 'message': f'📢 [{admin}] {text}'})
                        safe_send(c, {'type': 'success', 'message': '公告已发送'})
                        print(f"   [📢] {admin} 发布公告: {text[:30]}")

                    # ====== 创建房间 ======
                    elif t == 'create_room':
                        if c not in clients:
                            continue
                        username = clients[c]['username']
                        user_rooms = 0
                        for rid, info in rooms.items():
                            if info['creator'] == username:
                                user_rooms += 1
                        if user_rooms >= MAX_ROOMS_PER_USER:
                            safe_send(c, {'type': 'error', 'message': f'最多创建{MAX_ROOMS_PER_USER}个房间'})
                            continue
                        room_name = msg.get('roomName', '新房间')
                        room_pwd = msg.get('password', '')
                        global room_counter
                        room_counter += 1
                        room_id = f"R{room_counter:04d}"
                        rooms[room_id] = {
                            'name': room_name,
                            'password': room_pwd,
                            'creator': username,
                            'users': {c: clients[c]},
                            'settings': {'all_mute': False, 'muted_users': []},
                            'created_at': time.strftime('%H:%M:%S')
                        }
                        clients[c]['room_id'] = room_id
                        if c in plaza_users:
                            plaza_users.remove(c)
                        safe_send(c, {'type': 'room_created', 'room_id': room_id, 'room_name': room_name, 'has_password': bool(room_pwd), 'is_creator': True})
                        broadcast_plaza({'type': 'room_list_update', 'rooms': get_room_list()})
                        print(f"   [✓] 创建房间: {room_name} ({room_id}) by {username}")
                    
                    # ====== 加入房间 ======
                    elif t == 'join_room':
                        if c not in clients:
                            continue
                        room_id = msg.get('roomId')
                        pwd = msg.get('password', '')
                        username = clients[c]['username']
                        is_admin = is_admin_effective(username)
                        if room_id not in rooms:
                            safe_send(c, {'type': 'error', 'message': '房间不存在'})
                            continue
                        room = rooms[room_id]
                        if room['password'] and room['password'] != pwd:
                            if not is_admin:
                                safe_send(c, {'type': 'error', 'message': '密码错误'})
                                continue
                        room['users'][c] = clients[c]
                        clients[c]['room_id'] = room_id
                        if c in plaza_users:
                            plaza_users.remove(c)
                        safe_send(c, {
                            'type': 'joined_room',
                            'room_id': room_id,
                            'room_name': room['name'],
                            'is_creator': username == room['creator'],
                            'is_admin': is_admin,
                            'room_settings': room['settings'],
                            'room_users': get_room_users(room_id)
                        })
                        broadcast_room(room_id, {'type': 'user_join_room', 'username': username, 'room_users': get_room_users(room_id)}, c)
                        print(f"   [✓] 加入房间: {username} -> {room['name']}")
                    
                    # ====== 离开房间 ======
                    elif t == 'leave_room':
                        if c not in clients:
                            continue
                        if clients[c]['room_id']:
                            old_room = clients[c]['room_id']
                            if old_room in rooms:
                                name = clients[c]['username']
                                if rooms[old_room]['creator'] == name:
                                    broadcast_room(old_room, {'type': 'room_disbanded', 'message': '房主离开，房间解散'})
                                    for ws in list(rooms[old_room]['users'].keys()):
                                        if ws in clients:
                                            clients[ws]['room_id'] = None
                                            plaza_users.add(ws)
                                            safe_send(ws, {'type': 'back_to_plaza'})
                                    del rooms[old_room]
                                    broadcast_plaza({'type': 'room_list_update', 'rooms': get_room_list()})
                                else:
                                    del rooms[old_room]['users'][c]
                                    clients[c]['room_id'] = None
                                    plaza_users.add(c)
                                    broadcast_room(old_room, {'type': 'user_leave_room', 'username': name, 'room_users': get_room_users(old_room)})
                                    safe_send(c, {'type': 'back_to_plaza'})
                    
                    # ====== 广场消息 ======
                    elif t == 'plaza_message':
                        if c not in clients or c not in plaza_users:
                            continue
                        sender = clients[c]['username']
                        is_admin = is_admin_effective(sender)
                        if not is_admin and sender in plaza_muted_users:
                            safe_send(c, {'type': 'error', 'message': '你已被禁言'})
                            continue
                        text = msg.get('text', '')
                        if len(text) > RATE_LIMIT['max_message_length']:
                            safe_send(c, {'type': 'error', 'message': '消息过长'})
                            continue
                        data = {
                            'text': text,
                            'sender': sender,
                            'gender': clients[c].get('gender', '未知'),
                            'timestamp': time.strftime('%H:%M:%S'),
                            'is_admin': is_admin
                        }
                        broadcast_plaza({'type': 'plaza_message', 'message': data}, c)
                        print(f"   [💬] [广场] {sender}: {text[:30]}")
                    
                    # ====== 房间消息 ======
                    elif t == 'room_message':
                        if c not in clients or not clients[c]['room_id']:
                            continue
                        room_id = clients[c]['room_id']
                        if room_id not in rooms:
                            continue
                        room = rooms[room_id]
                        sender = clients[c]['username']
                        is_creator = sender == room['creator']
                        is_admin = is_admin_effective(sender)
                        if not is_admin:
                            if room['settings'].get('all_mute', False) and not is_creator:
                                safe_send(c, {'type': 'error', 'message': '全员禁言中'})
                                continue
                            if sender in room['settings'].get('muted_users', []):
                                safe_send(c, {'type': 'error', 'message': '你已被禁言'})
                                continue
                        text = msg.get('text', '')
                        if len(text) > RATE_LIMIT['max_message_length']:
                            safe_send(c, {'type': 'error', 'message': '消息过长'})
                            continue
                        data = {
                            'text': text,
                            'sender': sender,
                            'gender': clients[c].get('gender', '未知'),
                            'timestamp': time.strftime('%H:%M:%S'),
                            'is_creator': is_creator,
                            'is_admin': is_admin
                        }
                        broadcast_room(room_id, {'type': 'room_message', 'message': data}, c)
                        print(f"   [💬] [{room['name']}] {sender}: {text[:30]}")
                    
                    # ====== 私聊消息 ======
                    elif t == 'private_message':
                        if c not in clients:
                            continue
                        sender = clients[c]['username']
                        target = msg.get('target')
                        text = msg.get('text', '')
                        if not target:
                            continue
                        target_ws = None
                        for ws, info in clients.items():
                            if info['username'] == target:
                                target_ws = ws
                                break
                        if target_ws:
                            data = {
                                'type': 'private_message',
                                'from': sender,
                                'text': text,
                                'timestamp': time.strftime('%H:%M:%S')
                            }
                            safe_send(target_ws, data)
                            safe_send(c, {'type': 'private_message_sent', 'to': target, 'text': text})
                            print(f"   [💬] [私聊] {sender} -> {target}: {text[:30]}")
                        else:
                            safe_send(c, {'type': 'error', 'message': f'用户 {target} 不在线'})
                    
                    # ====== 分块上传：开始 ======
                    elif t == 'upload_start':
                        if c not in clients:
                            continue
                        tid = msg.get('id')
                        kind = msg.get('kind')
                        total = int(msg.get('total', 0) or 0)
                        meta = msg.get('meta', {}) or {}
                        if not tid or kind not in ('image', 'video', 'file'):
                            continue
                        if total <= 0 or total > RATE_LIMIT['max_file_size']:
                            safe_send(c, {'type': 'error', 'message': '文件过大（超过上限）'})
                            continue
                        if len(json.dumps(meta, ensure_ascii=False)) > RATE_LIMIT['max_meta_len']:
                            safe_send(c, {'type': 'error', 'message': '文件信息异常，请重试'})
                            continue
                        if tid in transfers:
                            safe_send(c, {'type': 'error', 'message': '上传编号冲突，请重试'})
                            continue
                        with LIMIT_LOCK:
                            user_transfers = [x for x in transfers.values() if x.get('client') is c]
                            if len(user_transfers) >= RATE_LIMIT['max_transfers_per_user'] or len(transfers) >= RATE_LIMIT['max_total_transfers']:
                                safe_send(c, {'type': 'error', 'message': '同时上传的任务过多，请稍后再试'})
                                continue
                            transfers[tid] = {
                                'kind': kind, 'meta': meta, 'total': total,
                                'chunks': [], 'received': 0,
                                'sender': clients[c]['username'], 'room_id': clients[c].get('room_id'),
                                'client': c, 'last_active': time.time()
                            }

                    # ====== 分块上传：数据块 ======
                    elif t == 'upload_chunk':
                        tid = msg.get('id')
                        data = msg.get('data', '')
                        tr = transfers.get(tid)
                        if not tr or tr.get('client') is not c:
                            continue
                        if not isinstance(data, str) or len(data) == 0 or len(data) > UPLOAD_CHUNK + 4096:
                            transfers.pop(tid, None)
                            safe_send(c, {'type': 'error', 'message': '分块数据异常，已取消上传'})
                            continue
                        seq = int(msg.get('seq', len(tr['chunks'])))
                        # 同一连接内 TCP 有序：分块必须按序到达；seq 小于已收数视为重复块，跳过
                        if seq < len(tr['chunks']):
                            continue
                        if seq > len(tr['chunks']):
                            # 出现空洞：标记缺失，upload_end 时整体拒绝
                            tr['hole'] = True
                        tr['chunks'].append(data)
                        tr['received'] += len(data)
                        tr['last_active'] = time.time()
                        if tr['received'] > RATE_LIMIT['max_file_size']:
                            transfers.pop(tid, None)
                            safe_send(c, {'type': 'error', 'message': '文件超过上限，已取消'})
                            continue

                    # ====== 分块上传：完成 ======
                    elif t == 'upload_end':
                        tid = msg.get('id')
                        tr = transfers.pop(tid, None)
                        if not tr or tr.get('client') is not c:
                            continue
                        if tr.get('hole') or not tr['chunks']:
                            safe_send(c, {'type': 'upload_result', 'id': tid, 'ok': False, 'message': '文件分块不完整，请重试'})
                            continue
                        full = ''.join(tr['chunks'])
                        if len(full) > RATE_LIMIT['max_file_size'] or len(full) != tr['total']:
                            safe_send(c, {'type': 'upload_result', 'id': tid, 'ok': False, 'message': '文件传输不完整，请重试'})
                            continue
                        kind = tr['kind']; meta = tr['meta']; sender = tr['sender']; room_id = tr['room_id']
                        is_admin = is_admin_effective(sender)
                        gender = clients[c].get('gender', '未知') if c in clients else '未知'
                        ts = time.strftime('%H:%M:%S')
                        if kind == 'image':
                            mmeta = {'imageName': meta.get('name', 'image.jpg'), 'imageMime': meta.get('mime', 'image/jpeg'), 'sender': sender, 'gender': gender, 'timestamp': ts, 'is_admin': is_admin}
                        elif kind == 'video':
                            mmeta = {'videoName': meta.get('name', 'video.webm'), 'videoMime': meta.get('mime', 'video/webm'), 'sender': sender, 'gender': gender, 'timestamp': ts, 'is_admin': is_admin}
                        else:
                            mmeta = {'fileName': meta.get('name', 'file'), 'fileSize': meta.get('size', len(full)), 'fileType': meta.get('mime', 'application/octet-stream'), 'sender': sender, 'gender': gender, 'timestamp': ts, 'is_admin': is_admin}
                        deliver_media_stream(room_id, kind, mmeta, full, sender, c)
                        safe_send(c, {'type': 'upload_result', 'id': tid, 'ok': True, 'message': '发送成功'})
                        print(f"   [📤] {sender} 上传{ {'image':'图片','video':'视频','file':'文件'}[kind] }: {meta.get('name','')} ({len(full)} bytes, {len(full)//UPLOAD_CHUNK+1} 块)")

                    # ====== 分块上传：取消 ======
                    elif t == 'upload_cancel':
                        tid = msg.get('id')
                        tr = transfers.get(tid)
                        if tr and tr.get('client') is c:
                            transfers.pop(tid, None)
                            safe_send(c, {'type': 'upload_result', 'id': tid, 'ok': False, 'message': '已取消上传'})
                    
                    # ====== 房间操作 ======
                    elif t == 'room_action':
                        if c not in clients:
                            continue
                        room_id = clients[c]['room_id']
                        if not room_id or room_id not in rooms:
                            continue
                        room = rooms[room_id]
                        act = msg.get('action')
                        target = msg.get('target')
                        username = clients[c]['username']
                        is_admin = is_admin_effective(username)
                        if not is_admin and username != room['creator']:
                            safe_send(c, {'type': 'error', 'message': '只有房主或管理员可以操作'})
                            continue
                        if act == 'set_all_mute':
                            room['settings']['all_mute'] = msg.get('value', False)
                            broadcast_room(room_id, {'type': 'room_settings_update', 'settings': room['settings']})
                        elif act == 'mute_user':
                            if target and target not in room['settings']['muted_users']:
                                room['settings']['muted_users'].append(target)
                                broadcast_room(room_id, {'type': 'room_settings_update', 'settings': room['settings']})
                                safe_send(c, {'type': 'success', 'message': f'已禁言 {target}'})
                        elif act == 'unmute_user':
                            if target and target in room['settings']['muted_users']:
                                room['settings']['muted_users'].remove(target)
                                broadcast_room(room_id, {'type': 'room_settings_update', 'settings': room['settings']})
                                safe_send(c, {'type': 'success', 'message': f'已解除 {target} 的禁言'})
                        elif act == 'kick_user':
                            if target:
                                for ws, info in list(room['users'].items()):
                                    if info['username'] == target:
                                        clients[ws]['room_id'] = None
                                        plaza_users.add(ws)
                                        del room['users'][ws]
                                        safe_send(ws, {'type': 'kicked_from_room', 'message': f'你被{"管理员" if is_admin else "房主"} {username} 踢出'})
                                        safe_send(ws, {'type': 'back_to_plaza'})
                                        break
                                broadcast_room(room_id, {'type': 'user_leave_room', 'username': target, 'room_users': get_room_users(room_id)})
                                safe_send(c, {'type': 'success', 'message': f'已踢出 {target}'})
                    
                    # ====== 心跳 ======
                    elif t == 'ping':
                        safe_send(c, {'type': 'pong'})
                        
                except Exception as e:
                    print(f"   ❌ 错误: {e}")
                    break
        else:
            # 普通 HTTP 请求：/health 供平台健康检查探活，其余返回 client.html
            if is_health:
                body = b'OK'
                c.sendall((
                    "HTTP/1.1 200 OK\r\n"
                    "Content-Type: text/plain; charset=utf-8\r\n"
                    "Content-Length: " + str(len(body)) + "\r\n"
                    "Connection: close\r\n\r\n"
                ).encode() + (b'' if method == 'HEAD' else body))
            else:
                try:
                    with open(os.path.join(BASE_DIR, 'client.html'), 'rb') as f:
                        html = f.read()
                except:
                    html = b'<h1>client.html not found</h1>'
                c.sendall((
                    "HTTP/1.1 200 OK\r\n"
                    "Content-Type: text/html; charset=utf-8\r\n"
                    "Content-Length: " + str(len(html)) + "\r\n"
                    "Connection: close\r\n\r\n"
                ).encode() + (b'' if method == 'HEAD' else html))
            c.close()
    except:
        pass
    finally:
        # ★★★ 连接数-1（线程安全，关键！）★★★
        if counted:
            dec_connection(client_ip)
        # 清理该连接未完成的上传，防止内存残留
        for t in list(transfers.keys()):
            if transfers[t].get('client') is c:
                transfers.pop(t, None)
        if c in clients:
            name = clients[c]['username']
            rid = clients[c].get('room_id')
            if rid and rid in rooms:
                if rooms[rid]['creator'] == name:
                    broadcast_room(rid, {'type': 'room_disbanded', 'message': '房主离开，房间解散'})
                    for ws in list(rooms[rid]['users'].keys()):
                        if ws in clients:
                            clients[ws]['room_id'] = None
                            plaza_users.add(ws)
                            safe_send(ws, {'type': 'back_to_plaza'})
                    del rooms[rid]
                    broadcast_plaza({'type': 'room_list_update', 'rooms': get_room_list()})
                else:
                    if rid in rooms and c in rooms[rid]['users']:
                        del rooms[rid]['users'][c]
                        broadcast_room(rid, {'type': 'user_leave_room', 'username': name, 'room_users': get_room_users(rid)})
            else:
                if c in plaza_users:
                    plaza_users.remove(c)
                    broadcast_plaza({'type': 'user_leave_plaza', 'username': name, 'plaza_users': get_plaza_users()})
            if c in clients:
                del clients[c]
            temp_admins.pop(name, None)  # 断开时清理临时管理员资格
            print(f"   [✓] 离开: {name}")
        try:
            c.close()
        except:
            pass

# ========== 启动服务器 ==========
shutdown_requested = False

def _handle_sigterm(signum, frame):
    """收到 SIGTERM（如 Koyeb 关闭/重启服务）时优雅退出。"""
    global shutdown_requested
    shutdown_requested = True

signal.signal(signal.SIGTERM, _handle_sigterm)

server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
server.bind(('0.0.0.0', PORT))
server.listen(100)
server.settimeout(1.0)  # 定期唤醒 accept，以便及时响应 SIGTERM

ip = get_local_ip()

print("=" * 55)
print(f"   📡 本机: http://localhost:{PORT}")
print(f"   📡 局域网: http://{ip}:{PORT}")
print("=" * 55)
print("   👑 管理员: " + " / ".join(ADMIN_USERS) + " (默认密码可用 MOYU_ADMIN_PASSWORD 环境变量修改)")
print("   👥 最大在线人数: " + str(MAX_USERS))
print("=" * 55)
print("   📖 服务端命令 (直接输入):")
print("     list          - 查看在线用户")
print("     rooms         - 查看所有房间")
print("     ban 用户名    - 踢出用户")
print("     mute 用户名   - 禁言用户（广场）")
print("     unmute 用户名 - 解除禁言")
print("     say 消息      - 发送系统公告")
print("     status        - 服务器状态")
print("     blocklist     - 查看被封禁IP")
print("     unblock IP    - 解封IP")
print("     banip IP      - 封禁IP（1小时）")
print("     banip_perm IP - 永久封禁IP")
print("     cleanup       - 手动清理过期数据")
print("     help          - 帮助")
print("     exit          - 退出")
print("=" * 55)

# ★★★ 启动内存清理线程 ★★★
threading.Thread(target=clean_expired_records, daemon=True).start()

# ★★★ 启动命令行线程 ★★★
threading.Thread(target=console_thread, daemon=True).start()

try:
    while not shutdown_requested:
        try:
            c, addr = server.accept()
        except socket.timeout:
            continue
        except OSError:
            if shutdown_requested:
                break
            raise
        threading.Thread(target=handle_client, args=(c, addr), daemon=True).start()
except KeyboardInterrupt:
    pass
finally:
    print("\n   ⏹️  服务器已停止")
    try:
        server.close()
    except Exception:
        pass