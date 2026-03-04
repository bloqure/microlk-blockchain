import hashlib
import json
import time
import sqlite3
import threading
import os
import secrets
from urllib.parse import urlparse
from collections import defaultdict, deque
import requests
from flask import Flask, jsonify, request, send_from_directory, redirect
from flask_cors import CORS
from ecdsa import SigningKey, VerifyingKey, SECP256k1
from nacl.signing import SigningKey as NaClSigningKey, VerifyKey as NaClVerifyKey
from nacl.encoding import HexEncoder
from werkzeug.security import generate_password_hash, check_password_hash


class SimpleRateLimiter:
    def __init__(self):
        self.hits = defaultdict(deque)
        self.lock = threading.Lock()

    def allow(self, key: str, limit: int, window_sec: int) -> bool:
        now = time.time()
        with self.lock:
            q = self.hits[key]
            while q and q[0] < now - window_sec:
                q.popleft()
            if len(q) >= limit:
                return False
            q.append(now)
            return True


class MicrolkBlockchain:
    def __init__(self):
        self.db_lock = threading.Lock()
        self.init_db()
        self.pending_transactions = []
        self.current_shares = {}
        self.TARGET_BLOCK_TIME = 60
        self.RETARGET_INTERVAL = 10
        self.net_esp_diff = "0000"
        self.net_cpu_diff = "0000"
        self.pool_esp_diff = "00"
        self.pool_cpu_diff = "00"
        self.total_mined = 0.0
        self.cpu_iterations = 50000
        self.peers = set()
        self.peer_meta = {}
        self.peer_lock = threading.Lock()
        self.load_state()

    def init_db(self):
        with self.db_lock:
            conn = sqlite3.connect("microlk.db")
            c = conn.cursor()
            c.execute("CREATE TABLE IF NOT EXISTS blocks (block_index INTEGER PRIMARY KEY, data TEXT)")
            c.execute("CREATE TABLE IF NOT EXISTS state (key TEXT PRIMARY KEY, value TEXT)")
            c.execute("CREATE TABLE IF NOT EXISTS miner_stats (address TEXT PRIMARY KEY, earned REAL)")
            c.execute("""
                CREATE TABLE IF NOT EXISTS wallets (
                    wallet_id TEXT PRIMARY KEY,
                    password_hash TEXT NOT NULL,
                    private_key TEXT NOT NULL,
                    public_key TEXT NOT NULL,
                    address TEXT NOT NULL UNIQUE,
                    nonce INTEGER NOT NULL DEFAULT 0,
                    created_at REAL NOT NULL
                )
            """)
            c.execute("CREATE TABLE IF NOT EXISTS mempool (txid TEXT PRIMARY KEY, data TEXT NOT NULL)")

            c.execute("PRAGMA table_info(wallets)")
            cols = [r[1] for r in c.fetchall()]
            if "nonce" not in cols:
                c.execute("ALTER TABLE wallets ADD COLUMN nonce INTEGER NOT NULL DEFAULT 0")

            conn.commit()
            conn.close()

    def get_chain(self):
        with self.db_lock:
            conn = sqlite3.connect("microlk.db")
            c = conn.cursor()
            c.execute("SELECT data FROM blocks ORDER BY block_index ASC")
            chain = [json.loads(row[0]) for row in c.fetchall()]
            conn.close()
            return chain

    def load_state(self):
        chain = self.get_chain()
        with self.db_lock:
            conn = sqlite3.connect("microlk.db")
            c = conn.cursor()
            c.execute("SELECT value FROM state WHERE key='total_mined'")
            r = c.fetchone()
            self.total_mined = float(r[0]) if r else 0.0

            c.execute("SELECT value FROM state WHERE key='cpu_iterations'")
            r = c.fetchone()
            self.cpu_iterations = int(r[0]) if r else 50000

            c.execute("SELECT data FROM mempool ORDER BY rowid ASC")
            self.pending_transactions = [json.loads(row[0]) for row in c.fetchall()]

            c.execute("SELECT value FROM state WHERE key='peers'")
            r = c.fetchone()
            if r and r[0]:
                try:
                    peers = json.loads(r[0])
                    self.peers = {p for p in peers if isinstance(p, str)}
                except Exception:
                    self.peers = set()

            c.execute("SELECT value FROM state WHERE key='peer_meta'")
            r = c.fetchone()
            if r and r[0]:
                try:
                    meta = json.loads(r[0])
                    self.peer_meta = meta if isinstance(meta, dict) else {}
                except Exception:
                    self.peer_meta = {}
            conn.close()

        if len(chain) == 0:
            self.create_block(0, "0", "GENESIS", "MLK_TEAM_WALLET", 10_000_000)
        else:
            updated = False
            for b in chain:
                if "hash" not in b:
                    b["hash"] = self.block_hash(b)
                    updated = True
            if updated:
                with self.db_lock:
                    conn = sqlite3.connect("microlk.db")
                    c = conn.cursor()
                    for b in chain:
                        c.execute("UPDATE blocks SET data=? WHERE block_index=?", (json.dumps(b), b["index"]))
                    conn.commit()
                    conn.close()

    def save_state(self):
        with self.db_lock:
            conn = sqlite3.connect("microlk.db")
            c = conn.cursor()
            c.execute("REPLACE INTO state (key, value) VALUES ('total_mined', ?)", (str(self.total_mined),))
            c.execute("REPLACE INTO state (key, value) VALUES ('cpu_iterations', ?)", (str(self.cpu_iterations),))
            c.execute("REPLACE INTO state (key, value) VALUES ('peers', ?)", (json.dumps(sorted(list(self.peers))),))
            c.execute("REPLACE INTO state (key, value) VALUES ('peer_meta', ?)", (json.dumps(self.peer_meta),))
            conn.commit()
            conn.close()

    def adjust_difficulty(self):
        chain = self.get_chain()
        if len(chain) % self.RETARGET_INTERVAL == 0 and len(chain) >= self.RETARGET_INTERVAL:
            actual_time = chain[-1]["timestamp"] - chain[-self.RETARGET_INTERVAL]["timestamp"]
            expected = self.TARGET_BLOCK_TIME * self.RETARGET_INTERVAL
            actual_time = max(expected / 4, min(actual_time, expected * 4))
            self.cpu_iterations = max(10_000, int(self.cpu_iterations * (expected / actual_time)))

    def distribute_pool_rewards(self, total_reward):
        total_shares = sum(self.current_shares.values())
        if total_shares == 0:
            return

        with self.db_lock:
            conn = sqlite3.connect("microlk.db")
            c = conn.cursor()
            for miner, points in self.current_shares.items():
                reward = (points / total_shares) * total_reward
                if reward > 0:
                    self.add_pending_tx(
                        {
                            "txid": hashlib.sha256(f"POOL_{miner}_{time.time()}".encode()).hexdigest(),
                            "sender": "MICROLK_POOL",
                            "recipient": miner,
                            "amount": round(reward, 4),
                            "fee": 0,
                            "timestamp": time.time(),
                        }
                    )
                    c.execute("SELECT earned FROM miner_stats WHERE address=?", (miner,))
                    res = c.fetchone()
                    c.execute(
                        "REPLACE INTO miner_stats (address, earned) VALUES (?, ?)",
                        (miner, (float(res[0]) if res else 0.0) + reward),
                    )
            conn.commit()
            conn.close()

        self.current_shares = {}

    def block_hash(self, block: dict) -> str:
        payload = {
            "index": block["index"],
            "timestamp": block["timestamp"],
            "transactions": block["transactions"],
            "nonce": block["nonce"],
            "previous_hash": block["previous_hash"],
            "miner_type": block["miner_type"],
            "miner_address": block.get("miner_address", ""),
            "block_reward": block["block_reward"],
        }
        return hashlib.sha256(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()).hexdigest()

    def tx_exists(self, txid: str) -> bool:
        if any(tx.get("txid") == txid for tx in self.pending_transactions):
            return True
        for b in self.get_chain():
            if any(tx.get("txid") == txid for tx in b.get("transactions", [])):
                return True
        return False

    def validate_pending_transaction(self, tx: dict) -> bool:
        # Keep pool/faucet/reward tx compatible with ESP32/Arduino mining flow.
        if tx.get("sender") in ("MICROLK_POOL", "MICROLK_FAUCET"):
            return True

        required = ["sender", "recipient", "amount", "fee", "nonce", "public_key", "signature", "txid"]
        if any(k not in tx for k in required):
            return False
        if not valid_address(tx.get("sender")) or not valid_address(tx.get("recipient")):
            return False

        try:
            amount = float(tx.get("amount"))
            fee = float(tx.get("fee"))
            nonce = int(tx.get("nonce"))
            public_key = tx.get("public_key")
            signature = tx.get("signature")
            msg = f"{tx['sender']}|{tx['recipient']}|{amount:.8f}|{fee:.8f}|{nonce}"
            vk = VerifyingKey.from_string(bytes.fromhex(public_key), curve=SECP256k1)
            if not vk.verify(bytes.fromhex(signature), msg.encode()):
                return False
        except Exception:
            return False

        expected_txid = hashlib.sha256(f"{msg}|{tx.get('signature')}".encode()).hexdigest()
        return tx.get("txid") == expected_txid

    def add_pending_tx(self, tx: dict):
        if self.tx_exists(tx.get("txid", "")):
            return False
        self.pending_transactions.append(tx)
        with self.db_lock:
            conn = sqlite3.connect("microlk.db")
            conn.execute("INSERT OR REPLACE INTO mempool (txid, data) VALUES (?, ?)", (tx["txid"], json.dumps(tx)))
            conn.commit()
            conn.close()
        return True

    def clear_mempool(self):
        with self.db_lock:
            conn = sqlite3.connect("microlk.db")
            conn.execute("DELETE FROM mempool")
            conn.commit()
            conn.close()
        self.pending_transactions = []

    def normalize_peer(self, peer: str) -> str:
        if not isinstance(peer, str):
            return ""
        peer = peer.strip().rstrip("/")
        if not peer:
            return ""
        if not peer.startswith("http://") and not peer.startswith("https://"):
            peer = f"http://{peer}"
        try:
            parsed = urlparse(peer)
            if not parsed.scheme or not parsed.netloc:
                return ""
        except Exception:
            return ""
        return f"{parsed.scheme}://{parsed.netloc}"

    def add_peer(self, peer: str) -> bool:
        n = self.normalize_peer(peer)
        if not n:
            return False
        with self.peer_lock:
            before = len(self.peers)
            self.peers.add(n)
            self.peer_meta.setdefault(n, {"ok": 0, "fail": 0, "strikes": 0, "last_ok": 0, "last_fail": 0, "ban_until": 0, "node_id": "", "last_reason": ""})
            changed = len(self.peers) != before
        if changed:
            self.save_state()
        return True

    def remove_peer(self, peer: str) -> bool:
        n = self.normalize_peer(peer)
        if not n:
            return False
        removed = False
        with self.peer_lock:
            if n in self.peers:
                self.peers.remove(n)
                removed = True
            self.peer_meta.pop(n, None)
        if removed:
            self.save_state()
        return removed

    def peer_allowed(self, peer: str) -> bool:
        with self.peer_lock:
            meta = self.peer_meta.get(peer, {})
            return float(meta.get("ban_until", 0)) <= time.time()

    def mark_peer_success(self, peer: str, node_id: str = ""):
        with self.peer_lock:
            m = self.peer_meta.setdefault(peer, {"ok": 0, "fail": 0, "strikes": 0, "last_ok": 0, "last_fail": 0, "ban_until": 0, "node_id": "", "last_reason": ""})
            m["ok"] = int(m.get("ok", 0)) + 1
            m["last_ok"] = time.time()
            m["ban_until"] = 0
            m["strikes"] = max(0, int(m.get("strikes", 0)) - 1)
            if node_id:
                m["node_id"] = node_id

    def mark_peer_failure(self, peer: str, weight: int = 1, reason: str = ""):
        with self.peer_lock:
            m = self.peer_meta.setdefault(peer, {"ok": 0, "fail": 0, "strikes": 0, "last_ok": 0, "last_fail": 0, "ban_until": 0, "node_id": "", "last_reason": ""})
            m["fail"] = int(m.get("fail", 0)) + 1
            m["last_fail"] = time.time()
            m["strikes"] = int(m.get("strikes", 0)) + max(1, int(weight))
            m["last_reason"] = reason or "unknown"

            s = int(m.get("strikes", 0))
            if s >= 24:
                m["ban_until"] = time.time() + (P2P_BAN_SECONDS * 10)
            elif s >= 12:
                m["ban_until"] = time.time() + (P2P_BAN_SECONDS * 3)
            elif s >= 6:
                m["ban_until"] = time.time() + P2P_BAN_SECONDS

    def peer_status(self) -> list:
        now = time.time()
        with self.peer_lock:
            out = []
            for p in sorted(list(self.peers)):
                m = self.peer_meta.get(p, {})
                out.append(
                    {
                        "peer": p,
                        "ok": int(m.get("ok", 0)),
                        "fail": int(m.get("fail", 0)),
                        "last_ok": float(m.get("last_ok", 0)),
                        "last_fail": float(m.get("last_fail", 0)),
                        "strikes": int(m.get("strikes", 0)),
                        "last_reason": m.get("last_reason", ""),
                        "node_id": m.get("node_id", ""),
                        "banned": float(m.get("ban_until", 0)) > now,
                        "ban_until": float(m.get("ban_until", 0)),
                    }
                )
            return out

    def _leading_zero_nibbles(self, h: str) -> int:
        if not isinstance(h, str):
            return 0
        n = 0
        for ch in h:
            if ch == "0":
                n += 1
            else:
                break
        return n

    def chain_score(self, chain: list) -> int:
        score = 0
        for b in chain:
            score += self._leading_zero_nibbles(b.get("hash", ""))
        return score

    def validate_block_pow(self, block: dict) -> bool:
        miner_type = block.get("miner_type")
        if miner_type == "GENESIS":
            return True
        try:
            guess = f"{block['previous_hash']}{int(block['index'])}{int(block['nonce'])}".encode()
        except Exception:
            return False

        if miner_type == "CPU":
            h = hashlib.sha256(
                hashlib.pbkdf2_hmac("sha256", hashlib.sha256(guess).digest(), b"mlk_salt", self.cpu_iterations)
            ).hexdigest()
            return h.startswith(self.net_cpu_diff)
        if miner_type == "ESP":
            h = hashlib.sha256(guess).hexdigest()
            return h.startswith(self.net_esp_diff)
        return False

    def validate_chain_data(self, chain: list) -> bool:
        if not isinstance(chain, list) or len(chain) == 0:
            return False
        for i, block in enumerate(chain):
            if not isinstance(block, dict):
                return False
            if block.get("index") != i:
                return False
            if i > 0:
                prev = chain[i - 1]
                prev_hash = prev.get("hash") or self.block_hash(prev)
                if block.get("previous_hash") != prev_hash:
                    return False
                if float(block.get("timestamp", 0)) < float(prev.get("timestamp", 0)):
                    return False
            if block.get("hash") != self.block_hash(block):
                return False
            if not self.validate_block_pow(block):
                return False
        return True

    def replace_chain(self, new_chain: list) -> bool:
        if not self.validate_chain_data(new_chain):
            return False
        current = self.get_chain()
        new_key = (len(new_chain), self.chain_score(new_chain))
        old_key = (len(current), self.chain_score(current))
        if new_key <= old_key:
            return False

        with self.db_lock:
            conn = sqlite3.connect("microlk.db")
            c = conn.cursor()
            c.execute("DELETE FROM blocks")
            for b in new_chain:
                c.execute("INSERT INTO blocks (block_index, data) VALUES (?, ?)", (b["index"], json.dumps(b)))
            conn.commit()
            conn.close()

        self.pending_transactions = []
        self.clear_mempool()
        mined = 0.0
        for b in new_chain:
            if b.get("miner_type") != "GENESIS":
                mined += float(b.get("block_reward", 0))
        self.total_mined = mined
        self.save_state()
        return True

    def create_block(self, nonce, previous_hash, miner_type, miner_address, base_reward):
        unique = {}
        for tx in self.pending_transactions:
            txid = tx.get("txid")
            if not txid or txid in unique:
                continue
            if self.validate_pending_transaction(tx):
                unique[txid] = tx
        self.pending_transactions = list(unique.values())

        total_reward = base_reward + sum(tx.get("fee", 0) for tx in self.pending_transactions)
        if miner_type != "GENESIS":
            self.distribute_pool_rewards(total_reward)

        block = {
            "index": len(self.get_chain()),
            "timestamp": time.time(),
            "transactions": self.pending_transactions,
            "nonce": nonce,
            "previous_hash": previous_hash,
            "miner_type": miner_type,
            "miner_address": miner_address,
            "block_reward": total_reward,
        }
        block["hash"] = self.block_hash(block)

        with self.db_lock:
            conn = sqlite3.connect("microlk.db")
            conn.execute("INSERT INTO blocks (block_index, data) VALUES (?, ?)", (block["index"], json.dumps(block)))
            conn.commit()
            conn.close()

        if miner_type != "GENESIS":
            self.total_mined += base_reward

        self.clear_mempool()
        self.adjust_difficulty()
        self.save_state()

        if miner_type != "GENESIS":
            ann = {
                "block": block,
                "source_node": NODE_ID,
                "source_pubkey": NODE_SIGN_PK_HEX,
                "signature": p2p_announce_sig("block", block.get("hash", ""), NODE_ID),
            }
            threading.Thread(
                target=broadcast_to_peers,
                args=("/api/p2p/new_block", ann),
                daemon=True,
            ).start()

        return block


def get_request_ip():
    forwarded = request.headers.get("X-Forwarded-For", "").split(",")[0].strip()
    return forwarded or request.remote_addr or "unknown"


def valid_address(addr: str) -> bool:
    return isinstance(addr, str) and addr.startswith("MLK_") and 12 <= len(addr) <= 80


def hash_password(password: str) -> str:
    return generate_password_hash(password)


def verify_password(stored_hash: str, password: str) -> bool:
    try:
        if stored_hash.startswith("pbkdf2:") or stored_hash.startswith("scrypt:"):
            return check_password_hash(stored_hash, password)
        # backward compatibility for old sha256 rows
        return stored_hash == hashlib.sha256(password.encode()).hexdigest()
    except Exception:
        return False


def create_session(wallet_id: str, address: str) -> str:
    token = secrets.token_urlsafe(32)
    with session_lock:
        wallet_sessions[token] = {
            "wallet_id": wallet_id,
            "address": address,
            "exp": time.time() + SESSION_TTL,
        }
    return token


def validate_session(token: str, wallet_id: str, address: str) -> bool:
    if not token:
        return False
    with session_lock:
        sess = wallet_sessions.get(token)
        if not sess:
            return False
        if sess["exp"] < time.time():
            wallet_sessions.pop(token, None)
            return False
        if sess["wallet_id"] != wallet_id or sess["address"] != address:
            return False
        sess["exp"] = time.time() + SESSION_TTL
        return True


def peer_list_snapshot():
    with bc.peer_lock:
        return sorted(list(bc.peers))


def p2p_headers():
    headers = {}
    if P2P_SHARED_TOKEN:
        headers["X-P2P-Token"] = P2P_SHARED_TOKEN
    return headers


def load_or_create_node_keys():
    global NODE_SIGN_SK_HEX, NODE_SIGN_PK_HEX

    if os.path.exists(NODE_KEY_FILE):
        try:
            with open(NODE_KEY_FILE, "r", encoding="utf-8") as f:
                k = json.load(f)
            NODE_SIGN_SK_HEX = (k.get("private_key") or "").strip()
            NODE_SIGN_PK_HEX = (k.get("public_key") or "").strip()
            if NODE_SIGN_SK_HEX and NODE_SIGN_PK_HEX:
                return
        except Exception:
            pass

    sk = NaClSigningKey.generate()
    NODE_SIGN_SK_HEX = sk.encode(encoder=HexEncoder).decode()
    NODE_SIGN_PK_HEX = sk.verify_key.encode(encoder=HexEncoder).decode()
    with open(NODE_KEY_FILE, "w", encoding="utf-8") as f:
        json.dump({"private_key": NODE_SIGN_SK_HEX, "public_key": NODE_SIGN_PK_HEX, "node_id": NODE_ID}, f)


def p2p_announce_sig(kind: str, obj_hash: str, source_id: str) -> str:
    if not NODE_SIGN_SK_HEX:
        return ""
    msg = f"{kind}|{obj_hash}|{source_id}".encode()
    sk = NaClSigningKey(bytes.fromhex(NODE_SIGN_SK_HEX))
    return sk.sign(msg).signature.hex()


def p2p_verify_sig(kind: str, obj_hash: str, source_id: str, signature_hex: str, pubkey_hex: str) -> bool:
    try:
        msg = f"{kind}|{obj_hash}|{source_id}".encode()
        vk = NaClVerifyKey(bytes.fromhex(pubkey_hex))
        vk.verify(msg, bytes.fromhex(signature_hex))
        return True
    except Exception:
        return False


def p2p_auth_ok() -> bool:
    if not P2P_SHARED_TOKEN:
        return True
    return request.headers.get("X-P2P-Token", "") == P2P_SHARED_TOKEN


def admin_auth_ok() -> bool:
    if not admin_token:
        return True
    return request.headers.get("X-Admin-Token", "") == admin_token


def peer_allowed_by_policy(peer: str) -> bool:
    if not P2P_ALLOWED_PEERS:
        return True
    return peer in P2P_ALLOWED_PEERS


def load_bootstrap_peers():
    if not P2P_BOOTSTRAP_FILE:
        return
    if not os.path.exists(P2P_BOOTSTRAP_FILE):
        return
    try:
        with open(P2P_BOOTSTRAP_FILE, "r", encoding="utf-8") as f:
            raw = json.load(f)
        peers = raw.get("peers", []) if isinstance(raw, dict) else raw
        if isinstance(peers, list):
            for p in peers:
                if isinstance(p, str) and peer_allowed_by_policy(bc.normalize_peer(p)):
                    bc.add_peer(p)
    except Exception:
        pass


def broadcast_to_peers(path: str, payload: dict):
    peers = peer_list_snapshot()
    headers = p2p_headers()
    for peer in peers:
        if not peer_allowed_by_policy(peer):
            continue
        if not bc.peer_allowed(peer):
            continue
        try:
            r = requests.post(f"{peer}{path}", json=payload, headers=headers, timeout=P2P_REQUEST_TIMEOUT)
            if r.status_code in (200, 201, 202):
                bc.mark_peer_success(peer)
            else:
                bc.mark_peer_failure(peer, weight=2, reason=f"http_{r.status_code}")
        except Exception:
            bc.mark_peer_failure(peer, weight=1, reason="broadcast_timeout")
            continue


def sync_once_with_peers():
    peers = peer_list_snapshot()
    if not peers:
        return False, "no_peers"

    local_chain = bc.get_chain()
    best_peer = None
    best_chain = None
    best_key = (len(local_chain), bc.chain_score(local_chain))
    headers = p2p_headers()

    for peer in peers:
        if not peer_allowed_by_policy(peer):
            continue
        if not bc.peer_allowed(peer):
            continue
        try:
            hello = requests.get(f"{peer}/api/p2p/hello", headers=headers, timeout=P2P_REQUEST_TIMEOUT)
            if hello.status_code == 200:
                hid = (hello.json() or {}).get("node_id", "")
                bc.mark_peer_success(peer, hid)

            r = requests.get(f"{peer}/api/chain/export", headers=headers, timeout=P2P_REQUEST_TIMEOUT)
            if r.status_code != 200:
                bc.mark_peer_failure(peer, weight=2, reason=f"chain_http_{r.status_code}")
                continue
            payload = r.json()
            remote_chain = payload.get("chain") or []
            if not isinstance(remote_chain, list):
                bc.mark_peer_failure(peer, weight=2, reason="bad_chain_payload")
                continue
            if not bc.validate_chain_data(remote_chain):
                bc.mark_peer_failure(peer, weight=4, reason="invalid_chain")
                continue
            bc.mark_peer_success(peer)
            remote_key = (len(remote_chain), bc.chain_score(remote_chain))
            if remote_key <= best_key:
                continue
            best_key = remote_key
            best_chain = remote_chain
            best_peer = peer
        except Exception:
            bc.mark_peer_failure(peer, weight=1, reason="sync_timeout")
            continue

    if not best_chain:
        return False, "up_to_date"

    if not bc.replace_chain(best_chain):
        return False, "replace_failed"

    return True, best_peer


def pull_mempool_once():
    peers = peer_list_snapshot()
    headers = p2p_headers()
    imported = 0
    for peer in peers:
        if not peer_allowed_by_policy(peer):
            continue
        if not bc.peer_allowed(peer):
            continue
        try:
            r = requests.get(f"{peer}/api/p2p/mempool/export", headers=headers, timeout=P2P_REQUEST_TIMEOUT)
            if r.status_code != 200:
                bc.mark_peer_failure(peer, weight=2, reason=f"mempool_http_{r.status_code}")
                continue
            payload = r.json()
            txs = payload.get("mempool") or []
            if not isinstance(txs, list):
                bc.mark_peer_failure(peer, weight=2, reason="bad_mempool_payload")
                continue
            for tx in txs:
                if isinstance(tx, dict) and tx.get("txid") and bc.validate_pending_transaction(tx):
                    if bc.add_pending_tx(tx):
                        imported += 1
            bc.mark_peer_success(peer)
        except Exception:
            bc.mark_peer_failure(peer, weight=1, reason="mempool_timeout")
    return imported


def p2p_sync_worker():
    while True:
        try:
            sync_once_with_peers()
            pull_mempool_once()
            bc.save_state()
        except Exception:
            pass
        time.sleep(max(10, P2P_SYNC_INTERVAL))


allowed_origins = [o.strip() for o in os.getenv("ALLOWED_ORIGINS", "*").split(",") if o.strip()]
admin_token = os.getenv("ADMIN_TOKEN", "").strip()

app = Flask(__name__)
CORS(app, resources={r"/*": {"origins": allowed_origins if allowed_origins != ["*"] else "*"}})
bc = MicrolkBlockchain()
limiter = SimpleRateLimiter()

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
SESSION_TTL = 60 * 60 * 12
P2P_SYNC_INTERVAL = int(os.getenv("P2P_SYNC_INTERVAL", "30"))
P2P_REQUEST_TIMEOUT = float(os.getenv("P2P_REQUEST_TIMEOUT", "4"))
P2P_SHARED_TOKEN = os.getenv("P2P_SHARED_TOKEN", "").strip()
P2P_BAN_SECONDS = int(os.getenv("P2P_BAN_SECONDS", "300"))
P2P_BOOTSTRAP_FILE = os.getenv("P2P_BOOTSTRAP_FILE", "peers.json")
P2P_ALLOWED_PEERS = {p.strip().rstrip("/") for p in os.getenv("P2P_ALLOWED_PEERS", "").split(",") if p.strip()}
ALLOW_REMOTE_MINING = os.getenv("ALLOW_REMOTE_MINING", "1").strip() not in ("0", "false", "False")
NODE_ID = os.getenv("NODE_ID", secrets.token_hex(8))
NODE_KEY_FILE = os.getenv("NODE_KEY_FILE", "node_key.json")
NODE_SIGN_SK_HEX = ""
NODE_SIGN_PK_HEX = ""
wallet_sessions = {}
session_lock = threading.Lock()


@app.get("/")
def home():
    return redirect("/wallet")


@app.get("/wallet")
def wallet_page():
    return send_from_directory(BASE_DIR, "wallet.html")


@app.get("/explorer")
def explorer_page():
    return send_from_directory(BASE_DIR, "explorer.html")


@app.get("/pool")
def pool_page():
    return send_from_directory(BASE_DIR, "pool.html")


@app.get("/health")
def health():
    return jsonify({"ok": True, "blocks": len(bc.get_chain())}), 200


@app.post("/api/wallet/create")
def create_wallet():
    data = request.get_json(silent=True) or {}
    wallet_id = (data.get("wallet_id") or "").strip()
    password = data.get("password") or ""

    if len(wallet_id) < 3 or len(wallet_id) > 32:
        return jsonify({"error": "wallet_id must be 3-32 chars"}), 400
    if len(password) < 4:
        return jsonify({"error": "password too short"}), 400

    sk = SigningKey.generate(curve=SECP256k1)
    vk = sk.get_verifying_key()
    private_key = sk.to_string().hex()
    public_key = vk.to_string().hex()
    address = "MLK_" + hashlib.sha256(vk.to_string()).hexdigest()[:32]

    with bc.db_lock:
        conn = sqlite3.connect("microlk.db")
        c = conn.cursor()
        c.execute("SELECT wallet_id FROM wallets WHERE wallet_id=?", (wallet_id,))
        if c.fetchone():
            conn.close()
            return jsonify({"error": "wallet_id already exists"}), 409

        c.execute(
            "INSERT INTO wallets (wallet_id, password_hash, private_key, public_key, address, nonce, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
            (wallet_id, hash_password(password), private_key, public_key, address, 0, time.time()),
        )
        conn.commit()
        conn.close()

    return jsonify({"message": "Wallet created", "wallet_id": wallet_id, "address": address}), 201


@app.post("/api/wallet/login")
def login_wallet():
    data = request.get_json(silent=True) or {}
    wallet_id = (data.get("wallet_id") or "").strip()
    password = data.get("password") or ""

    if not wallet_id or not password:
        return jsonify({"error": "wallet_id and password required"}), 400

    with bc.db_lock:
        conn = sqlite3.connect("microlk.db")
        c = conn.cursor()
        c.execute(
            "SELECT wallet_id, address, public_key, password_hash, nonce FROM wallets WHERE wallet_id=?",
            (wallet_id,),
        )
        row = c.fetchone()
        conn.close()

    if not row or not verify_password(row[3], password):
        return jsonify({"error": "Invalid credentials"}), 401

    token = create_session(row[0], row[1])
    return jsonify({"wallet_id": row[0], "address": row[1], "public": row[2], "nonce": row[4], "session_token": token}), 200


@app.post("/api/wallet/sign_transaction")
def sign_transaction():
    data = request.get_json(silent=True) or {}
    wallet_id = (data.get("wallet_id") or "").strip()
    session_token = data.get("session_token") or ""
    sender = data.get("sender")
    recipient = data.get("recipient")

    try:
        amount = float(data.get("amount"))
        fee = float(data.get("fee", 0.1))
        nonce = int(data.get("nonce"))
    except (TypeError, ValueError):
        return jsonify({"error": "Invalid amount/fee/nonce"}), 400

    if not wallet_id or not session_token or not valid_address(sender) or not valid_address(recipient):
        return jsonify({"error": "Invalid sign request"}), 400

    with bc.db_lock:
        conn = sqlite3.connect("microlk.db")
        c = conn.cursor()
        c.execute("SELECT address, private_key, public_key, nonce FROM wallets WHERE wallet_id=?", (wallet_id,))
        row = c.fetchone()
        conn.close()

    if not row:
        return jsonify({"error": "Wallet not found"}), 404
    if row[0] != sender or not validate_session(session_token, wallet_id, sender):
        return jsonify({"error": "Wallet authentication failed"}), 401
    if nonce != int(row[3]):
        return jsonify({"error": "Invalid nonce", "expected_nonce": int(row[3])}), 409

    msg = f"{sender}|{recipient}|{amount:.8f}|{fee:.8f}|{nonce}"
    sk = SigningKey.from_string(bytes.fromhex(row[1]), curve=SECP256k1)
    signature = sk.sign(msg.encode()).hex()
    return jsonify({"signature": signature, "public_key": row[2], "message": msg}), 200


@app.post("/api/faucet")
def faucet():
    ip = get_request_ip()
    if not limiter.allow(f"faucet:{ip}", limit=3, window_sec=3600):
        return jsonify({"error": "Faucet rate limit: max 3/hour"}), 429

    data = request.get_json(silent=True) or {}
    wallet_id = (data.get("wallet_id") or "").strip()
    session_token = data.get("session_token") or ""

    if not wallet_id or not session_token:
        return jsonify({"error": "wallet_id and session_token required"}), 400

    with bc.db_lock:
        conn = sqlite3.connect("microlk.db")
        c = conn.cursor()
        c.execute("SELECT address FROM wallets WHERE wallet_id=?", (wallet_id,))
        row = c.fetchone()
        conn.close()

    if not row:
        return jsonify({"error": "Wallet not found"}), 404

    address = row[0]
    if not validate_session(session_token, wallet_id, address):
        return jsonify({"error": "Invalid session"}), 401

    txid = hashlib.sha256(f"FAUCET_{address}_{time.time()}".encode()).hexdigest()
    added = bc.add_pending_tx(
        {
            "txid": txid,
            "sender": "MICROLK_FAUCET",
            "recipient": address,
            "amount": 25.0,
            "fee": 0,
            "timestamp": time.time(),
        }
    )

    if not added:
        return jsonify({"error": "Duplicate faucet transaction"}), 409

    faucet_tx = {
        "txid": txid,
        "sender": "MICROLK_FAUCET",
        "recipient": address,
        "amount": 25.0,
        "fee": 0,
        "timestamp": time.time(),
    }
    threading.Thread(
        target=broadcast_to_peers,
        args=(
            "/api/p2p/new_tx",
            {
                "tx": faucet_tx,
                "source_node": NODE_ID,
                "source_pubkey": NODE_SIGN_PK_HEX,
                "signature": p2p_announce_sig("tx", faucet_tx.get("txid", ""), NODE_ID),
            },
        ),
        daemon=True,
    ).start()

    return jsonify({"message": "Faucet credited (pending)", "txid": txid, "amount": 25.0}), 201


@app.post("/api/transaction/send")
def send_tx():
    ip = get_request_ip()
    if not limiter.allow(f"tx:{ip}", limit=30, window_sec=60):
        return jsonify({"error": "Rate limit exceeded"}), 429

    data = request.get_json(silent=True) or {}
    sender = data.get("sender")
    recipient = data.get("recipient")
    wallet_id = (data.get("wallet_id") or "").strip()
    password = data.get("password") or ""
    session_token = data.get("session_token") or ""

    try:
        amount = float(data.get("amount"))
        fee = float(data.get("fee", 0.1))
    except (TypeError, ValueError):
        return jsonify({"error": "Invalid amount/fee"}), 400

    if not wallet_id:
        return jsonify({"error": "wallet_id required"}), 401

    if not (valid_address(sender) and valid_address(recipient)):
        return jsonify({"error": "Invalid sender/recipient"}), 400
    if sender == recipient:
        return jsonify({"error": "Sender and recipient cannot be same"}), 400
    if amount <= 0 or fee < 0:
        return jsonify({"error": "Amount and fee must be positive"}), 400
    if amount > 1_000_000:
        return jsonify({"error": "Amount too large"}), 400

    try:
        nonce = int(data.get("nonce"))
    except (TypeError, ValueError):
        return jsonify({"error": "nonce required"}), 400

    signature = data.get("signature") or ""
    public_key = data.get("public_key") or ""

    with bc.db_lock:
        conn = sqlite3.connect("microlk.db")
        c = conn.cursor()
        c.execute("SELECT address, password_hash, public_key, nonce FROM wallets WHERE wallet_id=?", (wallet_id,))
        w = c.fetchone()
        conn.close()

    if not w or w[0] != sender:
        return jsonify({"error": "Wallet authentication failed"}), 401

    session_ok = validate_session(session_token, wallet_id, sender)
    password_ok = verify_password(w[1], password) if password else False
    if not (session_ok or password_ok):
        return jsonify({"error": "Wallet authentication failed"}), 401

    if nonce != int(w[3]):
        return jsonify({"error": "Invalid nonce", "expected_nonce": int(w[3])}), 409

    if public_key != w[2] or not signature:
        return jsonify({"error": "Missing signature/public_key"}), 400

    msg = f"{sender}|{recipient}|{amount:.8f}|{fee:.8f}|{nonce}"
    try:
        vk = VerifyingKey.from_string(bytes.fromhex(public_key), curve=SECP256k1)
        if not vk.verify(bytes.fromhex(signature), msg.encode()):
            return jsonify({"error": "Invalid signature"}), 400
    except Exception:
        return jsonify({"error": "Invalid signature"}), 400

    chain = bc.get_chain()
    bal = sum(tx["amount"] for b in chain for tx in b["transactions"] if tx["recipient"] == sender) - sum(
        (tx["amount"] + tx.get("fee", 0)) for b in chain for tx in b["transactions"] if tx["sender"] == sender
    )

    if bal < (amount + fee):
        return jsonify({"error": "Insufficient funds!"}), 400

    txid = hashlib.sha256(f"{msg}|{signature}".encode()).hexdigest()
    tx = {
        "txid": txid,
        "sender": sender,
        "recipient": recipient,
        "amount": amount,
        "fee": fee,
        "nonce": nonce,
        "public_key": public_key,
        "signature": signature,
        "timestamp": time.time(),
    }
    added = bc.add_pending_tx(tx)
    if not added:
        return jsonify({"error": "Duplicate transaction"}), 409

    threading.Thread(
        target=broadcast_to_peers,
        args=(
            "/api/p2p/new_tx",
            {
                "tx": tx,
                "source_node": NODE_ID,
                "source_pubkey": NODE_SIGN_PK_HEX,
                "signature": p2p_announce_sig("tx", tx.get("txid", ""), NODE_ID),
            },
        ),
        daemon=True,
    ).start()

    with bc.db_lock:
        conn = sqlite3.connect("microlk.db")
        conn.execute("UPDATE wallets SET nonce = nonce + 1 WHERE wallet_id=?", (wallet_id,))
        conn.commit()
        conn.close()

    return jsonify({"message": "Sent!", "txid": txid, "next_nonce": nonce + 1}), 201


@app.get("/api/pool/stats")
def pool_stats():
    conn = sqlite3.connect("microlk.db")
    c = conn.cursor()
    c.execute("SELECT address, earned FROM miner_stats ORDER BY earned DESC LIMIT 10")
    leaderboard = c.fetchall()
    conn.close()

    chain = bc.get_chain()
    return jsonify(
        {
            "blocks": len(chain),
            "iterations": bc.cpu_iterations,
            "miners": len(bc.current_shares),
            "leaderboard": leaderboard,
            "recent": chain[-6:][::-1],
        }
    ), 200


@app.get("/api/explorer/data")
def explorer_data():
    chain = bc.get_chain()
    return jsonify({"blocks": chain[::-1], "total_mined": bc.total_mined, "cpu_iterations": bc.cpu_iterations}), 200


@app.get("/api/chain/verify")
def verify_chain():
    chain = bc.get_chain()
    if not chain:
        return jsonify({"ok": False, "reason": "empty_chain"}), 400

    for i, block in enumerate(chain):
        recalculated = bc.block_hash(block)
        if block.get("hash") != recalculated:
            return jsonify({"ok": False, "reason": "block_hash_mismatch", "index": i}), 200

        if i == 0:
            continue

        prev = chain[i - 1]
        prev_legacy = dict(prev)
        prev_legacy.pop("hash", None)
        legacy_prev_hash = hashlib.sha256(json.dumps(prev_legacy, sort_keys=True).encode()).hexdigest()
        if block.get("previous_hash") not in (prev.get("hash"), legacy_prev_hash):
            return jsonify({"ok": False, "reason": "prev_hash_mismatch", "index": i}), 200

    return jsonify({"ok": True, "height": len(chain)}), 200


@app.get("/api/history/<addr>")
def history(addr):
    if not valid_address(addr):
        return jsonify({"error": "Invalid address"}), 400

    page = max(1, int(request.args.get("page", 1)))
    limit = min(100, max(1, int(request.args.get("limit", 25))))

    hist = []
    bal = 0.0
    for block in bc.get_chain():
        for tx in block["transactions"]:
            if tx["recipient"] == addr:
                bal += tx["amount"]
                hist.append(
                    {
                        "type": "RECEIVE",
                        "txid": tx.get("txid", ""),
                        "amount": tx["amount"],
                        "from": tx["sender"],
                        "time": tx["timestamp"],
                    }
                )
            if tx["sender"] == addr:
                bal -= tx["amount"] + tx.get("fee", 0)
                hist.append(
                    {
                        "type": "SEND",
                        "txid": tx.get("txid", ""),
                        "amount": tx["amount"],
                        "to": tx["recipient"],
                        "time": tx["timestamp"],
                    }
                )

    hist = hist[::-1]
    total = len(hist)
    start = (page - 1) * limit
    end = start + limit
    return jsonify({"balance": bal, "history": hist[start:end], "page": page, "limit": limit, "total": total}), 200


@app.get("/api/generate_wallet")
def gen_wallet():
    sk = SigningKey.generate(curve=SECP256k1)
    vk = sk.get_verifying_key()
    return (
        jsonify(
            {
                "private": sk.to_string().hex(),
                "public": vk.to_string().hex(),
                "address": "MLK_" + hashlib.sha256(vk.to_string()).hexdigest()[:32],
            }
        ),
        200,
    )


@app.get("/api/admin/data")
def admin_data():
    if admin_token:
        token = request.headers.get("X-Admin-Token", "")
        if token != admin_token:
            return jsonify({"error": "Unauthorized"}), 401

    conn = sqlite3.connect("microlk.db")
    c = conn.cursor()
    c.execute("SELECT address, earned FROM miner_stats ORDER BY earned DESC")
    rich = c.fetchall()
    conn.close()

    return (
        jsonify(
            {
                "mempool": bc.pending_transactions,
                "rich_list": rich,
                "db_size": round(os.path.getsize("microlk.db") / (1024 * 1024), 2) if os.path.exists("microlk.db") else 0,
            }
        ),
        200,
    )


@app.get("/pool/job")
def job():
    chain = bc.get_chain()
    prev_block_hash = chain[-1].get("hash") or bc.block_hash(chain[-1])
    return (
        jsonify(
            {
                "api_version": "1.0",
                "index": chain[-1]["index"] + 1,
                "prev_hash": prev_block_hash,
                "iters": bc.cpu_iterations,
                "cpu_diff": bc.pool_cpu_diff,
                "esp_diff": bc.pool_esp_diff,
            }
        ),
        200,
    )


@app.get("/api/p2p/hello")
def p2p_hello():
    if not p2p_auth_ok():
        return jsonify({"error": "Unauthorized peer"}), 401
    chain = bc.get_chain()
    return jsonify({"node_id": NODE_ID, "node_pubkey": NODE_SIGN_PK_HEX, "height": len(chain), "score": bc.chain_score(chain), "ts": time.time()}), 200


@app.get("/api/chain/export")
def chain_export():
    if not p2p_auth_ok():
        return jsonify({"error": "Unauthorized peer"}), 401
    chain = bc.get_chain()
    return jsonify({"chain": chain, "height": len(chain), "score": bc.chain_score(chain), "node_id": NODE_ID}), 200


@app.get("/api/p2p/mempool/export")
def mempool_export():
    if not p2p_auth_ok():
        return jsonify({"error": "Unauthorized peer"}), 401
    return jsonify({"mempool": bc.pending_transactions, "count": len(bc.pending_transactions), "node_id": NODE_ID}), 200


@app.get("/api/p2p/status")
def p2p_status():
    peers = bc.peer_status()
    healthy = len([p for p in peers if (not p.get("banned") and p.get("ok", 0) >= p.get("fail", 0))])
    banned = len([p for p in peers if p.get("banned")])
    return jsonify({"node_id": NODE_ID, "total": len(peers), "healthy": healthy, "banned": banned, "peers": peers}), 200


@app.get("/api/peers")
def get_peers():
    if not admin_auth_ok():
        return jsonify({"error": "Unauthorized"}), 401
    with bc.peer_lock:
        peers = sorted(list(bc.peers))
    return jsonify({"peers": peers, "count": len(peers)}), 200


@app.post("/api/peers")
def add_peer():
    if not admin_auth_ok():
        return jsonify({"error": "Unauthorized"}), 401
    data = request.get_json(silent=True) or {}
    peer = data.get("peer")
    normalized = bc.normalize_peer(peer)
    if not normalized:
        return jsonify({"error": "Invalid peer"}), 400
    if not peer_allowed_by_policy(normalized):
        return jsonify({"error": "Peer not allowed by policy"}), 403
    if not bc.add_peer(normalized):
        return jsonify({"error": "Invalid peer"}), 400
    with bc.peer_lock:
        peers = sorted(list(bc.peers))
    return jsonify({"message": "Peer added", "peers": peers}), 201


@app.delete("/api/peers")
def remove_peer():
    if not admin_auth_ok():
        return jsonify({"error": "Unauthorized"}), 401
    data = request.get_json(silent=True) or {}
    peer = data.get("peer")
    if not bc.remove_peer(peer):
        return jsonify({"error": "Peer not found"}), 404
    with bc.peer_lock:
        peers = sorted(list(bc.peers))
    return jsonify({"message": "Peer removed", "peers": peers}), 200


@app.get("/api/p2p/config")
def p2p_config():
    if not admin_auth_ok():
        return jsonify({"error": "Unauthorized"}), 401
    return jsonify({
        "node_id": NODE_ID,
        "sync_interval": P2P_SYNC_INTERVAL,
        "ban_seconds": P2P_BAN_SECONDS,
        "bootstrap_file": P2P_BOOTSTRAP_FILE,
        "whitelist_enabled": len(P2P_ALLOWED_PEERS) > 0,
        "allowed_peers": sorted(list(P2P_ALLOWED_PEERS)),
        "allow_remote_mining": ALLOW_REMOTE_MINING,
    }), 200


@app.post("/api/p2p/sync")
def p2p_sync():
    if not p2p_auth_ok():
        return jsonify({"error": "Unauthorized peer"}), 401
    ok, detail = sync_once_with_peers()
    if not ok and detail == "no_peers":
        return jsonify({"error": "No peers configured"}), 400
    if not ok and detail == "replace_failed":
        return jsonify({"error": "Chain replace failed"}), 409
    if not ok:
        return jsonify({"message": "Already up to date", "height": len(bc.get_chain())}), 200
    return jsonify({"message": "Chain synced", "source_peer": detail, "height": len(bc.get_chain())}), 200


@app.post("/api/p2p/new_tx")
def p2p_new_tx():
    if not p2p_auth_ok():
        return jsonify({"error": "Unauthorized peer"}), 401
    data = request.get_json(silent=True) or {}
    tx = data.get("tx") or {}
    source_node = data.get("source_node", "")
    source_pubkey = data.get("source_pubkey", "")
    signature = data.get("signature", "")
    if P2P_SHARED_TOKEN and source_node:
        if not source_pubkey or not p2p_verify_sig("tx", tx.get("txid", ""), source_node, signature, source_pubkey):
            return jsonify({"error": "Invalid announcement signature"}), 401
    if not isinstance(tx, dict) or not tx.get("txid"):
        return jsonify({"error": "Invalid tx payload"}), 400
    if not bc.validate_pending_transaction(tx):
        return jsonify({"error": "Invalid transaction"}), 400
    if not bc.add_pending_tx(tx):
        return jsonify({"message": "Duplicate transaction"}), 200
    return jsonify({"message": "Transaction accepted", "txid": tx.get("txid")}), 201


@app.post("/api/p2p/new_block")
def p2p_new_block():
    if not p2p_auth_ok():
        return jsonify({"error": "Unauthorized peer"}), 401
    data = request.get_json(silent=True) or {}
    block = data.get("block") or {}
    source_node = data.get("source_node", "")
    source_pubkey = data.get("source_pubkey", "")
    signature = data.get("signature", "")
    if P2P_SHARED_TOKEN and source_node:
        if not source_pubkey or not p2p_verify_sig("block", block.get("hash", ""), source_node, signature, source_pubkey):
            return jsonify({"error": "Invalid announcement signature"}), 401
    if not isinstance(block, dict):
        return jsonify({"error": "Invalid block payload"}), 400

    local_chain = bc.get_chain()
    expected_index = len(local_chain)
    if int(block.get("index", -1)) != expected_index:
        if int(block.get("index", -1)) > expected_index:
            sync_once_with_peers()
            return jsonify({"message": "Sync triggered"}), 202
        return jsonify({"message": "Old block ignored"}), 200

    prev_hash = local_chain[-1].get("hash") or bc.block_hash(local_chain[-1])
    if block.get("previous_hash") != prev_hash:
        sync_once_with_peers()
        return jsonify({"message": "Prev hash mismatch; sync triggered"}), 202

    if block.get("hash") != bc.block_hash(block):
        return jsonify({"error": "Invalid block hash"}), 400

    with bc.db_lock:
        conn = sqlite3.connect("microlk.db")
        conn.execute("INSERT OR REPLACE INTO blocks (block_index, data) VALUES (?, ?)", (block["index"], json.dumps(block)))
        conn.commit()
        conn.close()

    self_txs = {tx.get("txid") for tx in block.get("transactions", []) if isinstance(tx, dict)}
    bc.pending_transactions = [tx for tx in bc.pending_transactions if tx.get("txid") not in self_txs]
    with bc.db_lock:
        conn = sqlite3.connect("microlk.db")
        for txid in self_txs:
            conn.execute("DELETE FROM mempool WHERE txid=?", (txid,))
        conn.commit()
        conn.close()

    bc.save_state()
    return jsonify({"message": "Block accepted", "index": block.get("index")}), 201


@app.post("/pool/submit")
def submit():
    ip = get_request_ip()
    if not limiter.allow(f"pool:{ip}", limit=120, window_sec=60):
        return jsonify({"error": "Rate limit exceeded"}), 429

    if not ALLOW_REMOTE_MINING and ip not in ("127.0.0.1", "::1", "localhost"):
        return jsonify({"error": "Remote mining disabled by node policy"}), 403

    d = request.get_json(silent=True) or {}
    required = ["previous_hash", "index", "nonce", "miner_address", "miner_type"]
    if any(k not in d for k in required):
        return jsonify({"error": "Missing fields"}), 400

    if not valid_address(d.get("miner_address", "")):
        return jsonify({"error": "Invalid miner address"}), 400

    try:
        d["index"] = int(d["index"])
        d["nonce"] = int(d["nonce"])
    except (TypeError, ValueError):
        return jsonify({"error": "Invalid index/nonce"}), 400

    miner_type = d["miner_type"]
    if miner_type not in ("CPU", "ESP"):
        return jsonify({"error": "Invalid miner type"}), 400

    chain = bc.get_chain()
    expected_index = chain[-1]["index"] + 1
    expected_prev_hash = chain[-1].get("hash") or bc.block_hash(chain[-1])

    if int(d.get("index")) != expected_index or d.get("previous_hash") != expected_prev_hash:
        return jsonify({"error": "Stale job", "expected_index": expected_index, "expected_prev_hash": expected_prev_hash}), 409

    guess = f"{d['previous_hash']}{d['index']}{d['nonce']}".encode()
    miner = d["miner_address"]

    if miner_type == "CPU":
        h = hashlib.sha256(
            hashlib.pbkdf2_hmac("sha256", hashlib.sha256(guess).digest(), b"mlk_salt", bc.cpu_iterations)
        ).hexdigest()
        pt, nt, weight = bc.pool_cpu_diff, bc.net_cpu_diff, 10
    else:
        h = hashlib.sha256(guess).hexdigest()
        pt, nt, weight = bc.pool_esp_diff, bc.net_esp_diff, 1

    if h.startswith(pt):
        bc.current_shares[miner] = bc.current_shares.get(miner, 0) + weight
        if h.startswith(nt):
            bc.create_block(d["nonce"], d["previous_hash"], miner_type, miner, 30 if miner_type == "CPU" else 25)
            return jsonify({"type": "block"}), 200
        return jsonify({"type": "share"}), 200

    return jsonify({"error": "Bad Share"}), 400


if __name__ == "__main__":
    load_or_create_node_keys()
    load_bootstrap_peers()
    if P2P_SYNC_INTERVAL > 0:
        threading.Thread(target=p2p_sync_worker, daemon=True).start()

    host = os.getenv("HOST", "0.0.0.0")
    port = int(os.getenv("PORT", "5000"))
    use_waitress = os.getenv("USE_WAITRESS", "1").strip() not in ("0", "false", "False")

    print(f"Microlk Node Running on {host}:{port}!")
    if use_waitress:
        try:
            from waitress import serve
            serve(app, host=host, port=port, threads=8)
        except Exception:
            app.run(host=host, port=port)
    else:
        app.run(host=host, port=port)
