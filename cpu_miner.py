import hashlib, requests, time, sys, multiprocessing as mp

NODE_URL = "http://127.0.0.1:5000"
MINER_ADDRESS = "MLK_3feb417c7499ce07db043a7e83f90989"

def mining_worker(core_id, job, stats):
    nonce = core_id * 100000000
    while True:
        j = job.copy()
        if j.get('index', -1) == -1: time.sleep(1); continue
        for _ in range(5):
            guess = hashlib.sha256(f"{j['prev_hash']}{j['index']}{nonce}".encode()).digest()
            guess_hash = hashlib.sha256(hashlib.pbkdf2_hmac('sha256', guess, b'mlk_salt', j['iters'])).hexdigest()
            if guess_hash.startswith(j['cpu_diff']):
                try: 
                    res = requests.post(f"{NODE_URL}/pool/submit", json={"miner_address": MINER_ADDRESS, "miner_type": "CPU", "nonce": nonce, "index": j['index'], "previous_hash": j['prev_hash']}).json()
                    if res.get('type') == 'block': print(f"\n🚀 [CORE {core_id}] NETWORK BLOCK MINED! +30 MLK")
                    else: sys.stdout.write("✨"); sys.stdout.flush()
                except: pass
            nonce += 1
        with stats.get_lock(): stats.value += 5

def fetcher(job):
    while True:
        try:
            r = requests.get(f"{NODE_URL}/pool/job").json()
            if r['index'] != job.get('index'): job.update(r)
        except: pass
        time.sleep(2)

if __name__ == '__main__':
    mp.freeze_support()
    print("🔥 MICROLK CPU ADVANCED MINER 🔥\nConnecting to Pool...")
    job = mp.Manager().dict({'index': -1}); stats = mp.Value('i', 0)
    mp.Process(target=fetcher, args=(job,), daemon=True).start()
    for i in range(mp.cpu_count()): mp.Process(target=mining_worker, args=(i, job, stats), daemon=True).start()
    while True:
        time.sleep(5)
        with stats.get_lock(): hs = stats.value / 5; stats.value = 0
        sys.stdout.write(f"\r⚡ Hashrate: {hs:.2f} H/s | Target Diff: {job.get('cpu_diff')} ")