# Deploy to Render (No ngrok warning)

1. Push this folder to GitHub.
2. In Render: New + -> Web Service -> connect repo.
3. Build command:

```bash
pip install -r requirements.txt
```

4. Start command:

```bash
python node.py
```

5. Environment variables:
- `HOST=0.0.0.0`
- `PORT=10000` (Render sets this automatically; app reads `PORT`)
- `USE_WAITRESS=1`
- `P2P_SHARED_TOKEN=<strong-secret>`
- `ADMIN_TOKEN=<strong-secret>`
- `P2P_SYNC_INTERVAL=30`
- `P2P_BAN_SECONDS=300`
- `ALLOW_REMOTE_MINING=1` (or `0` for validator-only)

6. Optional whitelist:
- `P2P_ALLOWED_PEERS=https://node-a.onrender.com,https://node-b.onrender.com`

7. Use Render Postgres/managed disk if you want persistent DB across rebuilds.

After deploy, your public URL is warning-free.
