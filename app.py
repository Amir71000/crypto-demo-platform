import asyncio, json, os, secrets, sqlite3, hashlib, hmac, time
from datetime import datetime, timezone
from pathlib import Path
from collections import deque

import websockets
from fastapi import FastAPI, HTTPException, Header
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

DB_PATH = os.getenv("DB_PATH", "data/platform.db")
Path(DB_PATH).parent.mkdir(parents=True, exist_ok=True)
START_BALANCE = float(os.getenv("START_BALANCE", "10000"))
BUY_ENTRY = float(os.getenv("BUY_ENTRY", "0.70"))
SELL_EXIT = float(os.getenv("SELL_EXIT", "0.50"))
REVENUE_SHARE = float(os.getenv("REVENUE_SHARE", "0.10"))
TRADE_ALLOCATION = float(os.getenv("TRADE_ALLOCATION", "0.25"))
EMERGENCY_DRAWDOWN = float(os.getenv("EMERGENCY_DRAWDOWN", "0.20"))
MIN_TRADES = int(os.getenv("MIN_TRADES", "20"))
WINDOW_SECONDS = int(os.getenv("WINDOW_SECONDS", "180"))
STALE_SECONDS = int(os.getenv("STALE_SECONDS", "30"))
COOLDOWN_SECONDS = int(os.getenv("COOLDOWN_SECONDS", "60"))

app = FastAPI(title="Crypto Demo Platform", version="0.1.0")
app.mount("/static", StaticFiles(directory="static"), name="static")

market = {
    "price": None, "buy_qty": 0.0, "sell_qty": 0.0, "buy_share": None,
    "trades": 0, "last_update": None, "connected": False, "status": "در انتظار داده بازار"
}
ticks = deque()
engine_task = None
db_lock = asyncio.Lock()

def now_iso():
    return datetime.now(timezone.utc).isoformat()

def db():
    conn = sqlite3.connect(DB_PATH, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    with db() as c:
        c.executescript("""
        CREATE TABLE IF NOT EXISTS users(
          id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT UNIQUE NOT NULL,
          salt TEXT NOT NULL, password_hash TEXT NOT NULL, token TEXT UNIQUE,
          created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS accounts(
          user_id INTEGER PRIMARY KEY, cash REAL NOT NULL, position_qty REAL NOT NULL DEFAULT 0,
          entry_price REAL, realized_pnl REAL NOT NULL DEFAULT 0,
          fees_paid REAL NOT NULL DEFAULT 0, revenue_due REAL NOT NULL DEFAULT 0,
          high_water REAL NOT NULL, paused INTEGER NOT NULL DEFAULT 0,
          FOREIGN KEY(user_id) REFERENCES users(id)
        );
        CREATE TABLE IF NOT EXISTS trades(
          id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL,
          side TEXT NOT NULL, price REAL NOT NULL, qty REAL NOT NULL,
          gross_pnl REAL NOT NULL DEFAULT 0, fee REAL NOT NULL DEFAULT 0,
          revenue_share REAL NOT NULL DEFAULT 0, timestamp TEXT NOT NULL,
          reason TEXT NOT NULL
        );
        """)
init_db()

def hash_password(password, salt):
    return hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), 240000).hex()

class AuthIn(BaseModel):
    username: str = Field(min_length=3, max_length=32, pattern=r"^[a-zA-Z0-9_.-]+$")
    password: str = Field(min_length=8, max_length=128)

def get_user(authorization):
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(401, "ابتدا وارد حساب شوید")
    token = authorization[7:]
    with db() as c:
        row = c.execute("SELECT id, username FROM users WHERE token=?", (token,)).fetchone()
    if not row:
        raise HTTPException(401, "نشست معتبر نیست")
    return row

@app.get("/")
def index():
    return FileResponse("static/index.html")

@app.post("/api/register")
def register(data: AuthIn):
    salt = secrets.token_hex(16)
    token = secrets.token_urlsafe(32)
    try:
        with db() as c:
            cur = c.execute("INSERT INTO users(username,salt,password_hash,token,created_at) VALUES(?,?,?,?,?)",
                (data.username, salt, hash_password(data.password, salt), token, now_iso()))
            uid = cur.lastrowid
            c.execute("INSERT INTO accounts(user_id,cash,high_water) VALUES(?,?,?)", (uid, START_BALANCE, START_BALANCE))
    except sqlite3.IntegrityError:
        raise HTTPException(409, "این نام کاربری قبلاً ثبت شده است")
    return {"token": token, "username": data.username}

@app.post("/api/login")
def login(data: AuthIn):
    with db() as c:
        row = c.execute("SELECT * FROM users WHERE username=?", (data.username,)).fetchone()
    if not row or not hmac.compare_digest(hash_password(data.password, row["salt"]), row["password_hash"]):
        raise HTTPException(401, "نام کاربری یا رمز عبور اشتباه است")
    token = secrets.token_urlsafe(32)
    with db() as c:
        c.execute("UPDATE users SET token=? WHERE id=?", (token, row["id"]))
    return {"token": token, "username": data.username}

@app.post("/api/logout")
def logout(authorization: str = Header(default="")):
    user = get_user(authorization)
    with db() as c:
        c.execute("UPDATE users SET token=NULL WHERE id=?", (user["id"],))
    return {"ok": True}

@app.get("/api/market")
def get_market():
    stale = not market["last_update"] or time.time() - market["last_update"] > STALE_SECONDS
    return {**market, "stale": stale, "buy_entry": BUY_ENTRY, "sell_exit": SELL_EXIT,
            "window_seconds": WINDOW_SECONDS, "min_trades": MIN_TRADES}

@app.get("/api/me")
def me(authorization: str = Header(default="")):
    user = get_user(authorization)
    with db() as c:
        a = c.execute("SELECT * FROM accounts WHERE user_id=?", (user["id"],)).fetchone()
    price = market["price"] or 0
    equity = a["cash"] + a["position_qty"] * price
    return {"username": user["username"], "cash": a["cash"], "position_qty": a["position_qty"],
            "entry_price": a["entry_price"], "realized_pnl": a["realized_pnl"],
            "fees_paid": a["fees_paid"], "revenue_due": a["revenue_due"],
            "equity": equity, "paused": bool(a["paused"]), "start_balance": START_BALANCE}

@app.get("/api/trades")
def trades(authorization: str = Header(default="")):
    user = get_user(authorization)
    with db() as c:
        rows = c.execute("SELECT side,price,qty,gross_pnl,fee,revenue_share,timestamp,reason FROM trades WHERE user_id=? ORDER BY id DESC LIMIT 100",
                         (user["id"],)).fetchall()
    return [dict(r) for r in rows]

def add_trade(c, uid, side, price, qty, pnl, fee, rev, reason):
    c.execute("INSERT INTO trades(user_id,side,price,qty,gross_pnl,fee,revenue_share,timestamp,reason) VALUES(?,?,?,?,?,?,?,?,?)",
              (uid, side, price, qty, pnl, fee, rev, now_iso(), reason))

async def apply_signal(signal, price):
    # All demo accounts receive the same central signal. Each account is isolated.
    async with db_lock:
        with db() as c:
            accounts = c.execute("SELECT * FROM accounts").fetchall()
            for a in accounts:
                uid = a["user_id"]
                cash, qty = a["cash"], a["position_qty"]
                equity = cash + qty * price
                if a["paused"]:
                    continue
                # Per-account cooldown prevents repeated entries/exits on consecutive ticks.
                last = c.execute("SELECT timestamp FROM trades WHERE user_id=? ORDER BY id DESC LIMIT 1", (uid,)).fetchone()
                if last:
                    try:
                        elapsed = (datetime.now(timezone.utc) - datetime.fromisoformat(last["timestamp"])).total_seconds()
                        if elapsed < COOLDOWN_SECONDS:
                            continue
                    except Exception:
                        pass
                # Emergency account-level circuit breaker: forced demo liquidation and pause.
                if equity <= START_BALANCE * (1 - EMERGENCY_DRAWDOWN):
                    if qty > 0:
                        gross = (price - a["entry_price"]) * qty
                        fee = price * qty * 0.001
                        cash += qty * price - fee
                        c.execute("UPDATE accounts SET cash=?,position_qty=0,entry_price=NULL,realized_pnl=realized_pnl+?,fees_paid=fees_paid+?,paused=1 WHERE user_id=?",
                                  (cash, gross-fee, fee, uid))
                        add_trade(c, uid, "SELL", price, qty, gross, fee, 0, "توقف اضطراری افت سرمایه")
                    else:
                        c.execute("UPDATE accounts SET paused=1 WHERE user_id=?", (uid,))
                    continue
                if signal == "BUY" and qty <= 0 and cash > 10:
                    spend = min(cash, equity * TRADE_ALLOCATION)
                    fee = spend * 0.001
                    buy_qty = (spend-fee) / price
                    cash -= spend
                    c.execute("UPDATE accounts SET cash=?,position_qty=?,entry_price=?,fees_paid=fees_paid+? WHERE user_id=?",
                              (cash, buy_qty, price, fee, uid))
                    add_trade(c, uid, "BUY", price, buy_qty, 0, fee, 0, "فشار خرید به آستانه ورود رسید")
                elif signal == "SELL" and qty > 0:
                    gross = (price - a["entry_price"]) * qty
                    fee = price * qty * 0.001
                    net = gross - fee
                    cash += qty * price - fee
                    # Revenue share only on positive net realized profit above the account's high-water mark.
                    prior_equity = a["cash"] + qty * a["entry_price"]
                    new_equity = cash
                    profit_above_hwm = max(0.0, new_equity - a["high_water"])
                    rev = profit_above_hwm * REVENUE_SHARE
                    cash -= rev
                    new_hwm = max(a["high_water"], new_equity)
                    c.execute("""UPDATE accounts SET cash=?,position_qty=0,entry_price=NULL,
                      realized_pnl=realized_pnl+?,fees_paid=fees_paid+?,revenue_due=revenue_due+?,high_water=?
                      WHERE user_id=?""", (cash, net, fee, rev, new_hwm, uid))
                    add_trade(c, uid, "SELL", price, qty, gross, fee, rev, "فشار خرید به آستانه خروج رسید")

async def market_worker():
    url = "wss://stream.binance.com:9443/ws/btcusdt@aggTrade"
    while True:
        try:
            async with websockets.connect(url, ping_interval=20, ping_timeout=20) as ws:
                market["connected"] = True
                market["status"] = "اتصال به بازار برقرار است"
                async for raw in ws:
                    d = json.loads(raw)
                    price, qty = float(d["p"]), float(d["q"])
                    # Binance m=true means buyer was maker, so seller was the aggressor.
                    side = "SELL" if d.get("m") else "BUY"
                    ts = time.time()
                    ticks.append((ts, side, qty))
                    while ticks and ts - ticks[0][0] > WINDOW_SECONDS:
                        ticks.popleft()
                    b = sum(x[2] for x in ticks if x[1] == "BUY")
                    s = sum(x[2] for x in ticks if x[1] == "SELL")
                    count = len(ticks)
                    total = b + s
                    market.update(price=price, buy_qty=b, sell_qty=s,
                                  buy_share=(b/total if total else None), trades=count,
                                  last_update=ts, connected=True, status="داده زنده دریافت می‌شود")
                    # Do not trade on stale, thin or insufficient data.
                    if count < MIN_TRADES or total <= 0:
                        continue
                    share = b / total
                    signal = None
                    if share >= BUY_ENTRY:
                        signal = "BUY"
                    elif share <= SELL_EXIT:
                        signal = "SELL"
                    if signal:
                        await apply_signal(signal, price)
        except Exception as e:
            market["connected"] = False
            market["status"] = "اتصال قطع است؛ تلاش مجدد خودکار"
            await asyncio.sleep(5)

@app.on_event("startup")
async def startup():
    global engine_task
    engine_task = asyncio.create_task(market_worker())

@app.on_event("shutdown")
async def shutdown():
    if engine_task:
        engine_task.cancel()
