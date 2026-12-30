import os
import sqlite3
import threading

DB_FILE = "lab_bank.db"
print_lock = threading.Lock()


def reset_db():
    if os.path.exists(DB_FILE):
        os.remove(DB_FILE)
    conn = sqlite3.connect(DB_FILE)
    conn.execute("CREATE TABLE accounts (id INTEGER PRIMARY KEY, balance INTEGER)")
    conn.execute("INSERT INTO accounts (id, balance) VALUES (1, 100)")
    conn.execute("CREATE TABLE likes (user_id INTEGER, post_id INTEGER, UNIQUE(user_id, post_id))")
    conn.commit()
    conn.close()


def vulnerable_withdraw(name, amount, barrier):
    conn = sqlite3.connect(DB_FILE, timeout=5.0, isolation_level=None)
    try:
        bal = conn.execute("SELECT balance FROM accounts WHERE id = 1").fetchone()[0]
        barrier.wait()  # Both threads pass the check with the same stale balance
        if bal >= amount:
            conn.execute("UPDATE accounts SET balance = balance - ? WHERE id = 1", (amount,))
            with print_lock:
                print(f"[VULN] {name}: read=${bal} -> APPROVED (-${amount})")
        else:
            with print_lock:
                print(f"[VULN] {name}: read=${bal} -> INSUFFICIENT_FUNDS")
    finally:
        conn.close()


def safe_withdraw(name, amount, barrier):
    conn = sqlite3.connect(DB_FILE, timeout=5.0, isolation_level=None)
    try:
        barrier.wait()
        cur = conn.execute(
            "UPDATE accounts SET balance = balance - ? WHERE id = 1 AND balance >= ?",
            (amount, amount),
        )
        with print_lock:
            status = "APPROVED" if cur.rowcount == 1 else "INSUFFICIENT_FUNDS"
            print(f"[SAFE] {name}: atomic update -> {status}")
    finally:
        conn.close()


def safe_like(name, barrier):
    conn = sqlite3.connect(DB_FILE, timeout=5.0, isolation_level=None)
    try:
        barrier.wait()
        conn.execute("INSERT INTO likes (user_id, post_id) VALUES (42, 7)")
        with print_lock:
            print(f"[LIKE] {name}: INSERT succeeded")
    except sqlite3.IntegrityError:
        with print_lock:
            print(f"[LIKE] {name}: DUPLICATE_REJECTED by UNIQUE constraint")
    finally:
        conn.close()


def get_balance():
    conn = sqlite3.connect(DB_FILE)
    bal = conn.execute("SELECT balance FROM accounts WHERE id = 1").fetchone()[0]
    conn.close()
    return bal


def run_pair(fn, *extra_args):
    b = threading.Barrier(2)
    t1 = threading.Thread(target=fn, args=("Thread-1", *extra_args, b))
    t2 = threading.Thread(target=fn, args=("Thread-2", *extra_args, b))
    t1.start(); t2.start()
    t1.join(); t2.join()


print("--- 1. Vulnerable check-then-act (start: $100, two $80 withdrawals) ---")
reset_db()
run_pair(vulnerable_withdraw, 80)
print(f"Final balance (VULN): ${get_balance()}\n")

print("--- 2. Fixed atomic conditional update (start: $100, two $80 withdrawals) ---")
reset_db()
run_pair(safe_withdraw, 80)
print(f"Final balance (SAFE): ${get_balance()}\n")

print("--- 3. Fixed duplicate like with UNIQUE(user_id, post_id) ---")
reset_db()
run_pair(safe_like)
conn = sqlite3.connect(DB_FILE)
like_count = conn.execute("SELECT COUNT(*) FROM likes").fetchone()[0]
conn.close()
print(f"Total rows in likes table: {like_count}")
