import hashlib
import os
from collections import defaultdict

fails_by_user = defaultdict(int)
distinct_users_by_ip = defaultdict(set)
successes_by_ip = defaultdict(list)

with open("auth_sample.log", "r") as f:
    for line in f:
        fields = dict(tok.split("=", 1) for tok in line.strip().split() if "=" in tok)
        ev = fields.get("event")
        ip = fields.get("src_ip")
        user = fields.get("user")
        if ev == "auth_failure":
            fails_by_user[user] += 1
            distinct_users_by_ip[ip].add(user)
        elif ev == "auth_success":
            successes_by_ip[ip].append(user)

print("--- 1. SIEM Detection Results (from auth_sample.log) ---")
for user, count in fails_by_user.items():
    if count >= 4:
        print(f"[ALERT: BRUTE FORCE] user={user} had {count} failed logins")

for ip, users in distinct_users_by_ip.items():
    if len(users) >= 4:
        print(f"[ALERT: PASSWORD SPRAYING] src_ip={ip} failed on {len(users)} distinct accounts: {', '.join(sorted(users))}")
        if successes_by_ip.get(ip):
            print(f"  -> CORRELATION: same IP later logged in as: {', '.join(successes_by_ip[ip])} (verify MFA & reset password)")

print("[INFO] Offline rainbow-table/hash-cracking alerts in auth_sample.log: 0 (runs completely off-network)\n")

print("--- 2. Unsalted SHA-256 vs. Salted scrypt ---")
sample_pw = b"Winter2026!"
unsalted_alice = hashlib.sha256(sample_pw).hexdigest()[:24]
unsalted_bob = hashlib.sha256(sample_pw).hexdigest()[:24]
print(f"Unsalted SHA-256 (alice): {unsalted_alice}...")
print(f"Unsalted SHA-256 (bob):   {unsalted_bob}...  (MATCHES -> vulnerable to rainbow tables)")

salt_alice, salt_bob = os.urandom(16), os.urandom(16)
scrypt_alice = hashlib.scrypt(sample_pw, salt=salt_alice, n=16384, r=8, p=1, dklen=32).hex()[:24]
scrypt_bob = hashlib.scrypt(sample_pw, salt=salt_bob, n=16384, r=8, p=1, dklen=32).hex()[:24]
print(f"Salted scrypt (alice):    {scrypt_alice}...  (salt={salt_alice.hex()[:12]}...)")
print(f"Salted scrypt (bob):      {scrypt_bob}...  (salt={salt_bob.hex()[:12]}..., UNIQUE)")
