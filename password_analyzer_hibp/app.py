
from flask import Flask, render_template, request, jsonify
import re, math, hashlib, requests

app = Flask(__name__)

def calculate_entropy(password):
    charset = 0
    if re.search(r"[a-z]", password): charset += 26
    if re.search(r"[A-Z]", password): charset += 26
    if re.search(r"[0-9]", password): charset += 10
    if re.search(r"[!@#$%^&*(),.?\":{}|<>]", password): charset += 32
    return round(len(password) * math.log2(charset),2) if charset else 0

def password_strength(password):
    entropy = calculate_entropy(password)
    if entropy < 28: level, score = "Weak", 1
    elif entropy < 36: level, score = "Medium", 2
    elif entropy < 60: level, score = "Strong", 3
    else: level, score = "Very Strong", 4
    return entropy, level, score

def check_password_leak(password):
    sha1 = hashlib.sha1(password.encode()).hexdigest().upper()
    prefix, suffix = sha1[:5], sha1[5:]
    url = f"https://api.pwnedpasswords.com/range/{prefix}"
    res = requests.get(url)
    if res.status_code != 200:
        return "Error contacting API"
    hashes = (line.split(':') for line in res.text.splitlines())
    for h, count in hashes:
        if h == suffix:
            return f"Leaked {count} times!"
    return "Not found in leaks"

@app.route("/")
def index():
    return render_template("index.html")

@app.route("/check", methods=["POST"])
def check():
    data = request.json
    password = data["password"]
    entropy, level, score = password_strength(password)
    leak_status = check_password_leak(password)
    return jsonify({
        "entropy": entropy,
        "level": level,
        "score": score,
        "leak": leak_status
    })

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=10000)
    
