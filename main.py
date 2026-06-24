import dns.resolver
import requests
import whois
from flask import Flask, jsonify, request

app = Flask(__name__)


@app.route("/scan", methods=["POST"])
def scan():
    ip_list = []
    data = request.json
    target = data["target"]
    w = whois.whois(target)
    d = dns.resolver.resolve(target, "A")
    for ip in d:
        r = requests.get(f"http://ip-api.com/json/{ip}")
        ip_list.append([str(ip), r.json()])
    return jsonify(
        {
            "WHOIS": dict(w),
            "ip": ip_list,
        }
    )


if __name__ == "__main__":
    app.run(
        debug=True, host="0.0.0.0", port=1787
    )  # 1787 is prime , (1787 -11) / 37 = 48
