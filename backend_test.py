from flask import Flask, jsonify, render_template_string, request

app = Flask(__name__)

HTML_PAGE = """
<!DOCTYPE html>
<html lang="it">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Sito di Test - Protetto da WAF</title>
    <style>
        body {
            font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
            background: #f4f6f9;
            color: #222;
            max-width: 780px;
            margin: 30px auto;
            padding: 0 16px;
        }
        h1 { margin-bottom: 4px; color: #1b365d; }
        .subtitle { color: #555; margin-top: 0; margin-bottom: 24px; }
        .card {
            background: #fff;
            border-radius: 8px;
            padding: 18px 20px;
            margin-bottom: 18px;
            box-shadow: 0 2px 6px rgba(0,0,0,0.08);
        }
        .card h2 { margin-top: 0; font-size: 1.1rem; color: #1b365d; }
        input[type="text"], input[type="password"] {
            width: 100%;
            box-sizing: border-box;
            padding: 9px 10px;
            margin: 6px 0 10px;
            border: 1px solid #ccc;
            border-radius: 5px;
            font-size: 0.95rem;
        }
        button {
            background: #1b365d;
            color: #fff;
            border: none;
            padding: 9px 14px;
            border-radius: 5px;
            cursor: pointer;
            font-size: 0.9rem;
            margin-right: 6px;
            margin-top: 4px;
        }
        button:hover { background: #274c82; }
        button.attack { background: #b91c1c; }
        button.attack:hover { background: #991b1b; }
        .result {
            margin-top: 14px;
            padding: 12px;
            border-radius: 6px;
            background: #e6f4ea;
            border-left: 4px solid #1e8e3e;
            font-family: monospace;
            white-space: pre-wrap;
        }
        .result.blocked {
            background: #fce8e6;
            border-left-color: #d93025;
            color: #a50e0e;
        }
    </style>
</head>
<body>
    <h1>Portale Web di Test (Backend :8080)</h1>
    <p class="subtitle">
        Se vedi una risposta verde, la richiesta ha superato il WAF. Se ricevi <strong>403 Forbidden</strong>, il WAF l'ha bloccata.
    </p>

    {% if message %}
    <div class="result">
        <strong>[BACKEND] Richiesta consentita e ricevuta:</strong><br>{{ message }}
    </div>
    <br>
    {% endif %}

    <!-- 1. Test GET (XSS / SQLi / Path Traversal in query string) -->
    <div class="card">
        <h2>1. Barra di ricerca (Test GET)</h2>
        <form action="/search" method="GET">
            <input type="text" id="searchInput" name="q" placeholder="Scrivi qualcosa da cercare..." value="{{ query or '' }}">
            <button type="submit">Invia GET</button>
            <button type="button" class="attack" onclick="fillSearch('<script>alert(1)</script>')">Test XSS</button>
            <button type="button" class="attack" onclick="fillSearch(&quot;1' OR 1=1&quot;)">Test SQLi</button>
            <button type="button" class="attack" onclick="fillSearch('../../etc/passwd')">Test Path Traversal</button>
        </form>
    </div>

    <!-- 2. Test POST Form -->
    <div class="card">
        <h2>2. Form di accesso (Test POST Form)</h2>
        <form action="/login" method="POST">
            <input type="text" id="userInput" name="username" placeholder="Username">
            <input type="password" id="passInput" name="password" placeholder="Password">
            <button type="submit">Invia POST</button>
            <button type="button" class="attack" onclick="fillLogin('admin UNION SELECT * FROM users', '1234')">Test SQLi POST</button>
        </form>
    </div>

    <!-- 3. Test API JSON -->
    <div class="card">
        <h2>3. Invio Commento API (Test Body JSON)</h2>
        <input type="text" id="jsonInput" placeholder="Scrivi un commento...">
        <button type="button" onclick="sendJson()">Invia JSON</button>
        <button type="button" class="attack" onclick="document.getElementById('jsonInput').value='javascript:alert(1)'; sendJson();">Test Payload JSON</button>
        <div id="jsonResult"></div>
    </div>

    <script>
        function fillSearch(val) {
            document.getElementById("searchInput").value = val;
        }
        function fillLogin(u, p) {
            document.getElementById("userInput").value = u;
            document.getElementById("passInput").value = p;
        }
        async function sendJson() {
            const text = document.getElementById("jsonInput").value;
            const box = document.getElementById("jsonResult");
            try {
                const res = await fetch("/api/comment", {
                    method: "POST",
                    headers: { "Content-Type": "application/json" },
                    body: JSON.stringify({ comment: text })
                });
                if (res.status === 403) {
                    box.className = "result blocked";
                    box.textContent = "HTTP 403 Forbidden -> Richiesta bloccata dal WAF!";
                } else {
                    const data = await res.json();
                    box.className = "result";
                    box.textContent = "HTTP " + res.status + " -> " + data.status;
                }
            } catch (err) {
                box.className = "result blocked";
                box.textContent = "Errore di connessione: " + err;
            }
        }
    </script>
</body>
</html>
"""


@app.route("/", methods=["GET"])
def home():
    return render_template_string(HTML_PAGE)


@app.route("/search", methods=["GET"])
def search():
    q = request.args.get("q", "")
    return render_template_string(
        HTML_PAGE,
        query=q,
        message=f"GET /search | Parametro q = {q}",
    )


@app.route("/login", methods=["POST"])
def login():
    username = request.form.get("username", "")
    return render_template_string(
        HTML_PAGE,
        message=f"POST /login | Tentativo accesso per utente: {username}",
    )


@app.route("/api/comment", methods=["POST"])
def api_comment():
    data = request.get_json(silent=True) or {}
    comment = data.get("comment", "")
    return jsonify({"status": f"Commento ricevuto dal backend: {comment}"}), 200


if __name__ == "__main__":
    print("Backend di test avviato su http://127.0.0.1:8080")
    app.run(host="127.0.0.1", port=8080, debug=False)