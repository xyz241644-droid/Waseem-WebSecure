from flask import (
    Flask,
    request,
    redirect,
    url_for,
    render_template_string,
    flash
)

import os

from scanner import scan_website

from database import (
    initialize_database,
    save_scan,
    get_all_scans,
    get_scan,
    delete_scan,
    get_statistics
)


# ============================================================
# WebSecure v1.0
# Professional Defensive Website Security Scanner
# ============================================================

app = Flask(__name__)

app.config["SECRET_KEY"] = os.environ.get(
    "SECRET_KEY",
    "dev-secret-key"
)

initialize_database()


# ============================================================
# SECURITY HEADERS
# ============================================================

@app.after_request
def add_security_headers(response):

    response.headers["X-Content-Type-Options"] = "nosniff"

    response.headers["X-Frame-Options"] = "SAMEORIGIN"

    response.headers["Referrer-Policy"] = (
        "strict-origin-when-cross-origin"
    )

    response.headers["Cache-Control"] = (
        "no-store"
    )

    return response


# ============================================================
# CSS
# ============================================================

STYLE = """
<style>

* {
    box-sizing: border-box;
}

html {
    scroll-behavior: smooth;
}

body {
    margin: 0;
    font-family:
        Arial,
        "Segoe UI",
        sans-serif;

    background:
        radial-gradient(
            circle at top right,
            #172554 0,
            #0f172a 40%,
            #020617 100%
        );

    color: #e2e8f0;
    direction: rtl;
    min-height: 100vh;
}

a {
    text-decoration: none;
}

.container {
    width: 92%;
    max-width: 1150px;
    margin: 35px auto 60px;
}


/* =========================================================
   NAVBAR
   ========================================================= */

.navbar {
    position: sticky;
    top: 0;
    z-index: 100;

    background: rgba(2, 6, 23, 0.94);

    backdrop-filter: blur(12px);

    border-bottom:
        1px solid #1e293b;

    padding: 16px 5%;

    display: flex;
    align-items: center;

    flex-wrap: wrap;

    gap: 10px;
}

.logo {
    font-size: 24px;
    font-weight: bold;

    color: #38bdf8;

    margin-left: 25px;
}

.navbar a {
    color: #cbd5e1;

    padding: 9px 12px;

    border-radius: 8px;

    transition: 0.2s;
}

.navbar a:hover {
    background: #1e293b;
    color: #38bdf8;
}


/* =========================================================
   CARDS
   ========================================================= */

.card {
    background:
        linear-gradient(
            145deg,
            rgba(30, 41, 59, 0.96),
            rgba(15, 23, 42, 0.96)
        );

    border:
        1px solid #334155;

    border-radius: 18px;

    padding: 25px;

    margin-bottom: 20px;

    box-shadow:
        0 10px 30px rgba(0, 0, 0, 0.20);
}

.hero {
    padding: 45px 30px;
    text-align: center;
}

.hero-icon {
    font-size: 55px;
    margin-bottom: 10px;
}

.hero h1 {
    font-size: 38px;
    margin-bottom: 10px;
}

.subtitle {
    color: #94a3b8;
    line-height: 1.8;
}

h1,
h2,
h3 {
    margin-top: 0;
}

h2 {
    margin-bottom: 18px;
}


/* =========================================================
   INPUT
   ========================================================= */

.input-group {
    margin-top: 25px;
}

.input-group label {
    display: block;
    margin-bottom: 10px;
    font-weight: bold;
}

input[type="url"],
input[type="text"] {

    width: 100%;

    padding: 15px 16px;

    border-radius: 10px;

    border:
        1px solid #475569;

    background: #020617;

    color: white;

    font-size: 16px;

    outline: none;

    direction: ltr;

    transition: 0.2s;
}

input[type="url"]:focus,
input[type="text"]:focus {

    border-color: #38bdf8;

    box-shadow:
        0 0 0 3px
        rgba(56, 189, 248, 0.12);
}


/* =========================================================
   BUTTONS
   ========================================================= */

button,
.btn {

    display: inline-flex;

    align-items: center;

    justify-content: center;

    gap: 7px;

    padding: 12px 18px;

    border: none;

    border-radius: 9px;

    background: #0284c7;

    color: white;

    text-decoration: none;

    cursor: pointer;

    font-size: 15px;

    transition: 0.2s;
}

button:hover,
.btn:hover {
    background: #0369a1;
    transform: translateY(-1px);
}

.btn-secondary {
    background: #334155;
}

.btn-secondary:hover {
    background: #475569;
}

.btn-danger {
    background: #dc2626;
}

.btn-danger:hover {
    background: #b91c1c;
}

.btn-success {
    background: #15803d;
}

.btn-success:hover {
    background: #166534;
}

.scan-button {
    width: 100%;
    margin-top: 10px;
    font-size: 17px;
    padding: 15px;
}


/* =========================================================
   GRID
   ========================================================= */

.grid {
    display: grid;

    grid-template-columns:
        repeat(auto-fit, minmax(220px, 1fr));

    gap: 18px;
}

.two-columns {
    display: grid;

    grid-template-columns:
        repeat(auto-fit, minmax(300px, 1fr));

    gap: 20px;
}


/* =========================================================
   FEATURES
   ========================================================= */

.feature {
    background: #0f172a;

    border:
        1px solid #334155;

    border-radius: 13px;

    padding: 20px;
}

.feature-icon {
    font-size: 28px;
    margin-bottom: 10px;
}

.feature h3 {
    margin-bottom: 8px;
}

.feature p {
    color: #94a3b8;
    line-height: 1.7;
}


/* =========================================================
   STATISTICS
   ========================================================= */

.stat {
    background:
        linear-gradient(
            145deg,
            #1e293b,
            #0f172a
        );

    border:
        1px solid #334155;

    border-radius: 15px;

    padding: 22px;

    text-align: center;
}

.stat-icon {
    font-size: 25px;
}

.stat-number {
    font-size: 34px;

    font-weight: bold;

    color: #38bdf8;

    margin: 8px 0;
}

.stat-label {
    color: #94a3b8;
}


/* =========================================================
   SCORE
   ========================================================= */

.score-box {
    text-align: center;

    padding: 25px;

    background: #020617;

    border-radius: 15px;

    border: 1px solid #334155;
}

.score {
    font-size: 58px;

    font-weight: bold;

    line-height: 1;
}

.grade {
    font-size: 32px;

    font-weight: bold;

    margin-top: 10px;
}

.good {
    color: #22c55e;
}

.medium {
    color: #facc15;
}

.bad {
    color: #ef4444;
}


/* =========================================================
   CHECKS
   ========================================================= */

.check {
    display: flex;

    justify-content: space-between;

    align-items: center;

    gap: 15px;

    padding: 15px;

    margin-bottom: 9px;

    background: #020617;

    border:
        1px solid #1e293b;

    border-radius: 10px;
}

.check-name {
    font-weight: bold;
}

.check-result {
    white-space: nowrap;
}


/* =========================================================
   RECOMMENDATIONS
   ========================================================= */

.recommendation {

    background:
        rgba(120, 53, 15, 0.35);

    border:
        1px solid #92400e;

    padding: 14px;

    border-radius: 10px;

    margin-bottom: 9px;

    line-height: 1.7;
}

.error {

    background:
        rgba(127, 29, 29, 0.35);

    border:
        1px solid #991b1b;

    padding: 14px;

    border-radius: 10px;

    margin-bottom: 9px;

    line-height: 1.7;
}

.success {

    background:
        rgba(20, 83, 45, 0.35);

    border:
        1px solid #166534;

    padding: 14px;

    border-radius: 10px;

    margin-bottom: 9px;
}


/* =========================================================
   TABLE
   ========================================================= */

.table-wrapper {
    overflow-x: auto;
}

table {
    width: 100%;

    border-collapse: collapse;

    min-width: 700px;
}

th,
td {

    padding: 14px;

    border-bottom:
        1px solid #334155;

    text-align: right;

    vertical-align: middle;
}

th {
    color: #38bdf8;
    background: #0f172a;
}

tr:hover td {
    background: rgba(30, 41, 59, 0.5);
}


/* =========================================================
   BADGES
   ========================================================= */

.badge {

    display: inline-block;

    padding: 5px 10px;

    border-radius: 20px;

    font-size: 13px;

    font-weight: bold;
}

.badge-success {
    background: #14532d;
    color: #86efac;
}

.badge-warning {
    background: #713f12;
    color: #fde68a;
}

.badge-danger {
    background: #7f1d1d;
    color: #fecaca;
}


/* =========================================================
   ACTIONS
   ========================================================= */

.actions {

    display: flex;

    gap: 9px;

    flex-wrap: wrap;

    margin-top: 20px;
}

.inline-form {
    display: inline;
}


/* =========================================================
   EMPTY STATE
   ========================================================= */

.empty {
    text-align: center;

    padding: 45px 20px;

    color: #94a3b8;
}

.empty-icon {
    font-size: 45px;
    margin-bottom: 10px;
}


/* =========================================================
   FOOTER
   ========================================================= */

.footer {

    text-align: center;

    color: #64748b;

    padding: 25px 10px;

    border-top:
        1px solid #1e293b;

    margin-top: 50px;
}


/* =========================================================
   MOBILE
   ========================================================= */

@media (max-width: 700px) {

    .navbar {
        justify-content: center;
    }

    .logo {
        width: 100%;
        text-align: center;
        margin: 0 0 5px;
    }

    .container {
        width: 94%;
        margin-top: 20px;
    }

    .hero {
        padding: 30px 18px;
    }

    .hero h1 {
        font-size: 30px;
    }

    .score {
        font-size: 46px;
    }

    .check {
        flex-direction: column;
        align-items: flex-start;
    }

    .actions .btn,
    .actions button {
        width: 100%;
    }

}

</style>
"""


# ============================================================
# HELPERS
# ============================================================

def score_class(score):

    try:
        score = int(score)
    except Exception:
        score = 0

    if score >= 75:
        return "good"

    if score >= 50:
        return "medium"

    return "bad"


def status_badge(status):

    if status == "success":
        return "badge-success"

    if status == "partial":
        return "badge-warning"

    return "badge-danger"


def status_label(status):

    labels = {
        "success": "اكتمل الفحص",
        "partial": "فحص جزئي",
        "failed": "فشل الفحص"
    }

    return labels.get(
        status,
        status or "غير معروف"
    )


CHECK_NAMES = {

    "https": "HTTPS",

    "tls": "TLS Certificate",

    "hsts": "HSTS",

    "csp": "Content Security Policy",

    "content_type":
        "X-Content-Type-Options",

    "frame":
        "Frame Protection",

    "referrer":
        "Referrer Policy",

    "cookies":
        "Cookies"

}


# ============================================================
# HOME
# ============================================================

@app.route("/", methods=["GET"])
def home():

    return render_template_string(
        """
        <!DOCTYPE html>

        <html lang="ar">

        <head>

            <meta charset="UTF-8">

            <meta name="viewport"
                  content="width=device-width,
                           initial-scale=1.0">

            <title>
                WebSecure - فحص أمان المواقع
            </title>

            {{ style|safe }}

        </head>

        <body>

        <div class="navbar">

            <div class="logo">
                🛡️ WebSecure
            </div>

            <a href="/">
                الفحص
            </a>

            <a href="/dashboard">
                لوحة التحكم
            </a>

            <a href="/scans">
                السجل
            </a>

        </div>


        <div class="container">

            {% with messages = get_flashed_messages() %}

                {% if messages %}

                    {% for message in messages %}

                    <div class="success">
                        {{ message }}
                    </div>

                    {% endfor %}

                {% endif %}

            {% endwith %}


            <div class="card hero">

                <div class="hero-icon">
                    🛡️
                </div>

                <h1>
                    WebSecure
                </h1>

                <p class="subtitle">
                    Defensive Website Security Scanner
                </p>

                <p class="subtitle">
                    افحص إعدادات الحماية الأساسية
                    لموقع الويب بطريقة منظمة وآمنة.
                </p>


                <form method="POST"
                      action="/scan">

                    <div class="input-group">

                        <label>
                            رابط الموقع
                        </label>

                        <input
                            type="url"
                            name="url"
                            placeholder="https://example.com"
                            maxlength="2048"
                            required
                        >

                        <button
                            class="scan-button"
                            type="submit">

                            🔍 بدء الفحص

                        </button>

                    </div>

                </form>

            </div>


            <div class="card">

                <h2>
                    ماذا يفحص WebSecure؟
                </h2>

                <div class="grid">

                    <div class="feature">

                        <div class="feature-icon">
                            🔐
                        </div>

                        <h3>
                            HTTPS / TLS
                        </h3>

                        <p>
                            التحقق من استخدام HTTPS
                            وفحص شهادة TLS.
                        </p>

                    </div>


                    <div class="feature">

                        <div class="feature-icon">
                            🛡️
                        </div>

                        <h3>
                            Security Headers
                        </h3>

                        <p>
                            تحليل HSTS و CSP
                            و X-Frame-Options.
                        </p>

                    </div>


                    <div class="feature">

                        <div class="feature-icon">
                            🍪
                        </div>

                        <h3>
                            Cookies
                        </h3>

                        <p>
                            فحص Secure و HttpOnly
                            و SameSite.
                        </p>

                    </div>


                    <div class="feature">

                        <div class="feature-icon">
                            📊
                        </div>

                        <h3>
                            Security Score
                        </h3>

                        <p>
                            حساب نتيجة من 100 مع
                            توصيات للتحسين.
                        </p>

                    </div>

                </div>

            </div>


            <div class="card">

                <h2>
                    ⚠️ ملاحظة أمنية
                </h2>

                <p class="subtitle">

                    WebSecure أداة دفاعية لتحليل
                    إعدادات المواقع. استخدمها فقط
                    على المواقع التي تملكها أو لديك
                    تصريح بفحصها.

                </p>

            </div>

        </div>


        <div class="footer">

            WebSecure v1.0 —
            Defensive Website Security Scanner

        </div>

        </body>

        </html>
        """,

        style=STYLE
    )


# ============================================================
# SCAN
# ============================================================

@app.route("/scan", methods=["POST"])
def scan():

    url = request.form.get(
        "url",
        ""
    ).strip()

    if not url:

        flash(
            "يرجى إدخال رابط الموقع."
        )

        return redirect(
            url_for("home")
        )


    # حماية بسيطة من إدخال روابط ضخمة جدًا

    if len(url) > 2048:

        flash(
            "الرابط طويل جدًا."
        )

        return redirect(
            url_for("home")
        )


    # إضافة HTTPS تلقائيًا

    if not url.startswith(
        ("http://", "https://")
    ):

        url = "https://" + url


    try:

        result = scan_website(
            url
        )

    except Exception as error:

        return render_template_string(
            """
            {{ style|safe }}

            <div class="container">

                <div class="card">

                    <h1>
                        حدث خطأ أثناء الفحص
                    </h1>

                    <div class="error">
                        {{ error }}
                    </div>

                    <a class="btn"
                       href="/">

                        العودة للفحص

                    </a>

                </div>

            </div>
            """,

            style=STYLE,

            error=str(error)
        ), 500


    # حفظ النتيجة

    try:

        scan_id = save_scan(
            result
        )

        result["scan_id"] = scan_id

    except Exception as error:

        result["scan_id"] = None

        result.setdefault(
            "errors",
            []
        )

        result["errors"].append(
            "تعذر حفظ نتيجة الفحص: "
            + str(error)
        )


    return render_scan_result(
        result
    )


# ============================================================
# RENDER RESULT
# ============================================================

def render_scan_result(result):

    score = result.get(
        "score",
        0
    )

    grade = result.get(
        "grade",
        "F"
    )

    rating = result.get(
        "rating",
        "ضعيف"
    )

    checks = result.get(
        "checks",
        {}
    )

    recommendations = result.get(
        "recommendations",
        []
    )

    errors = result.get(
        "errors",
        []
    )

    scan_id = result.get(
        "scan_id"
    )

    scan_status = result.get(
        "scan_status",
        "failed"
    )


    return render_template_string(
        """
        <!DOCTYPE html>

        <html lang="ar">

        <head>

            <meta charset="UTF-8">

            <meta name="viewport"
                  content="width=device-width,
                           initial-scale=1.0">

            <title>
                نتيجة الفحص - WebSecure
            </title>

            {{ style|safe }}

        </head>

        <body>


        <div class="navbar">

            <div class="logo">
                🛡️ WebSecure
            </div>

            <a href="/">
                فحص جديد
            </a>

            <a href="/dashboard">
                لوحة التحكم
            </a>

            <a href="/scans">
                السجل
            </a>

        </div>


        <div class="container">


            <div class="card">

                <h1>
                    📊 نتيجة الفحص
                </h1>

                <p class="subtitle">

                    الموقع:

                    <strong dir="ltr">
                        {{ result.get("url", "") }}
                    </strong>

                </p>


                <div class="score-box">

                    <div class="score
                        {{ score_class(score) }}">

                        {{ score }}/100

                    </div>


                    <div class="grade
                        {{ score_class(score) }}">

                        {{ grade }}

                    </div>


                    <p>
                        {{ rating }}
                    </p>


                    <span class="badge
                        {{ status_badge(scan_status) }}">

                        {{ status_label(scan_status) }}

                    </span>

                </div>

            </div>


            <div class="card">

                <h2>
                    🛡️ الفحوصات الأمنية
                </h2>


                {% for name, check
                   in checks.items() %}

                <div class="check">

                    <span class="check-name">

                        {{ names.get(name, name) }}

                    </span>


                    <span class="check-result">

                        <strong>
                            {{ check.get("score", 0) }}
                            /
                            {{ check.get("max", 0) }}
                        </strong>

                        &nbsp;

                        {% if check.get("status") %}

                            <span class="good">
                                ✓ آمن
                            </span>

                        {% else %}

                            <span class="bad">
                                ✗ يحتاج مراجعة
                            </span>

                        {% endif %}

                    </span>

                </div>

                {% endfor %}

            </div>


            <div class="card">

                <h2>
                    📝 الملخص
                </h2>

                <p class="subtitle">
                    {{ result.get("summary", "") }}
                </p>

            </div>


            {% if recommendations %}

            <div class="card">

                <h2>
                    💡 التوصيات
                </h2>

                {% for item in recommendations %}

                <div class="recommendation">

                    ⚠️ {{ item }}

                </div>

                {% endfor %}

            </div>

            {% endif %}


            {% if errors %}

            <div class="card">

                <h2>
                    ⚠️ الأخطاء
                </h2>

                {% for error in errors %}

                <div class="error">
                    {{ error }}
                </div>

                {% endfor %}

            </div>

            {% endif %}


            <div class="two-columns">


                <div class="card">

                    <h2>
                        ℹ️ معلومات الفحص
                    </h2>

                    <p>
                        الحالة:
                        <strong>
                            {{ status_label(scan_status) }}
                        </strong>
                    </p>

                    <p>
                        مدة الفحص:
                        <strong>
                            {{ result.get(
                                "duration",
                                0
                            ) }}
                            ثانية
                        </strong>
                    </p>

                    <p>
                        وقت الفحص:
                        <strong>
                            {{ result.get(
                                "scan_time",
                                ""
                            ) }}
                        </strong>
                    </p>

                </div>


                <div class="card">

                    <h2>
                        🌐 معلومات الموقع
                    </h2>

                    <p>
                        الرابط النهائي:
                    </p>

                    <p dir="ltr">

                        {{ result.get(
                            "final_url",
                            ""
                        ) }}

                    </p>

                    {% if result.get("server") %}

                    <p>
                        Server:
                        <strong dir="ltr">
                            {{ result.get(
                                "server"
                            ) }}
                        </strong>
                    </p>

                    {% endif %}

                </div>

            </div>


            <div class="actions">

                <a class="btn"
                   href="/">

                    🔍 فحص جديد

                </a>


                <a class="btn btn-secondary"
                   href="/scans">

                    📋 سجل الفحوصات

                </a>


                {% if scan_id %}

                <a class="btn btn-success"
                   href="/scan/{{ scan_id }}">

                    📄 فتح التفاصيل

                </a>

                {% endif %}

            </div>


        </div>


        <div class="footer">

            WebSecure v1.0

        </div>


        </body>

        </html>
        """,

        style=STYLE,

        result=result,

        score=score,

        grade=grade,

        rating=rating,

        checks=checks,

        recommendations=recommendations,

        errors=errors,

        scan_id=scan_id,

        scan_status=scan_status,

        score_class=score_class,

        status_badge=status_badge,

        status_label=status_label,

        names=CHECK_NAMES
    )


# ============================================================
# SCAN DETAILS
# ============================================================

@app.route(
    "/scan/<int:scan_id>",
    methods=["GET"]
)
def scan_details(scan_id):

    result = get_scan(
        scan_id
    )

    if result is None:

        return render_template_string(
            """
            {{ style|safe }}

            <div class="container">

                <div class="card empty">

                    <div class="empty-icon">
                        🔎
                    </div>

                    <h1>
                        الفحص غير موجود
                    </h1>

                    <p>
                        ربما تم حذف النتيجة.
                    </p>

                    <a class="btn"
                       href="/scans">

                        العودة للسجل

                    </a>

                </div>

            </div>
            """,

            style=STYLE
        ), 404


    result["scan_id"] = scan_id

    return render_scan_result(
        result
    )


# ============================================================
# SCANS HISTORY
# ============================================================

@app.route(
    "/scans",
    methods=["GET"]
)
def scans():

    rows = get_all_scans()


    return render_template_string(
        """
        <!DOCTYPE html>

        <html lang="ar">

        <head>

            <meta charset="UTF-8">

            <meta name="viewport"
                  content="width=device-width,
                           initial-scale=1.0">

            <title>
                سجل الفحوصات - WebSecure
            </title>

            {{ style|safe }}

        </head>

        <body>


        <div class="navbar">

            <div class="logo">
                🛡️ WebSecure
            </div>

            <a href="/">
                الفحص
            </a>

            <a href="/dashboard">
                لوحة التحكم
            </a>

            <a href="/scans">
                السجل
            </a>

        </div>


        <div class="container">


            <div class="card">

                <h1>
                    📋 سجل الفحوصات
                </h1>

                <p class="subtitle">
                    جميع نتائج الفحص المحفوظة
                    في قاعدة بيانات WebSecure.
                </p>

            </div>


            {% if rows %}

            <div class="card">

                <div class="table-wrapper">

                    <table>

                        <thead>

                            <tr>

                                <th>
                                    #
                                </th>

                                <th>
                                    الرابط
                                </th>

                                <th>
                                    النتيجة
                                </th>

                                <th>
                                    التقييم
                                </th>

                                <th>
                                    الحالة
                                </th>

                                <th>
                                    التاريخ
                                </th>

                                <th>
                                    الإجراءات
                                </th>

                            </tr>

                        </thead>


                        <tbody>

                        {% for row in rows %}

                        <tr>

                            <td>
                                {{ row["id"] }}
                            </td>


                            <td dir="ltr">

                                {{ row["url"] }}

                            </td>


                            <td>

                                <strong
                                    class="{{ score_class(
                                        row['score']
                                    ) }}">

                                    {{ row["score"] }}/100

                                </strong>

                            </td>


                            <td>

                                {{ row["grade"] }}
                                -
                                {{ row["rating"] }}

                            </td>


                            <td>

                                <span class="badge
                                    {{ status_badge(
                                        row["scan_status"]
                                    ) }}">

                                    {{ status_label(
                                        row["scan_status"]
                                    ) }}

                                </span>

                            </td>


                            <td>
                                {{ row["scan_time"] }}
                            </td>


                            <td>

                                <div class="actions">

                                    <a
                                      class="btn"
                                      href="/scan/{{ row['id'] }}">

                                        عرض

                                    </a>


                                    <form
                                      class="inline-form"
                                      method="POST"
                                      action="/scan/{{ row['id'] }}/delete"
                                      onsubmit="
                                      return confirm(
                                      'هل تريد حذف نتيجة الفحص؟'
                                      );
                                      ">

                                        <button
                                            type="submit"
                                            class="btn-danger">

                                            حذف

                                        </button>

                                    </form>

                                </div>

                            </td>

                        </tr>

                        {% endfor %}

                        </tbody>

                    </table>

                </div>

            </div>

            {% else %}

            <div class="card empty">

                <div class="empty-icon">
                    📋
                </div>

                <h2>
                    لا توجد فحوصات
                </h2>

                <p>
                    لم يتم إجراء أي فحص حتى الآن.
                </p>

                <a class="btn"
                   href="/">

                    🔍 ابدأ أول فحص

                </a>

            </div>

            {% endif %}


        </div>


        <div class="footer">

            WebSecure v1.0

        </div>


        </body>

        </html>
        """,

        style=STYLE,

        rows=rows,

        score_class=score_class,

        status_badge=status_badge,

        status_label=status_label
    )


# ============================================================
# DASHBOARD
# ============================================================

@app.route(
    "/dashboard",
    methods=["GET"]
)
def dashboard():

    stats = get_statistics()


    return render_template_string(
        """
        <!DOCTYPE html>

        <html lang="ar">

        <head>

            <meta charset="UTF-8">

            <meta name="viewport"
                  content="width=device-width,
                           initial-scale=1.0">

            <title>
                Dashboard - WebSecure
            </title>

            {{ style|safe }}

        </head>

        <body>


        <div class="navbar">

            <div class="logo">
                🛡️ WebSecure
            </div>

            <a href="/">
                الفحص
            </a>

            <a href="/dashboard">
                لوحة التحكم
            </a>

            <a href="/scans">
                السجل
            </a>

        </div>


        <div class="container">


            <div class="card">

                <h1>
                    📊 لوحة التحكم
                </h1>

                <p class="subtitle">
                    نظرة عامة على نتائج WebSecure.
                </p>

            </div>


            <div class="grid">


                <div class="stat">

                    <div class="stat-icon">
                        🔍
                    </div>

                    <div class="stat-number">
                        {{ stats["total"] }}
                    </div>

                    <div class="stat-label">
                        إجمالي الفحوصات
                    </div>

                </div>


                <div class="stat">

                    <div class="stat-icon">
                        📈
                    </div>

                    <div class="stat-number">
                        {{ stats["average"] }}
                    </div>

                    <div class="stat-label">
                        متوسط النتيجة
                    </div>

                </div>


                <div class="stat">

                    <div class="stat-icon">
                        🏆
                    </div>

                    <div class="stat-number">
                        {{ stats["highest"] }}
                    </div>

                    <div class="stat-label">
                        أعلى نتيجة
                    </div>

                </div>


                <div class="stat">

                    <div class="stat-icon">
                        ⚠️
                    </div>

                    <div class="stat-number">
                        {{ stats["lowest"] }}
                    </div>

                    <div class="stat-label">
                        أقل نتيجة
                    </div>

                </div>


            </div>


            <div class="two-columns">


                <div class="card">

                    <h2>
                        🎯 توزيع التقييمات
                    </h2>


                    {% for grade, count
                       in stats["grades"].items() %}

                    <div class="check">

                        <span class="check-name">

                            التقييم {{ grade }}

                        </span>

                        <strong>

                            {{ count }}

                        </strong>

                    </div>

                    {% endfor %}

                </div>


                <div class="card">

                    <h2>
                        🛡️ حالة النظام
                    </h2>

                    <div class="success">

                        ✓ قاعدة البيانات تعمل.

                    </div>

                    <div class="success">

                        ✓ محرك الفحص متصل.

                    </div>

                    <div class="success">

                        ✓ WebSecure جاهز.

                    </div>

                </div>


            </div>


            <div class="card">

                <h2>
                    🕒 آخر الفحوصات
                </h2>


                {% if stats["latest"] %}

                <div class="table-wrapper">

                    <table>

                        <thead>

                            <tr>

                                <th>
                                    الرابط
                                </th>

                                <th>
                                    النتيجة
                                </th>

                                <th>
                                    التقييم
                                </th>

                                <th>
                                    الحالة
                                </th>

                                <th>
                                    التاريخ
                                </th>

                            </tr>

                        </thead>


                        <tbody>

                        {% for row
                           in stats["latest"] %}

                        <tr>

                            <td dir="ltr">
                                {{ row["url"] }}
                            </td>

                            <td>

                                <strong
                                  class="{{ score_class(
                                      row['score']
                                  ) }}">

                                    {{ row["score"] }}/100

                                </strong>

                            </td>

                            <td>

                                {{ row["grade"] }}
                                -
                                {{ row["rating"] }}

                            </td>

                            <td>

                                <span class="badge
                                  {{ status_badge(
                                      row["scan_status"]
                                  ) }}">

                                    {{ status_label(
                                        row["scan_status"]
                                    ) }}

                                </span>

                            </td>

                            <td>
                                {{ row["scan_time"] }}
                            </td>

                        </tr>

                        {% endfor %}

                        </tbody>

                    </table>

                </div>

                {% else %}

                <div class="empty">

                    <div class="empty-icon">
                        📊
                    </div>

                    لا توجد بيانات بعد.

                </div>

                {% endif %}

            </div>


            <div class="actions">

                <a class="btn"
                   href="/">

                    🔍 فحص جديد

                </a>

                <a class="btn btn-secondary"
                   href="/scans">

                    📋 فتح السجل

                </a>

            </div>


        </div>


        <div class="footer">

            WebSecure v1.0 —
            Defensive Website Security Scanner

        </div>


        </body>

        </html>
        """,

        style=STYLE,

        stats=stats,

        score_class=score_class,

        status_badge=status_badge,

        status_label=status_label
    )


# ============================================================
# DELETE SCAN
# ============================================================

@app.route(
    "/scan/<int:scan_id>/delete",
    methods=["POST"]
)
def delete_scan_route(scan_id):

    delete_scan(
        scan_id
    )

    flash(
        "تم حذف نتيجة الفحص."
    )

    return redirect(
        url_for("scans")
    )


# ============================================================
# 404
# ============================================================

@app.errorhandler(404)
def not_found(error):

    return render_template_string(
        """
        {{ style|safe }}

        <div class="container">

            <div class="card empty">

                <div class="empty-icon">
                    🔎
                </div>

                <h1>
                    404
                </h1>

                <p>
                    الصفحة غير موجودة.
                </p>

                <a class="btn"
                   href="/">

                    الصفحة الرئيسية

                </a>

            </div>

        </div>
        """,

        style=STYLE
    ), 404


# ============================================================
# 500
# ============================================================

@app.errorhandler(500)
def internal_error(error):

    return render_template_string(
        """
        {{ style|safe }}

        <div class="container">

            <div class="card">

                <h1>
                    حدث خطأ داخلي
                </h1>

                <div class="error">

                    WebSecure واجه مشكلة أثناء
                    معالجة الطلب.

                </div>

                <a class="btn"
                   href="/">

                    العودة للرئيسية

                </a>

            </div>

        </div>
        """,

        style=STYLE
    ), 500


# ============================================================
# RUN
# ============================================================

if __name__ == "__main__":

    print("=" * 60)

    print(
        "              WebSecure v1.0"
    )

    print(
        "       Defensive Website Security Scanner"
    )

    print("=" * 60)

    print()

    print(
        "Server running on:"
    )

    print(
        "http://127.0.0.1:5000"
    )

    print()

    app.run(
        host="0.0.0.0",
        port=5000,
        debug=False
    )