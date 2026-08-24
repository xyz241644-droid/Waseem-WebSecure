import requests
import socket
import ssl
import time

from urllib.parse import (
    urlparse,
    parse_qs,
    unquote
)

from datetime import datetime, timezone
from http.cookies import SimpleCookie


# =========================================================
# WebSecure v0.8
# Defensive Website Security Scanner
# =========================================================

VERSION = "0.8"

USER_AGENT = f"WebSecure/{VERSION} Defensive Scanner"

REQUEST_TIMEOUT = 10


SECURITY_WEIGHTS = {
    "https": 20,
    "tls": 20,
    "hsts": 15,
    "csp": 15,
    "content_type": 10,
    "frame": 5,
    "referrer": 5,
    "cookies": 10
}


# =========================================================
# Grade
# =========================================================

def get_grade(score):

    if score >= 90:
        return "A", "ممتاز"

    if score >= 75:
        return "B", "جيد"

    if score >= 50:
        return "C", "متوسط"

    if score >= 25:
        return "D", "يحتاج تحسين"

    return "F", "ضعيف"


# =========================================================
# Normalize / Google Redirect URL
# =========================================================

def normalize_target_url(url):

    url = (url or "").strip()

    if not url:
        return "", False

    # إضافة HTTPS إذا لم يكتب المستخدم البروتوكول
    if not url.startswith(("http://", "https://")):
        url = "https://" + url

    parsed = urlparse(url)

    # -----------------------------------------------------
    # Google redirect
    # مثال:
    # https://www.google.com/url?...&url=https://example.com/...
    # -----------------------------------------------------

    hostname = (parsed.hostname or "").lower()

    google_hosts = {
        "google.com",
        "www.google.com",
        "google.ps",
        "www.google.ps"
    }

    if hostname in google_hosts and parsed.path == "/url":

        query = parse_qs(
            parsed.query,
            keep_blank_values=True
        )

        target_values = query.get("url", [])

        if target_values:

            target = unquote(
                target_values[0]
            ).strip()

            if target.startswith(
                ("http://", "https://")
            ):

                return target, True

    return url, False


# =========================================================
# Empty Result
# =========================================================

def create_empty_result(url):

    return {
        "url": url,
        "original_url": url,
        "normalized_url": url,
        "redirect_source": None,

        "final_url": "",

        "score": 0,
        "grade": "F",
        "rating": "ضعيف",

        "summary": "",

        "scan_status": "failed",
        "scan_time": "",
        "started_at": "",
        "finished_at": "",
        "duration": 0,

        "checks": {
            "https": {
                "score": 0,
                "max": 20,
                "status": False
            },

            "tls": {
                "score": 0,
                "max": 20,
                "status": False
            },

            "hsts": {
                "score": 0,
                "max": 15,
                "status": False
            },

            "csp": {
                "score": 0,
                "max": 15,
                "status": False
            },

            "content_type": {
                "score": 0,
                "max": 10,
                "status": False
            },

            "frame": {
                "score": 0,
                "max": 5,
                "status": False
            },

            "referrer": {
                "score": 0,
                "max": 5,
                "status": False
            },

            "cookies": {
                "score": 0,
                "max": 10,
                "status": False
            }
        },

        "tls": {},
        "headers": {},
        "cookies": [],
        "server": None,

        "recommendations": [],
        "errors": []
    }


# =========================================================
# Recommendation Helper
# =========================================================

def add_recommendation(result, message):

    if message not in result["recommendations"]:
        result["recommendations"].append(message)


# =========================================================
# TLS Certificate
# =========================================================

def get_tls_certificate(hostname, port=443):

    result = {
        "available": False,
        "subject": "",
        "issuer": "",
        "expires": "",
        "days_remaining": None,
        "valid": False,
        "error": None
    }

    try:

        context = ssl.create_default_context()

        with socket.create_connection(
            (hostname, port),
            timeout=REQUEST_TIMEOUT
        ) as sock:

            with context.wrap_socket(
                sock,
                server_hostname=hostname
            ) as secure_socket:

                certificate = (
                    secure_socket.getpeercert()
                )

                result["available"] = True

                subject = certificate.get(
                    "subject",
                    []
                )

                subject_parts = []

                for group in subject:

                    for key, value in group:

                        if key == "commonName":
                            subject_parts.append(
                                value
                            )

                result["subject"] = ", ".join(
                    subject_parts
                )

                issuer = certificate.get(
                    "issuer",
                    []
                )

                issuer_parts = []

                for group in issuer:

                    for key, value in group:

                        if key == "commonName":
                            issuer_parts.append(
                                value
                            )

                result["issuer"] = ", ".join(
                    issuer_parts
                )

                expire_string = certificate.get(
                    "notAfter"
                )

                if expire_string:

                    expire_date = datetime.strptime(
                        expire_string,
                        "%b %d %H:%M:%S %Y %Z"
                    )

                    expire_date = expire_date.replace(
                        tzinfo=timezone.utc
                    )

                    now = datetime.now(
                        timezone.utc
                    )

                    remaining = (
                        expire_date - now
                    ).days

                    result["expires"] = (
                        expire_date.strftime(
                            "%Y-%m-%d %H:%M UTC"
                        )
                    )

                    result["days_remaining"] = (
                        remaining
                    )

                    result["valid"] = (
                        remaining >= 0
                    )

    except Exception as error:

        result["error"] = str(error)

    return result


# =========================================================
# Cookie Information
# =========================================================

def get_cookie_information(response):

    cookies = []

    try:

        raw_headers = []

        if hasattr(response.raw, "headers"):

            header_object = response.raw.headers

            if hasattr(
                header_object,
                "getlist"
            ):

                raw_headers = (
                    header_object.getlist(
                        "Set-Cookie"
                    )
                )

        if not raw_headers:

            single_header = response.headers.get(
                "Set-Cookie"
            )

            if single_header:
                raw_headers = [single_header]

        for header_value in raw_headers:

            cookie = SimpleCookie()

            cookie.load(header_value)

            for name, morsel in cookie.items():

                secure = bool(
                    morsel["secure"]
                )

                httponly = bool(
                    morsel["httponly"]
                )

                samesite = (
                    morsel["samesite"]
                    or "غير محدد"
                )

                samesite = samesite.lower()

                cookies.append({
                    "name": name,
                    "secure": secure,
                    "httponly": httponly,
                    "samesite": samesite
                })

    except Exception:

        pass

    return cookies


# =========================================================
# Cookie Score
# =========================================================

def calculate_cookie_score(cookies):

    if not cookies:
        return 10

    total = 0

    for cookie in cookies:

        cookie_score = 0

        if cookie.get("secure"):
            cookie_score += 4

        if cookie.get("httponly"):
            cookie_score += 3

        samesite = cookie.get(
            "samesite",
            "غير محدد"
        )

        if samesite in (
            "strict",
            "lax"
        ):
            cookie_score += 3

        elif samesite == "none":

            if cookie.get("secure"):
                cookie_score += 3
            else:
                cookie_score += 1

        total += cookie_score

    average = total / len(cookies)

    return max(
        0,
        min(
            round(average),
            10
        )
    )


# =========================================================
# HSTS Analysis
# =========================================================

def analyze_hsts(value):

    result = {
        "present": False,
        "valid": False,
        "max_age": None,
        "include_subdomains": False,
        "preload": False,
        "quality": "غير موجود"
    }

    if not value:
        return result

    result["present"] = True

    value_lower = value.lower()

    parts = [
        item.strip()
        for item in value_lower.split(";")
        if item.strip()
    ]

    for part in parts:

        if part.startswith("max-age="):

            try:

                result["max_age"] = int(
                    part.split("=", 1)[1]
                )

            except Exception:

                pass

    result["include_subdomains"] = (
        "includesubdomains" in parts
    )

    result["preload"] = (
        "preload" in parts
    )

    max_age = result["max_age"]

    if max_age is None:

        result["quality"] = "max-age غير صالح"

        return result

    if max_age <= 0:

        result["quality"] = "max-age غير صالح"

        return result

    result["valid"] = True

    if max_age >= 31536000:
        result["quality"] = "قوي"

    elif max_age >= 15552000:
        result["quality"] = "جيد"

    else:
        result["quality"] = "قصير"

    return result


# =========================================================
# CSP Analysis
# =========================================================

def analyze_csp(value):

    result = {
        "present": False,
        "has_default_src": False,
        "has_script_src": False,
        "has_object_src": False,
        "has_frame_ancestors": False,
        "unsafe_inline": False,
        "unsafe_eval": False,
        "quality": "غير موجود"
    }

    if not value:
        return result

    result["present"] = True

    value_lower = value.lower()

    directives = {}

    for item in value_lower.split(";"):

        item = item.strip()

        if not item:
            continue

        pieces = item.split()

        if not pieces:
            continue

        directive_name = pieces[0]

        directives[directive_name] = pieces[1:]

    result["has_default_src"] = (
        "default-src" in directives
    )

    result["has_script_src"] = (
        "script-src" in directives
    )

    result["has_object_src"] = (
        "object-src" in directives
    )

    result["has_frame_ancestors"] = (
        "frame-ancestors" in directives
    )

    for values in directives.values():

        if "'unsafe-inline'" in values:
            result["unsafe_inline"] = True

        if "'unsafe-eval'" in values:
            result["unsafe_eval"] = True

    quality_score = 0

    if result["has_default_src"]:
        quality_score += 1

    if result["has_script_src"]:
        quality_score += 1

    if result["has_object_src"]:
        quality_score += 1

    if result["has_frame_ancestors"]:
        quality_score += 1

    if not result["unsafe_inline"]:
        quality_score += 1

    if not result["unsafe_eval"]:
        quality_score += 1

    if quality_score >= 5:
        result["quality"] = "جيدة"

    elif quality_score >= 3:
        result["quality"] = "متوسطة"

    else:
        result["quality"] = "ضعيفة"

    return result


# =========================================================
# Referrer Policy
# =========================================================

def analyze_referrer_policy(value):

    result = {
        "present": False,
        "value": "",
        "quality": "غير موجود",
        "score": 0
    }

    if not value:
        return result

    policy = value.strip().lower()

    result["present"] = True
    result["value"] = value.strip()

    strong = {
        "no-referrer": 5,
        "same-origin": 5,
        "strict-origin": 5,
        "strict-origin-when-cross-origin": 5
    }

    medium = {
        "origin": 4,
        "origin-when-cross-origin": 4,
        "no-referrer-when-downgrade": 2
    }

    if policy in strong:

        result["score"] = 5
        result["quality"] = "جيدة"

    elif policy in medium:

        result["score"] = medium[policy]
        result["quality"] = "متوسطة"

    elif policy == "unsafe-url":

        result["score"] = 1
        result["quality"] = "ضعيفة"

    else:

        result["score"] = 2
        result["quality"] = "غير معروفة"

    return result


# =========================================================
# Frame Protection
# =========================================================

def analyze_frame_headers(headers):

    x_frame = headers.get(
        "X-Frame-Options"
    )

    csp = headers.get(
        "Content-Security-Policy"
    )

    x_frame_valid = False

    if x_frame:

        x_frame_value = (
            x_frame.strip().upper()
        )

        if x_frame_value in (
            "DENY",
            "SAMEORIGIN"
        ):

            x_frame_valid = True

    csp_frame_ancestors = False

    if csp:

        csp_frame_ancestors = (
            "frame-ancestors"
            in csp.lower()
        )

    protected = (
        x_frame_valid
        or csp_frame_ancestors
    )

    return {
        "x_frame_options": bool(x_frame),
        "x_frame_valid": x_frame_valid,
        "csp_frame_ancestors": csp_frame_ancestors,
        "protected": protected
    }


# =========================================================
# Finalize
# =========================================================

def finalize_result(result, start_time):

    result["duration"] = round(
        time.time() - start_time,
        2
    )

    if not result.get("scan_time"):

        result["scan_time"] = (
            datetime.now().strftime(
                "%Y-%m-%d %H:%M:%S"
            )
        )

    result["finished_at"] = (
        datetime.now().strftime(
            "%Y-%m-%d %H:%M:%S"
        )
    )

    return result


# =========================================================
# Main Scanner
# =========================================================

def scan_website(url):

    start_time = time.time()

    normalized_url, was_google_redirect = (
        normalize_target_url(url)
    )

    result = create_empty_result(
        normalized_url
    )

    result["original_url"] = url
    result["normalized_url"] = normalized_url

    if was_google_redirect:

        result["redirect_source"] = (
            "Google Redirect"
        )

        result["errors"].append(
            "تم اكتشاف رابط تحويل من Google "
            "وتم استخراج رابط الموقع الحقيقي."
        )

    result["scan_time"] = (
        datetime.now().strftime(
            "%Y-%m-%d %H:%M:%S"
        )
    )

    result["started_at"] = result["scan_time"]

    try:

        # -------------------------------------------------
        # URL Validation
        # -------------------------------------------------

        parsed = urlparse(
            normalized_url
        )

        if parsed.scheme not in (
            "http",
            "https"
        ):

            result["errors"].append(
                "الرابط يجب أن يبدأ بـ "
                "http:// أو https://"
            )

            result["scan_status"] = "failed"

            return finalize_result(
                result,
                start_time
            )

        if not parsed.hostname:

            result["errors"].append(
                "تعذر قراءة اسم النطاق."
            )

            result["scan_status"] = "failed"

            return finalize_result(
                result,
                start_time
            )

        # -------------------------------------------------
        # Request
        # -------------------------------------------------

        response = requests.get(
            normalized_url,
            timeout=REQUEST_TIMEOUT,
            allow_redirects=True,
            headers={
                "User-Agent": USER_AGENT,
                "Accept": (
                    "text/html,"
                    "application/xhtml+xml"
                )
            }
        )

        result["final_url"] = response.url

        final_url = urlparse(
            response.url
        )

        headers = response.headers

        # -------------------------------------------------
        # HTTP Status
        # -------------------------------------------------

        result["http_status"] = (
            response.status_code
        )

        # -------------------------------------------------
        # HTTPS
        # -------------------------------------------------

        if final_url.scheme == "https":

            result["checks"]["https"]["score"] = 20
            result["checks"]["https"]["status"] = True

        else:

            add_recommendation(
                result,
                "استخدم HTTPS لحماية الاتصال."
            )

        # -------------------------------------------------
        # TLS
        # -------------------------------------------------

        if final_url.scheme == "https":

            tls = get_tls_certificate(
                final_url.hostname,
                final_url.port or 443
            )

            result["tls"] = tls

            if tls["available"] and tls["valid"]:

                result["checks"]["tls"]["score"] = 20
                result["checks"]["tls"]["status"] = True

            else:

                add_recommendation(
                    result,
                    "راجع شهادة TLS الخاصة بالموقع."
                )

            days_remaining = tls.get(
                "days_remaining"
            )

            if (
                days_remaining is not None
                and days_remaining < 30
            ):

                add_recommendation(
                    result,
                    "شهادة TLS ستنتهي خلال أقل "
                    "من 30 يومًا."
                )

        # -------------------------------------------------
        # HSTS
        # -------------------------------------------------

        hsts_value = headers.get(
            "Strict-Transport-Security"
        )

        hsts = analyze_hsts(
            hsts_value
        )

        result["headers"]["HSTS"] = hsts

        if hsts["valid"]:

            hsts_score = 10

            max_age = hsts["max_age"]

            if max_age >= 31536000:
                hsts_score += 3

            elif max_age >= 15552000:
                hsts_score += 2

            else:
                hsts_score += 1

            if hsts["include_subdomains"]:
                hsts_score += 1

            if hsts["preload"]:
                hsts_score += 1

            hsts_score = min(
                hsts_score,
                15
            )

            result["checks"]["hsts"]["score"] = (
                hsts_score
            )

            result["checks"]["hsts"]["status"] = (
                hsts_score >= 10
            )

            if hsts_score < 15:

                add_recommendation(
                    result,
                    "يمكن تحسين إعدادات HSTS."
                )

        else:

            add_recommendation(
                result,
                "فعّل HSTS باستخدام max-age مناسب."
            )

        # -------------------------------------------------
        # CSP
        # -------------------------------------------------

        csp_value = headers.get(
            "Content-Security-Policy"
        )

        csp = analyze_csp(
            csp_value
        )

        result["headers"]["CSP"] = csp

        if csp["present"]:

            csp_score = 5

            if csp["has_default_src"]:
                csp_score += 2

            if csp["has_script_src"]:
                csp_score += 2

            if csp["has_object_src"]:
                csp_score += 2

            if csp["has_frame_ancestors"]:
                csp_score += 2

            if not csp["unsafe_inline"]:
                csp_score += 1

            if not csp["unsafe_eval"]:
                csp_score += 1

            csp_score = min(
                csp_score,
                15
            )

            result["checks"]["csp"]["score"] = (
                csp_score
            )

            result["checks"]["csp"]["status"] = (
                csp_score >= 10
            )

            if csp["unsafe_inline"]:

                add_recommendation(
                    result,
                    "راجع استخدام unsafe-inline ضمن CSP."
                )

            if csp["unsafe_eval"]:

                add_recommendation(
                    result,
                    "راجع استخدام unsafe-eval ضمن CSP."
                )

            if csp_score < 15:

                add_recommendation(
                    result,
                    "راجع سياسة CSP وأكمل "
                    "التوجيهات الأمنية المناسبة."
                )

        else:

            add_recommendation(
                result,
                "أضف Content-Security-Policy."
            )

        # -------------------------------------------------
        # X-Content-Type-Options
        # -------------------------------------------------

        content_type = headers.get(
            "X-Content-Type-Options"
        )

        result["headers"][
            "X-Content-Type-Options"
        ] = content_type or ""

        if (
            content_type
            and content_type.strip().lower()
            == "nosniff"
        ):

            result["checks"][
                "content_type"
            ]["score"] = 10

            result["checks"][
                "content_type"
            ]["status"] = True

        else:

            add_recommendation(
                result,
                "استخدم X-Content-Type-Options: nosniff."
            )

        # -------------------------------------------------
        # Frame Protection
        # -------------------------------------------------

        frame = analyze_frame_headers(
            headers
        )

        result["headers"][
            "X-Frame-Options"
        ] = frame

        if frame["protected"]:

            result["checks"]["frame"]["score"] = 5
            result["checks"]["frame"]["status"] = True

        else:

            add_recommendation(
                result,
                "أضف X-Frame-Options أو "
                "frame-ancestors ضمن CSP."
            )

        # -------------------------------------------------
        # Referrer Policy
        # -------------------------------------------------

        referrer_value = headers.get(
            "Referrer-Policy"
        )

        referrer = analyze_referrer_policy(
            referrer_value
        )

        result["headers"][
            "Referrer-Policy"
        ] = referrer

        result["checks"]["referrer"]["score"] = (
            referrer["score"]
        )

        result["checks"]["referrer"]["status"] = (
            referrer["score"] >= 4
        )

        if not referrer["present"]:

            add_recommendation(
                result,
                "حدد Referrer-Policy مناسبة."
            )

        elif referrer["score"] < 4:

            add_recommendation(
                result,
                "راجع قيمة Referrer-Policy."
            )

        # -------------------------------------------------
        # Cookies
        # -------------------------------------------------

        cookies = get_cookie_information(
            response
        )

        result["cookies"] = cookies

        cookie_score = calculate_cookie_score(
            cookies
        )

        result["checks"]["cookies"]["score"] = (
            cookie_score
        )

        result["checks"]["cookies"]["status"] = (
            cookie_score >= 7
        )

        for cookie in cookies:

            cookie_name = cookie["name"]

            if not cookie["secure"]:

                add_recommendation(
                    result,
                    "فعّل Secure للـCookie: "
                    + cookie_name
                )

            if not cookie["httponly"]:

                add_recommendation(
                    result,
                    "راجع HttpOnly للـCookie: "
                    + cookie_name
                )

            if cookie["samesite"] == "غير محدد":

                add_recommendation(
                    result,
                    "راجع SameSite للـCookie: "
                    + cookie_name
                )

            elif (
                cookie["samesite"] == "none"
                and not cookie["secure"]
            ):

                add_recommendation(
                    result,
                    "Cookie تستخدم SameSite=None "
                    "بدون Secure: "
                    + cookie_name
                )

        # -------------------------------------------------
        # Server
        # -------------------------------------------------

        result["server"] = headers.get(
            "Server"
        )

        # -------------------------------------------------
        # Score
        # -------------------------------------------------

        total_score = 0

        for check in result["checks"].values():

            total_score += check["score"]

        result["score"] = max(
            0,
            min(
                total_score,
                100
            )
        )

        # -------------------------------------------------
        # Grade
        # -------------------------------------------------

        grade, rating = get_grade(
            result["score"]
        )

        result["grade"] = grade
        result["rating"] = rating

        # -------------------------------------------------
        # Status
        # -------------------------------------------------

        # ملاحظة:
        # رسالة اكتشاف Google Redirect ليست خطأ.
        # لذلك لا نعتبرها partial.

        result["scan_status"] = "success"

        # -------------------------------------------------
        # Summary
        # -------------------------------------------------

        score = result["score"]

        if score >= 90:

            result["summary"] = (
                "إعدادات الحماية التي تم فحصها "
                "قوية جدًا وفق معايير WebSecure الحالية."
            )

        elif score >= 75:

            result["summary"] = (
                "الموقع لديه مستوى جيد من إعدادات "
                "الحماية مع وجود نقاط يمكن تحسينها."
            )

        elif score >= 50:

            result["summary"] = (
                "الموقع يمتلك بعض إعدادات الحماية، "
                "لكنه يحتاج إلى تحسينات إضافية."
            )

        elif score >= 25:

            result["summary"] = (
                "توجد عدة إعدادات أمنية أساسية "
                "تحتاج إلى المراجعة."
            )

        else:

            result["summary"] = (
                "النتيجة منخفضة وفق الفحوصات التي "
                "نفذها WebSecure."
            )

    except requests.exceptions.Timeout:

        result["scan_status"] = "failed"

        result["errors"].append(
            "انتهت مهلة الاتصال بالموقع."
        )

    except requests.exceptions.SSLError as error:

        result["scan_status"] = "failed"

        result["errors"].append(
            "حدث خطأ في اتصال TLS: "
            + str(error)
        )

    except requests.exceptions.ConnectionError as error:

        result["scan_status"] = "failed"

        result["errors"].append(
            "تعذر إنشاء اتصال بالموقع: "
            + str(error)
        )

    except requests.exceptions.RequestException as error:

        result["scan_status"] = "failed"

        result["errors"].append(
            "تعذر الوصول إلى الموقع: "
            + str(error)
        )

    except Exception as error:

        result["scan_status"] = "failed"

        result["errors"].append(
            "حدث خطأ أثناء الفحص: "
            + str(error)
        )

    return finalize_result(
        result,
        start_time
    )


# =========================================================
# Direct Test
# =========================================================

if __name__ == "__main__":

    print("=" * 60)
    print("             WebSecure v0.8")
    print("       Defensive Website Security Scanner")
    print("=" * 60)
    print()

    target = input(
        "أدخل رابط الموقع: "
    ).strip()

    if not target:

        print()
        print("لم يتم إدخال رابط.")

    else:

        print()
        print("جاري الفحص...")
        print()

        result = scan_website(
            target
        )

        print("=" * 60)

        print(
            "الرابط الأصلي:",
            result["original_url"]
        )

        print(
            "الرابط المستخدم للفحص:",
            result["normalized_url"]
        )

        print(
            "الرابط النهائي:",
            result["final_url"]
            or "غير متوفر"
        )

        print()

        print(
            "النتيجة:",
            result["score"],
            "/100"
        )

        print(
            "التقييم:",
            result["grade"],
            "-",
            result["rating"]
        )

        print(
            "الحالة:",
            result["scan_status"]
        )

        print(
            "المدة:",
            result["duration"],
            "ثانية"
        )

        print()

        print("التوصيات:")

        if result["recommendations"]:

            for recommendation in result[
                "recommendations"
            ]:

                print(
                    "-",
                    recommendation
                )

        else:

            print(
                "لا توجد توصيات."
            )

        if result["errors"]:

            print()
            print("ملاحظات:")

            for error in result["errors"]:

                print(
                    "-",
                    error
                )

        print()
        print("=" * 60)
        print("انتهى الفحص.")
        print("=" * 60)