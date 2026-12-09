"""
PhishGuard - Rule-Based Phishing Email Detection System
Emith Sudusinghe / E194040
Version 3.1 (adds risky-attachment detection)

What changed from v2 (fixes for false positives on real inboxes):
  * Text rules read the VISIBLE text only (HTML tags, comments, URLs stripped first)
  * Domain checks compare registered domains and whole brand tokens, not substrings
  * Link-discrepancy only compares link text that actually looks like a URL
  * URL-encoding is only suspicious inside the HOST part of a link, not tracking paths
  * Sensitive-info rule needs a REQUEST ("confirm your password") and ignores warnings
    such as "we will never ask for your password"
  * Marketing-style urgency ("limited time") only counts alongside strong phishing wording
  * Authenticated senders (DMARC / SPF + DKIM pass) get a small trust deduction
"""

import re
import html
from urllib.parse import urlparse

# ---------------------------------------------------------------------------
# RULE DATA
# ---------------------------------------------------------------------------

URGENCY_STRONG = [
    "immediate action", "account locked", "account has been locked",
    "account suspended", "account has been suspended", "account will be suspended",
    "account will be closed", "unauthorized access", "unauthorised access",
    "verify immediately", "permanently locked", "final notice", "suspicious login",
    "suspicious activity", "unusual activity", "action required", "response required",
    "security alert", "failure to respond", "account has been compromised",
    "account has been limited",
]

# Common in ordinary marketing mail, so these only add to a score when a
# strong phrase is also present.
URGENCY_WEAK = [
    "urgent", "immediately", "right away", "act now", "expires today",
    "limited time", "last chance", "time sensitive", "24 hours", "48 hours",
    "as soon as possible",
]

SENSITIVE_ITEMS = [
    "password", "passcode", "credit card", "debit card", "card number", "ssn",
    "social security", "bank account", "account number", "date of birth",
    "pin number", "pin code", "cvv", "security code", "mother's maiden name",
    "national insurance", "sort code", "routing number", "login credentials",
    "login details",
]

SENSITIVE_PHRASES = [
    "verify your identity", "confirm your identity", "confirm your details",
]

TRUSTED_BRANDS = [
    "paypal", "apple", "amazon", "microsoft", "google", "netflix", "facebook",
    "instagram", "ebay", "dhl", "fedex", "hsbc", "barclays", "lloyds", "natwest",
    "halifax", "santander", "chase", "wellsfargo", "citibank", "twitter",
    "linkedin", "dropbox", "spotify", "uber", "airbnb", "whatsapp", "outlook",
    "docusign", "icloud", "coinbase", "binance", "steam",
]

SUSPICIOUS_WORDS = {
    "secure", "verify", "update", "login", "signin", "account", "accounts",
    "banking", "confirm", "auth", "support", "helpdesk", "alert", "alerts",
    "billing", "refund", "recover", "unlock", "wallet",
}

SUSPICIOUS_TLDS = [
    ".xyz", ".top", ".icu", ".buzz", ".gq", ".ml", ".cf", ".ga", ".tk", ".cyou",
]

SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "rebrand.ly", "cutt.ly",
}

FREE_EMAIL_PROVIDERS = {
    "gmail.com", "yahoo.com", "hotmail.com", "outlook.com", "aol.com", "mail.com",
    "protonmail.com", "icloud.com", "zoho.com", "yandex.com", "live.com",
}

HOMOGLYPHS = [("vv", "w"), ("rn", "m"), ("0", "o"), ("1", "l"),
              ("3", "e"), ("4", "a"), ("5", "s"), ("@", "a")]

DISGUISED_WORDS = {
    "password", "account", "verify", "urgent", "secure", "login", "security",
    "suspended", "confirm", "banking",
}

GREETING_RE = re.compile(
    r"\bdear\s+(?:valued\s+|esteemed\s+)?(?:\w+\s+)?"
    r"(?:customer|user|member|client|subscriber|account holder|account owner|"
    r"sir|madam|sir/madam|taxpayer|friend)\b"
    r"|\bhello\s+(?:customer|user)\b|\bto whom it may concern\b",
    re.I,
)

_ITEM_RE = "|".join(sorted((re.escape(i) for i in SENSITIVE_ITEMS), key=len, reverse=True))
REQUEST_RE = re.compile(
    r"\b(?:confirm\w*|verif\w*|enter\w*|re-?enter\w*|provid\w*|submit\w*|send\w*|"
    r"shar\w*|disclos\w*|supply\w*|(?:reply|respond|type|input)\w*)"
    r"[^.!?\n]{0,60}?\b(" + _ITEM_RE + r")s?\b",
    re.I,
)
NEGATION_RE = re.compile(r"(never|\bnot\b|n't|\u2019t|\bno one\b|\bnobody\b|\bwithout\b)", re.I)

ANCHOR_RE = re.compile(
    r"<a\b[^>]*?\bhref\s*=\s*[\"']([^\"']+)[\"'][^>]*>(.*?)</a>", re.I | re.S
)
URL_RE = re.compile(r"https?://[^\s<>\"'\)\]]+|www\.[^\s<>\"'\)\]]+", re.I)
URLISH_RE = re.compile(r"^(?:https?://)?(?:www\.)?[a-z0-9\-]+(?:\.[a-z0-9\-]+)+(?:[/?#]\S*)?$")

SECOND_LEVELS = {"co", "com", "org", "net", "gov", "edu", "ac"}


# ---------------------------------------------------------------------------
# HELPERS
# ---------------------------------------------------------------------------

def strip_html(raw):
    """Return only the text a person would actually read."""
    t = re.sub(r"(?is)<(script|style|head)\b.*?</\1>", " ", raw or "")
    t = re.sub(r"(?s)<!--.*?-->", " ", t)
    t = re.sub(r"(?s)<[^>]+>", " ", t)
    t = html.unescape(t)
    t = re.sub(r"https?://\S+|www\.\S+", " ", t)
    t = re.sub("[\u200b-\u200f\u2060\ufeff\u00ad\u034f]", "", t)  # preheader padding
    return re.sub(r"\s+", " ", t).strip()


def host_of(url):
    try:
        p = urlparse(url if "://" in url else "http://" + url)
        return (p.hostname or "").lower()
    except ValueError:
        return ""


def registered_domain(host):
    parts = host.split(".")
    if len(parts) <= 2:
        return host
    if len(parts[-1]) == 2 and parts[-2] in SECOND_LEVELS:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def tokens_of(host):
    return set(t for t in re.split(r"[.\-_]", host) if t)


def brands_in_host(host):
    toks = tokens_of(host)
    return [b for b in TRUSTED_BRANDS if b in toks]


def deobfuscate(text):
    t = text.lower()
    for fake, real in HOMOGLYPHS:
        t = t.replace(fake, real)
    return t


def parse_sender(sender):
    m = re.search(r"[\w.%+\-]+@([A-Za-z0-9.\-]+)", sender or "")
    domain = m.group(1).lower() if m else ""
    display = re.sub(r"<.*?>", "", sender or "").replace('"', "").strip().lower()
    if "@" in display:
        display = ""
    return display, domain


def extract_sender_domain(sender):
    return parse_sender(sender)[1]


# ---------------------------------------------------------------------------
# RULES
# ---------------------------------------------------------------------------

def rule_urgency(text):
    t = text.lower()
    strong = [k for k in URGENCY_STRONG if k in t]
    if not strong:
        return None
    weak = [k for k in URGENCY_WEAK if k in t]
    score = min(len(strong) + (1 if weak else 0), 3)
    return {
        "category": "Urgency Language",
        "weight": "Low-Medium",
        "score": score,
        "indicators": (strong + weak)[:4],
        "tip": ("Legitimate organisations rarely pressure you to act within hours. "
                "If unsure, go to the company's official website directly - "
                "never through a link in the email."),
    }


def rule_sensitive_info(text):
    t = text.lower()
    hits, pos = [], 0
    while True:
        m = REQUEST_RE.search(t, pos)
        if not m:
            break
        pos = m.start() + 1  # allow overlapping matches
        span = m.group(0)
        if re.search(r"\b(link|reset|forgot|recover|change)\b", span):
            continue
        before = t[max(0, m.start() - 40):m.start()]
        if NEGATION_RE.search(before) or NEGATION_RE.search(span):
            continue  # e.g. "we will never ask you to share your password"
        hits.append(m.group(1))
    hits += [p for p in SENSITIVE_PHRASES if p in t]
    hits = list(dict.fromkeys(hits))
    if not hits:
        return None
    return {
        "category": "Sensitive Information Request",
        "weight": "High",
        "score": 3,
        "indicators": hits[:4],
        "tip": ("No legitimate company will ask for your password, card number or SSN "
                "by email. Never provide this through an email link."),
    }


def rule_generic_greeting(text):
    m = GREETING_RE.search(text[:300])
    if not m:
        return None
    return {
        "category": "Generic Greeting",
        "weight": "Low",
        "score": 1,
        "indicators": [m.group(0).lower()],
        "tip": ("Companies that hold your account usually address you by name. "
                "Generic greetings are a common phishing tactic."),
    }


def rule_link_discrepancy(body):
    findings = []
    for href, shown in ANCHOR_RE.findall(body or ""):
        href = html.unescape(href).strip()
        if not href.lower().startswith(("http://", "https://")):
            continue
        shown = html.unescape(re.sub(r"<[^>]+>", "", shown)).strip().lower()
        # Only compare when the visible text is itself written like a web address
        if not shown or len(shown) > 100 or not URLISH_RE.match(shown):
            continue
        shown_host, href_host = host_of(shown), host_of(href)
        if not shown_host or not href_host:
            continue
        if registered_domain(shown_host) == registered_domain(href_host):
            continue
        href_reg = registered_domain(href_host)
        for b in brands_in_host(shown_host):
            if b not in href_reg:
                findings.append(f"Shows '{shown}' but links to '{href_host}'")
                break
    findings = list(dict.fromkeys(findings))
    if not findings:
        return None
    return {
        "category": "Link Discrepancy",
        "weight": "High",
        "score": 3,
        "indicators": findings[:3],
        "tip": ("The visible link text doesn't match where the link actually goes. "
                "Hover over a link to check the real destination before clicking."),
    }


def rule_url_analysis(body):
    urls = {html.unescape(u).rstrip(".,;:") for u in URL_RE.findall(body or "")}
    issues = {}
    for url in urls:
        try:
            parsed = urlparse(url if "://" in url else "http://" + url)
            host = (parsed.hostname or "").lower()
        except ValueError:
            continue
        if not host:
            continue
        netloc = parsed.netloc.lower()
        reg = registered_domain(host)

        if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", host):
            issues.setdefault("ip", f"IP address used as link destination: {host}")
            continue
        if "@" in netloc:
            issues.setdefault("userinfo", f"Link hides its real destination using '@': {netloc}")
        if "%" in netloc:
            issues.setdefault("encoded", f"Encoded characters inside the domain name: {netloc}")
        if "xn--" in host:
            issues.setdefault("punycode", f"Look-alike (punycode) domain: {host}")
        if reg in SHORTENERS:
            issues.setdefault("short", f"URL shortener hides the destination: {host}")
        if any(host.endswith(t) for t in SUSPICIOUS_TLDS):
            issues.setdefault("tld", f"Suspicious top-level domain: {host}")
        name = reg.rsplit(".", 1)[0]
        if tokens_of(name) & SUSPICIOUS_WORDS:
            issues.setdefault("pattern", f"Suspicious domain pattern: {host}")
        for b in brands_in_host(host):
            if b not in reg:
                issues.setdefault("brand", f"Brand '{b}' used inside an unrelated domain: {host}")
                break
    if not issues:
        return None
    return {
        "category": "Suspicious URL Analysis",
        "weight": "High",
        "score": min(len(issues) + 1, 4),
        "indicators": list(issues.values())[:4],
        "tip": ("Links in this email use suspicious or disguised domains. Never click "
                "links in emails - go to the company's website directly instead."),
    }


def rule_sender_domain(sender, subject, text):
    display, domain = parse_sender(sender)
    if not domain:
        return None
    findings = []
    reg = registered_domain(domain)
    dom_tokens = tokens_of(domain)
    display_tokens = set(re.findall(r"[a-z0-9]+", display))
    subject_tokens = set(re.findall(r"[a-z0-9]+", (subject or "").lower()))

    # 1. look-alike characters imitating a brand (paypa1, micr0soft)
    deob_tokens = tokens_of(deobfuscate(domain))
    for b in TRUSTED_BRANDS:
        if b in deob_tokens and b not in dom_tokens:
            findings.append(f"Sender domain '{domain}' imitates '{b}' using look-alike characters")

    # 2. brand claimed, but sent from a free mailbox
    if domain in FREE_EMAIL_PROVIDERS:
        low = text.lower()
        for b in TRUSTED_BRANDS:
            claimed = (b in display_tokens or b in subject_tokens or
                       re.search(r"\b" + b + r"\s+(?:security|support|customer|account|team|service|billing|helpdesk)\b", low))
            if claimed:
                findings.append(f"Email claims to be from '{b}' but was sent from '{domain}'")
                break
    else:
        # 3. display name says one brand, domain belongs to someone else
        for b in TRUSTED_BRANDS:
            if b in display_tokens and b not in reg:
                findings.append(f"Display name says '{b}' but the email comes from '{domain}'")
                break

    # 4. suspicious wording in the sender's own domain
    if tokens_of(reg.rsplit(".", 1)[0]) & SUSPICIOUS_WORDS:
        findings.append(f"Sender domain uses a suspicious pattern: {domain}")

    findings = list(dict.fromkeys(findings))
    if not findings:
        return None
    return {
        "category": "Suspicious Sender / Domain",
        "weight": "High",
        "score": 3,
        "indicators": findings[:3],
        "tip": ("The sender's address doesn't match the organisation it claims to be from. "
                "Always check the actual address, not just the display name."),
    }


def rule_obfuscation(text):
    findings = []
    for tok in dict.fromkeys(re.findall(r"[a-z0-9@]{4,}", text.lower())):
        if not re.search(r"[a-z]", tok) or not re.search(r"[0-9@]", tok):
            continue
        deob = deobfuscate(tok)
        if deob in DISGUISED_WORDS:
            findings.append(f"'{tok}' disguises the word '{deob}'")
            continue
        for b in TRUSTED_BRANDS:
            if b in deob and b not in tok:
                findings.append(f"Look-alike characters imitate '{b}': '{tok}'")
                break
    for m in re.finditer(r"(?:\b[A-Za-z]\s){4,}[A-Za-z]\b", text):
        joined = re.sub(r"\s", "", m.group(0)).lower()
        if joined in DISGUISED_WORDS or joined in TRUSTED_BRANDS:
            findings.append(f"Spaced-out letters hide the word '{joined}'")
    findings = list(dict.fromkeys(findings))
    if not findings:
        return None
    return {
        "category": "Obfuscation Detected",
        "weight": "High",
        "score": 3,
        "indicators": findings[:4],
        "tip": ("This email swaps or spaces out characters to slip past filters and to "
                "imitate a real brand. That is a strong sign of deliberate deception."),
    }


HIGH_RISK_EXT = {"exe", "scr", "js", "jse", "vbs", "vbe", "bat", "cmd", "ps1", "msi", "jar",
                 "lnk", "iso", "img", "hta", "com", "cpl", "wsf", "dll", "reg", "apk"}
MACRO_EXT = {"docm", "xlsm", "pptm", "xlam", "dotm"}
WEB_EXT = {"html", "htm", "shtml", "xhtml"}
ARCHIVE_EXT = {"zip", "rar", "7z", "gz", "tar", "ace"}
DOUBLE_EXT_RE = re.compile(
    r"\.(?:pdf|docx?|xlsx?|pptx?|jpe?g|png|gif|txt|rtf)\.(?:exe|scr|js|jse|vbs|bat|cmd|com|lnk|jar|ps1|msi|hta)$",
    re.I)


def rule_attachments(attachments):
    """Flags risky FILE TYPES. This is not an antivirus scan of the file contents."""
    if not attachments:
        return None
    findings, score = [], 0
    for name in attachments:
        n = (name or "").strip()
        low = n.lower()
        ext = low.rsplit(".", 1)[-1] if "." in low else ""
        pts = 0
        if DOUBLE_EXT_RE.search(low):
            findings.append(f"Disguised double extension: {n}")
            pts = 4
        elif ext in HIGH_RISK_EXT:
            findings.append(f"Executable or script file attached: {n}")
            pts = 3
        elif ext in MACRO_EXT:
            findings.append(f"Macro-enabled Office file: {n}")
            pts = 2
        elif ext in WEB_EXT:
            findings.append(f"HTML attachment (often hosts a fake login page): {n}")
            pts = 2
        elif ext in ARCHIVE_EXT:
            findings.append(f"Compressed archive can hide malware: {n}")
            pts = 1
        score = max(score, pts)
    if not findings:
        return None
    return {
        "category": "Risky Attachment",
        "weight": "High",
        "score": score,
        "indicators": findings[:4],
        "tip": ("Do not open this file. Executables, disguised extensions, macro documents "
                "and HTML attachments are common ways to deliver malware. Check the sender "
                "another way first and scan the file with antivirus software."),
    }


def trust_signal(auth_results):
    """Small deduction when the receiving server verified who sent the email."""
    if not auth_results:
        return None
    a = auth_results.lower()

    def passed(name):
        m = re.search(name + r"=(\w+)", a)
        return bool(m) and m.group(1) == "pass"

    dmarc, spf, dkim = passed("dmarc"), passed("spf"), passed("dkim")
    if dmarc:
        pts, ind = -2, ["DMARC: pass"] + (["SPF: pass"] if spf else []) + (["DKIM: pass"] if dkim else [])
    elif spf and dkim:
        pts, ind = -1, ["SPF: pass", "DKIM: pass"]
    else:
        return None
    return {
        "category": "Verified Sender (trust signal)",
        "weight": "Reduces risk",
        "score": pts,
        "indicators": ind,
        "tip": ("The receiving mail server confirmed this email really came from the "
                "domain it claims. This lowers risk but does not prove the email is safe."),
    }



# ---------------------------------------------------------------------------
# PLAIN-LANGUAGE LAYER (for people who don't know technical terms)
# ---------------------------------------------------------------------------

PLAIN = {
    "Urgency Language": ("It tries to rush you",
        "Scam emails often say your account will be closed or that you must act right now, so you panic and stop thinking."),
    "Sensitive Information Request": ("It asks for private details",
        "It asks for things like a password or card number. Real companies never ask for these by email."),
    "Generic Greeting": ("It doesn't use your name",
        "Companies you deal with usually use your name. Greetings like \"Dear Customer\" are common in mass-sent scam emails."),
    "Link Discrepancy": ("A link isn't what it looks like",
        "The link says it goes to one website, but clicking it would take you to a different one."),
    "Suspicious URL Analysis": ("The links look suspicious",
        "The web addresses in this email look odd or disguised. Scammers use look-alike addresses to copy real websites."),
    "Suspicious Sender / Domain": ("The sender may be pretending",
        "The email address this was sent from doesn't match the company it claims to be from."),
    "Obfuscation Detected": ("It uses tricks to look real",
        "Some letters or numbers are swapped (for example a \"1\" instead of an \"l\") so that fake names look genuine."),
    "Risky Attachment": ("The attached file could be dangerous",
        "This type of file can be used to install harmful software. Don't open it unless you were expecting it and fully trust the sender."),
    "Verified Sender (trust signal)": ("Good sign: the sender is verified",
        "Gmail checked and confirmed this email really came from the sender's own domain. That is a good sign, but not a guarantee."),
}

VERDICT_PLAIN = {
    "Safe": {
        "headline": "This looks safe",
        "summary": "We didn't find the usual warning signs of a scam.",
        "actions": ["You can read it as normal.",
                    "Stay alert: if it ever asks for money or passwords, stop and double-check first."],
    },
    "Suspicious": {
        "headline": "Be careful with this email",
        "summary": "It has some warning signs. It might be harmless, but it is worth being careful.",
        "actions": ["Don't click any links or open any attachments yet.",
                    "If it says it is from a company you use, open that company's website or app yourself (type the address) instead of using the email.",
                    "Not sure? Show it to someone you trust before you do anything."],
    },
    "Phishing": {
        "headline": "Don't trust this email. It looks like a scam",
        "summary": "It has several of the warning signs that scammers use.",
        "actions": ["Don't click any links or open any attachments.",
                    "Don't reply, and don't type in any passwords or card numbers.",
                    "Delete it, or in Gmail press the three dots and choose \"Report phishing\".",
                    "If you already clicked or typed something, change that password straight away, and call your bank if card details were involved."],
    },
}

REMINDER = ("No checker is perfect. If something still feels wrong, don't click anything. "
            "Contact the company yourself using a phone number or website you already trust.")

# ---------------------------------------------------------------------------
# MAIN
# ---------------------------------------------------------------------------

def analyze_email(subject, body, sender="", auth_results="", attachments=None):
    text = (subject or "") + ". " + strip_html(body)

    results = [
        rule_urgency(text),
        rule_sensitive_info(text),
        rule_generic_greeting(text),
        rule_link_discrepancy(body),
        rule_url_analysis(body),
        rule_sender_domain(sender, subject, text),
        rule_obfuscation(text),
        rule_attachments(attachments),
    ]
    triggered = [r for r in results if r]
    positive_count = len(triggered)

    # Authentication only proves WHO sent it, so skip it if identity looks forged
    identity_flagged = any(r["category"] in ("Link Discrepancy", "Suspicious Sender / Domain")
                           for r in triggered)
    if not identity_flagged:
        trust = trust_signal(auth_results)
        if trust:
            triggered.append(trust)

    total = max(0, sum(r["score"] for r in triggered))

    if total <= 2:
        classification, color = "Safe", "green"
        description = "This email appears clean. No significant phishing indicators detected."
    elif total <= 6:
        classification, color = "Suspicious", "orange"
        description = "This email shows warning signs. Exercise caution before clicking links or replying."
    else:
        classification, color = "Phishing", "red"
        description = "This email shows strong phishing indicators. Do not click any links or provide any information."

    for r in triggered:
        title, explanation = PLAIN.get(r["category"], (r["category"], ""))
        r["plain_title"], r["plain"] = title, explanation
    vp = VERDICT_PLAIN[classification]

    return {
        "score": total,
        "max_score": 24,
        "classification": classification,
        "color": color,
        "description": description,
        "headline": vp["headline"],
        "summary": vp["summary"],
        "actions": vp["actions"],
        "reminder": REMINDER,
        "triggered_rules": triggered,
        "rules_checked": 8,
        "rules_triggered": positive_count,
        "sender_domain": extract_sender_domain(sender) or None,
    }


def cli_demo():
    print("\n" + "=" * 60)
    print("  PHISHGUARD v3 - Emith Sudusinghe / E194040")
    print("=" * 60)
    sender = input("From (optional): ").strip()
    subject = input("Subject: ").strip()
    print("Body (press Enter twice when done):")
    lines = []
    while True:
        line = input()
        if line == "" and lines and lines[-1] == "":
            break
        lines.append(line)
    r = analyze_email(subject, "\n".join(lines).strip(), sender)
    print(f"\nRESULT: {r['classification']}  (Score {r['score']}/{r['max_score']})")
    for rule in r["triggered_rules"]:
        print(f"  [{rule['category']}] {rule['score']:+d}")
        for i in rule["indicators"]:
            print(f"    - {i}")


if __name__ == "__main__":
    cli_demo()
