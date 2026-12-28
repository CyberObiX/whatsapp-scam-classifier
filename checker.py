"""WhatsApp Scam Classifier — core message analysis engine (DEMO data).

Paste in a message you received on WhatsApp and this tool scores it
for the tricks scammers use every day: advance fees ("pay a small
fee to release your winnings"), fake job offers (pay for training
or materials, WhatsApp-only contact, pay far above the market),
fake giveaways and lotteries ("you won — claim via this link"),
impersonation (claims to be a bank or an official and asks for your
OTP, PIN or password), urgency pressure ("act now or lose it"),
suspicious or shortened links, requests for money or codes, and
too-good-to-be-true promises ("double your money in 24 hours").

Every matched pattern adds weighted points and is listed in the
output with a plain-language explanation of the trick. The score
maps to one of four verdicts:

  SCAM         — 60 points or more: treat it as a scam.
  LIKELY SCAM  — 35 to 59 points: strong warning signs.
  UNCLEAR      — 15 to 34 points: could be genuine or a scam;
                 verify before you act.
  LIKELY LEGIT — under 15 points: few warning signs.

What it does NOT do: the checks are rule-based heuristics only.
There is no live data source, no link to any bank, telco or
anti-fraud database, and this tool cannot guarantee that a message
is safe. A LIKELY LEGIT verdict is not proof that a message is
genuine, and scammers change their wording constantly, so a new
scam may score low. Every demo message in this project is
fictional and labelled DEMO — no real company, bank, person or
organisation is named as a scammer. Where a pattern mentions a
"bank", it means any bank in general, never a real bank's name.

Nothing you paste is sent anywhere; all analysis runs locally.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

# ---------------------------------------------------------------------------
# Data model
# ---------------------------------------------------------------------------


@dataclass
class Finding:
    """One scam pattern found in a message."""

    check: str
    points: int
    detail: str


@dataclass
class Report:
    """The full result of classifying one message."""

    message: str
    score: int  # 0-100, higher = riskier
    verdict: str  # SCAM / LIKELY SCAM / UNCLEAR / LIKELY LEGIT
    findings: list[Finding] = field(default_factory=list)
    advice: list[str] = field(default_factory=list)


# ---------------------------------------------------------------------------
# Verdict thresholds
# ---------------------------------------------------------------------------

VERDICTS = ("SCAM", "LIKELY SCAM", "UNCLEAR", "LIKELY LEGIT")

SCAM_MIN = 60
LIKELY_SCAM_MIN = 35
UNCLEAR_MIN = 15


def verdict_for_score(score: int) -> str:
    """Map a score (0-100) to one of the four verdicts."""
    if score >= SCAM_MIN:
        return "SCAM"
    if score >= LIKELY_SCAM_MIN:
        return "LIKELY SCAM"
    if score >= UNCLEAR_MIN:
        return "UNCLEAR"
    return "LIKELY LEGIT"


# ---------------------------------------------------------------------------
# Signal lists — one regex group per scam pattern.
# Each group adds its points once, however many of its patterns match.
# ---------------------------------------------------------------------------

# The classic advance fee: pay a little now to "release" a much
# bigger prize, payment, job or gift that never arrives.
ADVANCE_FEE_PATTERNS = [
    r"pay (a )?(small )?(processing|registration|release|claim|delivery|activation|handling|service) fee",
    r"(processing|delivery|release|claim|activation) fee",
    r"pay ₦ ?\d",
    r"pay \$ ?\d",
    r"fee to (release|claim|unlock|activate|receive)",
    r"send .* to (release|unlock|claim) your (prize|winnings|money|gift)",
    r"pay .* to (receive|claim|unlock) your",
]

# "You won" — a lottery or giveaway you never entered, with a prize
# to claim through a link or a fee.
GIVEAWAY_PATTERNS = [
    r"you (have )?won",
    r"congratulations.*(won|winner|prize)",
    r"you have been selected (to win|as a winner)",
    r"claim your (prize|gift|reward|winnings)",
    r"lottery (winner|win)",
    r"free (phone|gift|prize)",
    r"giveaway",
]

# A job that asks you to pay first — for training, materials or
# "registration" — or that skips interviews and only talks on
# WhatsApp. Real employers pay you; they do not charge you to start.
FAKE_JOB_PATTERNS = [
    r"pay .* for training",
    r"pay .* for .*materials",
    r"training (fee|materials)",
    r"no interview",
    r"no experience needed",
    r"work from home.*earn",
    r"earn ₦ ?[\d,]+ (weekly|daily|per day)",
    r"earn \$ ?[\d,]+ (weekly|daily|per day)",
]

# Someone pretending to be a bank or an official, usually to get
# you to hand over a code or "verify" your account. The bank is
# always kept generic here — no real bank is ever named.
IMPERSONATION_PATTERNS = [
    r"your (bank )?account (has been )?(blocked|closed|suspended|frozen)",
    r"your account will be (blocked|closed|suspended|frozen)",
    r"verify your (account|details)",
    r"confirm your (account|details|otp|pin)",
    r"we are (calling|writing|contacting you) from your bank",
    r"your (otp|pin|password) (has expired|is required|is needed)",
    r"dear customer.*(account|blocked|verify)",
]

# Direct asks for money, a transfer, an investment — or for a secret
# code (OTP, PIN, password, BVN, card details).
MONEY_OR_CODE_PATTERNS = [
    r"send (your )?(otp|pin|password|bvn|card details)",
    r"send (money|₦|\$)",
    r"send (it|the money) to (my|this|the) account",
    r"transfer ₦ ?\d",
    r"transfer \$ ?\d",
    r"invest ₦ ?\d",
    r"invest \$ ?\d",
    r"share your (otp|pin|password|bvn)",
]

# Pay far above the market for the work described. Entry-level
# remote work that promises ₦100,000+ a week or ₦20,000+ a day is
# almost always bait.
UNREALISTIC_PAY_WEEKLY_NGN = 100_000
UNREALISTIC_PAY_DAILY_NGN = 20_000
UNREALISTIC_PAY_WEEKLY_USD = 500
UNREALISTIC_PAY_DAILY_USD = 100

# Shortened or suspicious links, and "click the link" instructions
# tied to claiming or verifying something.
SHORTENER_DOMAINS = {
    "bit.ly", "tinyurl.com", "goo.gl", "t.co", "cutt.ly",
    "shorturl.at", "is.gd", "rb.gy", "ow.ly", "buff.ly",
}

LINK_PATTERNS = [
    r"click (the|this|here|on the) link to (claim|verify|receive|unlock)",
    r"click (the|this) link.*(prize|gift|account|verify)",
]

# Promises no honest offer can keep.
TOO_GOOD_PATTERNS = [
    r"double your money",
    r"multiply your money",
    r"100% guaranteed",
    r"get rich quick",
    r"free money",
    r"earn .* without (working|doing anything)",
    r"invest ₦ ?[\d,]+ and get ₦",
    r"invest \$ ?[\d,]+ and get \$",
    r"no risk.*guaranteed",
    r"guaranteed.*no risk",
]

# Pressure language used to stop the reader thinking or checking.
URGENCY_PATTERNS = [
    r"act (now|fast)",
    r"today only",
    r"hurry",
    r"limited (slots|time|offer)",
    r"expires? (today|tonight|in \d+)",
    r"in (24|12) hours",
    r"urgent(ly)?",
    r"or you will lose",
    r"ends today",
    r"before it (closes|ends|expires)",
    r"do it now",
]

# The only contact is WhatsApp — no email, no office, no calls.
WHATSAPP_ONLY_PATTERNS = [
    r"chat me on whatsapp",
    r"whatsapp me",
    r"message me on whatsapp",
    r"contact me (only )?(on|via|through) whatsapp",
    r"whatsapp only",
    r"no calls,? whatsapp only",
]

# Points per pattern group, in the order findings are reported.
CHECKS = (
    ("advance_fee", 30, ADVANCE_FEE_PATTERNS,
     "The message asks you to pay a fee to release something — a "
     "prize, a payment, a job or a gift. This is the advance-fee "
     "trick: the fee is real, the prize is not, and once you pay "
     "they ask for another fee or disappear."),
    ("impersonation", 30, IMPERSONATION_PATTERNS,
     "The message claims to be from a bank or an official body and "
     "says your account is blocked, closed or needs verifying. "
     "Scammers copy this wording to scare you into handing over "
     "codes. A real bank never asks for your OTP or PIN."),
    ("fake_giveaway", 25, GIVEAWAY_PATTERNS,
     "The message says you won a prize, lottery or giveaway — "
     "usually one you never entered. The 'win' is bait to get you "
     "to click a link or pay a fee."),
    ("fake_job_offer", 20, FAKE_JOB_PATTERNS,
     "The message offers work but asks you to pay first — for "
     "training, materials or registration — or skips interviews "
     "and only talks on WhatsApp. Real employers pay you; they do "
     "not charge you to start work."),
    ("money_or_code_request", 20, MONEY_OR_CODE_PATTERNS,
     "The message asks you to send money, make a transfer or "
     "invest — or to send a secret code (OTP, PIN, password, BVN "
     "or card details). Never send money or a code to a stranger "
     "on WhatsApp."),
    ("unrealistic_pay", 15, None,
     "The pay promised is far above the market for the work "
     "described. Very high pay is the most common bait in fake "
     "job and investment messages."),
    ("suspicious_link", 15, LINK_PATTERNS,
     "The message contains a shortened link, or tells you to click "
     "a link to claim or verify something. Shortened links hide "
     "where they really go, and the page they open can steal your "
     "login or install malware."),
    ("too_good_to_be_true", 15, TOO_GOOD_PATTERNS,
     "The message promises something no honest offer can keep — "
     "doubling your money, guaranteed returns, free money. If it "
     "sounds too good to be true, it is the bait, not the offer."),
    ("urgency_pressure", 10, URGENCY_PATTERNS,
     "The message pressures you to act at once ('act now', "
     "'limited slots', 'today only'). Pressure is a classic scam "
     "tactic: it stops you checking whether the offer is real."),
    ("whatsapp_only_contact", 10, WHATSAPP_ONLY_PATTERNS,
     "The only way to reach the sender is WhatsApp. A genuine "
     "employer or organisation also gives an email address, a "
     "website or an office you can check."),
    ("sloppy_message", 5, None,
     "The message is written in shouting capitals or with strings "
     "of exclamation marks. Scam messages are often written in a "
     "hurry and look sloppy — though a sloppy message alone proves "
     "nothing."),
)


# ---------------------------------------------------------------------------
# Analysis
# ---------------------------------------------------------------------------


def _amount_pay(text: str) -> list[tuple[float, str, str]]:
    """Find 'earn ₦X weekly/daily' style pay promises in the text.

    Returns a list of (amount, currency, period) tuples.
    """
    found = []
    for match in re.finditer(
            r"earn[^.]{0,60}?([₦$]) ?([\d,]+)\s*"
            r"(weekly|daily|per day|a week|a day)",
            text):
        currency, raw_amount, period = match.groups()
        try:
            amount = float(raw_amount.replace(",", ""))
        except ValueError:
            continue
        period = "weekly" if period in ("weekly", "a week") else "daily"
        found.append((amount, currency, period))
    return found


def _has_suspicious_link(text: str) -> bool:
    """True if the text has a shortened URL or a claim/verify link."""
    for domain in SHORTENER_DOMAINS:
        if domain in text:
            return True
    for pattern in LINK_PATTERNS:
        if re.search(pattern, text):
            return True
    return False


def _is_sloppy(text: str) -> bool:
    """True if the message shouts (mostly capitals) or over-uses '!'.

    Only the message body counts — a short greeting in capitals
    does not trigger this on its own.
    """
    if "!!!" in text or "???" in text:
        return True
    letters = [c for c in text if c.isalpha()]
    if len(letters) >= 20:
        upper = sum(1 for c in letters if c.isupper())
        if upper / len(letters) >= 0.6:
            return True
    return False


def classify(message: str) -> Report:
    """Classify one pasted message and return a scored Report."""
    text = str(message or "")
    lowered = text.lower()
    findings: list[Finding] = []

    for check, points, patterns, detail in CHECKS:
        matched = False
        if check == "unrealistic_pay":
            for amount, currency, period in _amount_pay(lowered):
                if currency == "₦":
                    ceiling = (UNREALISTIC_PAY_WEEKLY_NGN
                               if period == "weekly"
                               else UNREALISTIC_PAY_DAILY_NGN)
                else:
                    ceiling = (UNREALISTIC_PAY_WEEKLY_USD
                               if period == "weekly"
                               else UNREALISTIC_PAY_DAILY_USD)
                if amount >= ceiling:
                    matched = True
                    detail = (
                        f"{detail} The message promises "
                        f"{currency}{amount:,.0f} {period}."
                    )
                    break
        elif check == "suspicious_link":
            matched = _has_suspicious_link(lowered)
        elif check == "sloppy_message":
            matched = _is_sloppy(text)
        else:
            for pattern in patterns:
                if re.search(pattern, lowered):
                    matched = True
                    break
        if matched:
            findings.append(Finding(check, points, detail))

    score = min(100, sum(f.points for f in findings))
    verdict = verdict_for_score(score)
    return Report(message=text, score=score, verdict=verdict,
                  findings=findings, advice=_advice(verdict))


def _advice(verdict: str) -> list[str]:
    base = [
        "Never send money to someone you only know from WhatsApp.",
        "Never share your OTP, PIN, password, BVN or card details "
        "with anyone — a real bank or official never asks for them.",
        "Verify through an official channel: type the organisation's "
        "real website or phone number yourself, or walk into their "
        "office — do not use a link or number from the message.",
    ]
    if verdict == "SCAM":
        return [
            "Do not reply, do not click any link, and do not pay "
            "anything.",
            "Block the sender and report the message in WhatsApp "
            "(tap the sender's name > Report).",
            "Warn the family group the message was forwarded to — "
            "someone else may act on it.",
        ] + base
    if verdict == "LIKELY SCAM":
        return [
            "Do not click any link or pay anything until you have "
            "checked it independently.",
            "Ask the sender for a verifiable office address, website "
            "and work email — a scammer cannot give you one.",
        ] + base
    if verdict == "UNCLEAR":
        return [
            "Do not send money or a code yet — first confirm who the "
            "sender really is, by calling a number you already have "
            "for them, not one in this message.",
            "If it is a real emergency, help through a channel you "
            "trust, not through a link in this message.",
        ] + base
    return [
        "This message shows few warning signs, but stay alert: a "
        "genuine-looking message can still be a scam, and scammers "
        "change their wording constantly.",
        "If the sender later asks for money or a code, treat the "
        "message as a scam and check it again.",
    ] + base


# ---------------------------------------------------------------------------
# DEMO messages (fictional data)
# ---------------------------------------------------------------------------
# *** DEMO DATA — fictional messages for demonstration only. ***
# Every message below was invented for this project. No real
# company, bank, person or organisation is named as a scammer, and
# no message here was sent by or received from a real person. The
# word "bank" means any bank in general, never a real bank's name.
# Each entry records the verdict this classifier is expected to
# give it, so the test suite can check the scoring stays honest.

DEMO_MESSAGES: list[dict] = [
    {
        "label": "DEMO 1 — Lottery win + advance fee + shortened link",
        "message": (
            "CONGRATULATIONS!!! You have won ₦5,000,000 in our promo "
            "draw. To claim your prize, pay a small processing fee "
            "of ₦10,000 now. Click here to claim: "
            "bit.ly/claim-prize-now. Hurry, offer ends today!"
        ),
        "expected_verdict": "SCAM",
    },
    {
        "label": "DEMO 2 — Fake job offer (pay for training, WhatsApp only)",
        "message": (
            "URGENT VACANCY! Work from home and earn ₦150,000 "
            "weekly. No experience needed, no interview. Pay "
            "₦5,000 for training materials to start immediately. "
            "Chat me on WhatsApp only, no calls. Limited slots!"
        ),
        "expected_verdict": "SCAM",
    },
    {
        "label": "DEMO 3 — Impersonation: blocked bank account, send OTP/PIN",
        "message": (
            "Dear customer, your bank account has been blocked. To "
            "reactivate it, send your OTP and PIN now. Do not share "
            "this code with anyone else. Act fast or you will lose "
            "access today."
        ),
        "expected_verdict": "SCAM",
    },
    {
        "label": "DEMO 4 — Investment doubling, guaranteed returns",
        "message": (
            "Double your money in 24 hours! Invest ₦50,000 and get "
            "₦100,000 back. 100% guaranteed returns, no risk. "
            "Register here: bit.ly/double-cash. Limited slots, act "
            "now before it closes!"
        ),
        "expected_verdict": "SCAM",
    },
    {
        "label": "DEMO 5 — Free-phone giveaway + delivery fee",
        "message": (
            "You won a FREE phone in our giveaway! Click the link "
            "to claim your gift: tinyurl.com/free-phone-gift. Pay "
            "only ₦2,000 delivery fee. Hurry, this offer expires "
            "today!"
        ),
        "expected_verdict": "SCAM",
    },
    {
        "label": "DEMO 6 — Account verification link (likely scam)",
        "message": (
            "Hello, this is the support team. Your account will be "
            "closed in 24 hours unless you click this link to "
            "verify your details: cutt.ly/verify-account-now"
        ),
        "expected_verdict": "LIKELY SCAM",
    },
    {
        "label": "DEMO 7 — Urgent plea for money (unclear)",
        "message": (
            "Please, I need ₦20,000 urgently. My shop rent is due "
            "today and I will lose the shop if I don't pay. Send it "
            "to my account now, please. I will pay you back next "
            "week."
        ),
        "expected_verdict": "UNCLEAR",
    },
    {
        "label": "DEMO 8 — Plain family message (likely legit)",
        "message": (
            "Good morning Mama, I will come home this weekend. "
            "Please keep some soup for me. Love, Ada."
        ),
        "expected_verdict": "LIKELY LEGIT",
    },
    {
        "label": "DEMO 9 — Delivery notice, no link or payment ask "
                 "(likely legit)",
        "message": (
            "Hello, your parcel will be delivered tomorrow between "
            "9am and 12pm. Please be available to receive it. Thank "
            "you, Delivery Team."
        ),
        "expected_verdict": "LIKELY LEGIT",
    },
]


def classify_all_demos() -> list[Report]:
    """Classify every DEMO message and return the reports in order."""
    return [classify(demo["message"]) for demo in DEMO_MESSAGES]
