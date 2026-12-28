# WhatsApp Scam Classifier

Paste in a WhatsApp message and get a verdict — SCAM, LIKELY SCAM,
UNCLEAR or LIKELY LEGIT — with every warning sign listed and the
trick behind it explained in plain language.

## The problem

Scam messages arrive daily — "you won", "investment doubling",
fake job offers — and people forward them to family groups before
anyone has checked them. The message looks urgent, the prize
looks real, and by the time someone asks, the money or the OTP
is already gone. There is no quick way for an ordinary person to
check a forwarded message before acting on it.

This tool shows how such a checker would work: paste the message,
and it scores it against the tricks scammers use — advance fees,
fake giveaways, fake jobs, impersonation, urgency pressure,
suspicious links, requests for money or codes, and too-good-to-be
-true promises — then tells you what to do. It is aimed at
consumers and families, and the same scoring could sit behind a
telco or messaging-app warning.

## What it checks

| Check | Points | Why it matters |
| --- | --- | --- |
| Advance fee | 30 | "Pay a small fee to release your winnings" — the fee is real, the prize is not |
| Impersonation | 30 | Claims to be a bank or an official and says your account is blocked or needs verifying |
| Fake giveaway / lottery | 25 | "You won" — usually a prize you never entered, bait for a link or a fee |
| Fake job offer | 20 | Pay for training or materials, no interview, WhatsApp-only contact |
| Money or code request | 20 | Asks you to send money, invest, or share an OTP, PIN, password, BVN or card details |
| Unrealistic pay | 15 | Pay far above the market (e.g. ₦100,000+ a week for entry-level work) |
| Suspicious link | 15 | Shortened URL (bit.ly, tinyurl, cutt.ly…) or "click the link to claim/verify" |
| Too good to be true | 15 | "Double your money", "100% guaranteed returns", "free money" |
| Urgency pressure | 10 | "Act now", "limited slots", "today only" — pressure stops you checking |
| WhatsApp-only contact | 10 | No email, website or office — only a WhatsApp chat |
| Sloppy message | 5 | Shouting capitals or strings of exclamation marks |

The score is the sum of the matched checks, capped at 100. Each
check fires at most once, however many of its patterns match.

Verdicts, from the score:

- **SCAM** — 60 or more: treat it as a scam. Do not reply, click or pay.
- **LIKELY SCAM** — 35 to 59: strong warning signs; check independently first.
- **UNCLEAR** — 15 to 34: could be genuine or a scam; verify who the sender is before acting.
- **LIKELY LEGIT** — under 15: few warning signs — but that is not proof the message is genuine.

Every verdict comes with "what to do" advice: never send money
to someone you only know from WhatsApp, never share your OTP,
PIN, password, BVN or card details, and verify through an
official channel — a website or number you find yourself, not
one from the message.

## Install

No dependencies — Python 3.10+ standard library only.

```bash
git clone https://github.com/CyberObiX/whatsapp-scam-classifier.git
cd whatsapp-scam-classifier
```

## Run

**Command line — the built-in DEMO examples (all nine fictional messages):**

```bash
python cli.py --example
```

**Command line — check one message:**

```bash
python cli.py --message "You won ₦5,000,000! Pay a processing fee via bit.ly/claim-now. Hurry!"
```

**Command line — interactive (paste messages until a blank line):**

```bash
python cli.py
```

**Command line — JSON output:**

```bash
python cli.py --example --json
python cli.py --message "Good morning Mama, see you on Sunday." --json
```

**Web UI:**

```bash
python app.py
# open http://127.0.0.1:8020
```

## Example

```bash
$ python cli.py --example

DEMO summary:
   85/100 SCAM         DEMO 1 — Lottery win + advance fee + shortened link
   85/100 SCAM         DEMO 2 — Fake job offer (pay for training, WhatsApp only)
   60/100 SCAM         DEMO 3 — Impersonation: blocked bank account, send OTP/PIN
   60/100 SCAM         DEMO 4 — Investment doubling, guaranteed returns
   80/100 SCAM         DEMO 5 — Free-phone giveaway + delivery fee
   55/100 LIKELY SCAM  DEMO 6 — Account verification link (likely scam)
   30/100 UNCLEAR      DEMO 7 — Urgent plea for money (unclear)
    0/100 LIKELY LEGIT DEMO 8 — Plain family message (likely legit)
    0/100 LIKELY LEGIT DEMO 9 — Delivery notice, no link or payment ask (likely legit)
```

One demo in full:

```bash
$ python cli.py --message "Dear customer, your bank account has been blocked. To reactivate it, send your OTP and PIN now. Do not share this code with anyone else. Act fast or you will lose access today."

Message: Dear customer, your bank account has been blocked. To reactivate it, send your OTP and PIN now. Do not share this code with anyone else. Act fast or you will lose access today.
Score: 60/100 — SCAM
================================================================
[30 pts] impersonation
         The message claims to be from a bank or an official body and says your account is blocked, closed or needs verifying. Scammers copy this wording to scare you into handing over codes. A real bank never asks for your OTP or PIN.
[20 pts] money_or_code_request
         The message asks you to send money, make a transfer or invest — or to send a secret code (OTP, PIN, password, BVN or card details). Never send money or a code to a stranger on WhatsApp.
[10 pts] urgency_pressure
         The message pressures you to act at once ('act now', 'limited slots', 'today only'). Pressure is a classic scam tactic: it stops you checking whether the offer is real.

What to do:
  - Do not reply, do not click any link, and do not pay anything.
  - Block the sender and report the message in WhatsApp (tap the sender's name > Report).
  - Warn the family group the message was forwarded to — someone else may act on it.
  - Never send money to someone you only know from WhatsApp.
  - Never share your OTP, PIN, password, BVN or card details with anyone — a real bank or official never asks for them.
  - Verify through an official channel: type the organisation's real website or phone number yourself, or walk into their office — do not use a link or number from the message.
```

All nine demo messages, their expected verdicts and the patterns
each one covers are defined in `checker.py` (`DEMO_MESSAGES`) and
checked by the test suite.

## Project structure

```
whatsapp-scam-classifier/
├── checker.py             # classifier engine (all logic lives here)
├── cli.py                 # command-line interface
├── app.py                 # web UI (stdlib http.server, port 8020)
├── tests/
│   └── test_checker.py
├── requirements.txt       # empty — standard library only
├── LICENSE
└── README.md
```

## Tests

```bash
python -m unittest discover -s tests -v
```

57 tests: verdict thresholds, every pattern group (including
checks that ordinary messages do *not* trigger), the nine DEMO
messages against their expected verdicts, CLI smoke tests
(`--example`, `--json`, `--message`, interactive) and a web UI
smoke test (GET the homepage, POST a scam message, expect SCAM).

## What this cannot do

- **It is rule-based heuristics only.** The checks are fixed
  word and link patterns with weights chosen for this demo.
  There is no machine-learning model and no live data source
  behind it.
- **It cannot guarantee a message is safe.** A low score means
  "few of the known patterns matched", nothing more.
- **A LIKELY LEGIT verdict is not proof that a message is
  genuine.** A carefully written scam — or a scam using wording
  this tool has never seen — can score 0.
- **Scammers change their wording constantly.** New tricks, new
  link shorteners and new phrasing appear all the time, and a
  fixed pattern list goes stale. The patterns here would need
  regular updating from real reported scams.
- **It does not check links, phone numbers or senders against
  any real database.** It cannot tell you who owns a link, a
  number or an account, and it does not contact any bank, telco
  or anti-fraud service.
- **An UNCLEAR verdict is not a clean bill of health.** A
  genuine plea for help and a scam can look identical in text —
  the tool can only tell you the message needs checking, not
  which one it is.
- **It cannot act for you.** It cannot block a sender, report a
  message to WhatsApp, or recover money already sent. If you
  have already sent money or a code, contact your bank at once
  and report it.

## Notes and limits

- All demo messages are fictional DEMO data, invented for this
  project. No real company, bank, person or organisation is
  named as a scammer anywhere in this project; where a pattern
  mentions a "bank", it means any bank in general, never a real
  bank's name.
- Everything runs locally. Nothing you paste is sent anywhere.
- The score is an explanation aid, not a legal or forensic
  judgement — if a message asks for money or a code, treat it
  as a scam and verify through an official channel first.

## License

MIT — see [LICENSE](LICENSE).
