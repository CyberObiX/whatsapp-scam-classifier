"""Tests for the WhatsApp Scam Classifier."""

import json
import subprocess
import sys
import threading
import unittest
import urllib.parse
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from checker import (  # noqa: E402
    DEMO_MESSAGES,
    LIKELY_SCAM_MIN,
    SCAM_MIN,
    UNCLEAR_MIN,
    classify,
    classify_all_demos,
    verdict_for_score,
)

HERE = Path(__file__).parent.parent


def _checks(report):
    return {f.check for f in report.findings}


class TestVerdictThresholds(unittest.TestCase):
    def test_scam_at_60_and_above(self):
        for score in (60, 85, 100):
            self.assertEqual(verdict_for_score(score), "SCAM")

    def test_likely_scam_from_35_to_59(self):
        for score in (35, 45, 59):
            self.assertEqual(verdict_for_score(score), "LIKELY SCAM")

    def test_unclear_from_15_to_34(self):
        for score in (15, 20, 34):
            self.assertEqual(verdict_for_score(score), "UNCLEAR")

    def test_likely_legit_below_15(self):
        for score in (0, 5, 10, 14):
            self.assertEqual(verdict_for_score(score), "LIKELY LEGIT")

    def test_threshold_constants(self):
        self.assertEqual(SCAM_MIN, 60)
        self.assertEqual(LIKELY_SCAM_MIN, 35)
        self.assertEqual(UNCLEAR_MIN, 15)


class TestEmptyAndLegit(unittest.TestCase):
    def test_empty_message_is_likely_legit(self):
        report = classify("")
        self.assertEqual(report.score, 0)
        self.assertEqual(report.verdict, "LIKELY LEGIT")
        self.assertEqual(report.findings, [])

    def test_plain_family_message_is_likely_legit(self):
        report = classify(
            "Good morning Mama, I will come home this weekend. "
            "Please keep some soup for me. Love, Ada.")
        self.assertEqual(report.score, 0)
        self.assertEqual(report.verdict, "LIKELY LEGIT")

    def test_plain_delivery_notice_is_likely_legit(self):
        report = classify(
            "Hello, your parcel will be delivered tomorrow between "
            "9am and 12pm. Please be available to receive it. Thank "
            "you, Delivery Team.")
        self.assertEqual(report.score, 0)
        self.assertEqual(report.verdict, "LIKELY LEGIT")

    def test_likely_legit_advice_stays_alert(self):
        report = classify("See you at church on Sunday.")
        self.assertIn("LIKELY LEGIT", report.verdict)
        self.assertTrue(any("stay alert" in tip for tip in report.advice))

    def test_legit_message_never_mentions_money(self):
        report = classify("Happy birthday! Hope you enjoy your day.")
        self.assertEqual(_checks(report), set())


class TestAdvanceFee(unittest.TestCase):
    def test_small_processing_fee_to_claim_prize(self):
        report = classify(
            "To claim your prize, pay a small processing fee of "
            "₦10,000 now.")
        self.assertIn("advance_fee", _checks(report))
        self.assertEqual(report.findings[0].points, 30)

    def test_delivery_fee_for_a_free_gift(self):
        report = classify("Pay only ₦2,000 delivery fee for your gift.")
        self.assertIn("advance_fee", _checks(report))

    def test_pay_you_back_is_not_an_advance_fee(self):
        report = classify("I will pay you back next week, I promise.")
        self.assertNotIn("advance_fee", _checks(report))


class TestGiveaway(unittest.TestCase):
    def test_you_won(self):
        report = classify("You have won ₦5,000,000 in our promo draw.")
        self.assertIn("fake_giveaway", _checks(report))

    def test_claim_your_prize(self):
        report = classify("Click here to claim your prize before it ends.")
        self.assertIn("fake_giveaway", _checks(report))

    def test_lottery_winner(self):
        report = classify("Congratulations, you are a lottery winner!")
        self.assertIn("fake_giveaway", _checks(report))


class TestFakeJob(unittest.TestCase):
    def test_pay_for_training_materials(self):
        report = classify(
            "Pay ₦5,000 for training materials to start immediately.")
        self.assertIn("fake_job_offer", _checks(report))

    def test_no_interview_work_from_home(self):
        report = classify(
            "Work from home and earn ₦50,000 weekly. No interview, "
            "no experience needed.")
        self.assertIn("fake_job_offer", _checks(report))

    def test_ordinary_job_ad_is_not_a_fake_job(self):
        report = classify(
            "We are hiring a driver in Keffi. Apply with your CV at "
            "our office on Monday.")
        self.assertNotIn("fake_job_offer", _checks(report))


class TestImpersonation(unittest.TestCase):
    def test_blocked_bank_account(self):
        report = classify(
            "Dear customer, your bank account has been blocked.")
        self.assertIn("impersonation", _checks(report))

    def test_verify_your_details(self):
        report = classify(
            "Click this link to verify your details or your account "
            "will be closed.")
        self.assertIn("impersonation", _checks(report))

    def test_bank_never_named(self):
        # No real bank name appears in any check detail or demo.
        from checker import CHECKS
        for _check, _points, _patterns, detail in CHECKS:
            self.assertNotIn("GTBank", detail)
            self.assertNotIn("Access Bank", detail)
        for demo in DEMO_MESSAGES:
            self.assertNotIn("GTBank", demo["message"])
            self.assertNotIn("Access Bank", demo["message"])


class TestMoneyOrCode(unittest.TestCase):
    def test_send_your_otp(self):
        report = classify("Send your OTP now to reactivate your account.")
        self.assertIn("money_or_code_request", _checks(report))

    def test_send_your_pin(self):
        report = classify("Please send your PIN and password.")
        self.assertIn("money_or_code_request", _checks(report))

    def test_invest_amount(self):
        report = classify("Invest ₦50,000 and get ₦100,000 back.")
        self.assertIn("money_or_code_request", _checks(report))

    def test_ordinary_please_send_is_not_a_code_request(self):
        report = classify("Please send me the photos from yesterday.")
        self.assertNotIn("money_or_code_request", _checks(report))


class TestUnrealisticPay(unittest.TestCase):
    def test_150k_weekly_is_unrealistic(self):
        report = classify("Earn ₦150,000 weekly working from home.")
        self.assertIn("unrealistic_pay", _checks(report))

    def test_30k_monthly_is_not_flagged(self):
        report = classify("Earn ₦30,000 monthly as a shop assistant.")
        self.assertNotIn("unrealistic_pay", _checks(report))

    def test_500_dollars_weekly_is_unrealistic(self):
        report = classify("Earn $600 weekly, no experience needed.")
        self.assertIn("unrealistic_pay", _checks(report))


class TestSuspiciousLink(unittest.TestCase):
    def test_shortened_links(self):
        for link in ("bit.ly/claim-now", "tinyurl.com/free-gift",
                     "cutt.ly/verify-account", "goo.gl/abc123"):
            with self.subTest(link=link):
                report = classify(f"Click here: {link}")
                self.assertIn("suspicious_link", _checks(report))

    def test_click_link_to_claim(self):
        report = classify(
            "Click the link to claim your prize now: "
            "https://example.com/claim")
        self.assertIn("suspicious_link", _checks(report))

    def test_plain_link_with_no_claim_is_not_flagged(self):
        report = classify(
            "Here is the church programme: https://example.com/programme")
        self.assertNotIn("suspicious_link", _checks(report))


class TestTooGoodToBeTrue(unittest.TestCase):
    def test_double_your_money(self):
        report = classify("Double your money in 24 hours!")
        self.assertIn("too_good_to_be_true", _checks(report))

    def test_guaranteed_returns(self):
        report = classify("Invest now for 100% guaranteed returns.")
        self.assertIn("too_good_to_be_true", _checks(report))


class TestUrgency(unittest.TestCase):
    def test_act_now_limited_slots(self):
        report = classify("Act now! Limited slots, today only!")
        self.assertIn("urgency_pressure", _checks(report))

    def test_plain_today_is_not_urgency(self):
        report = classify("The meeting is today at 4pm, see you there.")
        self.assertNotIn("urgency_pressure", _checks(report))


class TestWhatsappOnly(unittest.TestCase):
    def test_chat_me_on_whatsapp_only(self):
        report = classify(
            "Chat me on WhatsApp only, no calls, to apply.")
        self.assertIn("whatsapp_only_contact", _checks(report))

    def test_ordinary_whatsapp_mention_is_not_flagged(self):
        report = classify("I sent you the photos on WhatsApp.")
        self.assertNotIn("whatsapp_only_contact", _checks(report))


class TestSloppyMessage(unittest.TestCase):
    def test_triple_exclamation_is_sloppy(self):
        report = classify("CONGRATULATIONS!!! You have won a prize!")
        self.assertIn("sloppy_message", _checks(report))

    def test_normal_punctuation_is_not_sloppy(self):
        report = classify("Good morning! How are you doing today?")
        self.assertNotIn("sloppy_message", _checks(report))


class TestScoring(unittest.TestCase):
    def test_each_check_fires_at_most_once(self):
        report = classify(
            "You won! You won! Claim your prize! Claim your prize!")
        giveaway = [f for f in report.findings
                    if f.check == "fake_giveaway"]
        self.assertEqual(len(giveaway), 1)

    def test_score_is_the_sum_of_findings_capped_at_100(self):
        report = classify(
            "CONGRATULATIONS!!! You have won ₦5,000,000. Pay a "
            "small processing fee of ₦10,000 to claim your prize. "
            "Send your OTP now. Click bit.ly/claim-now. Act now, "
            "limited slots! Invest ₦50,000 and get ₦100,000 back. "
            "Chat me on WhatsApp only.")
        self.assertEqual(report.score, 100)
        self.assertEqual(report.verdict, "SCAM")

    def test_scam_advice_says_block_and_report(self):
        report = classify(
            "You won ₦5,000,000! Pay a processing fee to claim it "
            "via bit.ly/claim-now. Hurry!")
        self.assertEqual(report.verdict, "SCAM")
        self.assertTrue(any("Block the sender" in tip
                            for tip in report.advice))
        self.assertTrue(any("Never share your OTP" in tip
                            for tip in report.advice))

    def test_every_verdict_has_never_send_money_advice(self):
        for text in ("You won a prize, pay a fee to claim it.",
                     "Please send ₦20,000 urgently.",
                     "Good morning Mama, see you on Sunday."):
            report = classify(text)
            self.assertTrue(any("Never send money" in tip
                                for tip in report.advice))


class TestDemoMessages(unittest.TestCase):
    def test_nine_demo_messages(self):
        self.assertEqual(len(DEMO_MESSAGES), 9)

    def test_every_demo_is_labelled_demo(self):
        for demo in DEMO_MESSAGES:
            with self.subTest(label=demo["label"]):
                self.assertIn("DEMO", demo["label"])

    def test_every_demo_matches_its_expected_verdict(self):
        for demo in DEMO_MESSAGES:
            with self.subTest(label=demo["label"]):
                report = classify(demo["message"])
                self.assertEqual(report.verdict,
                                 demo["expected_verdict"])

    def test_demo_covers_all_four_verdicts(self):
        verdicts = {classify(d["message"]).verdict
                    for d in DEMO_MESSAGES}
        self.assertEqual(
            verdicts, {"SCAM", "LIKELY SCAM", "UNCLEAR", "LIKELY LEGIT"})

    def test_demo_covers_each_pattern(self):
        covered = set()
        for demo in DEMO_MESSAGES:
            covered |= _checks(classify(demo["message"]))
        expected = {
            "advance_fee", "impersonation", "fake_giveaway",
            "fake_job_offer", "money_or_code_request",
            "unrealistic_pay", "suspicious_link",
            "too_good_to_be_true", "urgency_pressure",
            "whatsapp_only_contact", "sloppy_message",
        }
        self.assertEqual(covered, expected)

    def test_classify_all_demos_returns_nine_reports(self):
        reports = classify_all_demos()
        self.assertEqual(len(reports), 9)
        self.assertTrue(all(r.score >= 0 for r in reports))

    def test_demo_messages_name_no_real_organisation(self):
        banned = ("GTBank", "Access Bank", "First Bank", "Zenith",
                  "UBA", "MTN", "Dangote", "NNPC")
        for demo in DEMO_MESSAGES:
            for name in banned:
                self.assertNotIn(name, demo["message"])


class TestCliSmoke(unittest.TestCase):
    def test_cli_example_runs(self):
        result = subprocess.run(
            [sys.executable, str(HERE / "cli.py"), "--example"],
            capture_output=True, text=True, cwd=HERE,
        )
        self.assertEqual(result.returncode, 0)
        self.assertIn("DEMO 1", result.stdout)
        self.assertIn("SCAM", result.stdout)
        self.assertIn("LIKELY LEGIT", result.stdout)
        self.assertIn("DEMO summary", result.stdout)

    def test_cli_example_json_runs(self):
        result = subprocess.run(
            [sys.executable, str(HERE / "cli.py"), "--example", "--json"],
            capture_output=True, text=True, cwd=HERE,
        )
        self.assertEqual(result.returncode, 0)
        data = json.loads(result.stdout)
        self.assertEqual(len(data), 9)
        self.assertTrue(all(item["demo"] for item in data))
        self.assertEqual(data[0]["verdict"], "SCAM")
        self.assertEqual(data[7]["verdict"], "LIKELY LEGIT")
        self.assertEqual(data[0]["label"],
                         DEMO_MESSAGES[0]["label"])

    def test_cli_message_flag_runs(self):
        result = subprocess.run(
            [sys.executable, str(HERE / "cli.py"), "--message",
             "You won ₦5,000,000! Pay a processing fee via "
             "bit.ly/claim-now. Hurry!"],
            capture_output=True, text=True, cwd=HERE,
        )
        self.assertEqual(result.returncode, 0)
        self.assertIn("SCAM", result.stdout)
        self.assertIn("advance_fee", result.stdout)

    def test_cli_message_json_runs(self):
        result = subprocess.run(
            [sys.executable, str(HERE / "cli.py"), "--message",
             "Good morning Mama, see you on Sunday.",
             "--json"],
            capture_output=True, text=True, cwd=HERE,
        )
        self.assertEqual(result.returncode, 0)
        data = json.loads(result.stdout)
        self.assertEqual(data["verdict"], "LIKELY LEGIT")
        self.assertEqual(data["score"], 0)

    def test_cli_interactive_quits_on_blank_line(self):
        result = subprocess.run(
            [sys.executable, str(HERE / "cli.py"), "--interactive"],
            input="You won a prize, pay a processing fee!\n\n",
            capture_output=True, text=True, cwd=HERE,
        )
        self.assertEqual(result.returncode, 0)
        self.assertIn("LIKELY SCAM", result.stdout)
        self.assertIn("Goodbye.", result.stdout)


class TestWebUiSmoke(unittest.TestCase):
    def test_get_homepage_and_post_message(self):
        import app as web_app

        server = web_app.ThreadingHTTPServer(("127.0.0.1", 0),
                                             web_app.Handler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever,
                                  daemon=True)
        thread.start()
        try:
            with urllib.request.urlopen(
                    f"http://127.0.0.1:{port}/") as response:
                self.assertEqual(response.status, 200)
                body = response.read().decode("utf-8")
            self.assertIn("WhatsApp Scam Classifier", body)
            self.assertIn("DEMO example", body)
            data = urllib.parse.urlencode(
                {"message": "You won ₦5,000,000! Pay a processing "
                            "fee via bit.ly/claim-now. Hurry!"}).encode()
            request = urllib.request.Request(
                f"http://127.0.0.1:{port}/", data=data)
            with urllib.request.urlopen(request) as response:
                self.assertEqual(response.status, 200)
                body = response.read().decode("utf-8")
            self.assertIn("SCAM", body)
            self.assertIn("advance_fee", body)
        finally:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    unittest.main()
