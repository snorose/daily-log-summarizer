import datetime as dt
import os
import sys
import unittest
from pathlib import Path
from unittest import mock

os.environ.setdefault("AWS_DEFAULT_REGION", "ap-northeast-2")
os.environ.setdefault("SNS_TOPIC_ARN", "arn:aws:sns:ap-northeast-2:000000000000:test-topic")
os.environ.setdefault("LOKI_URL", "http://loki.test:3100")
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import requests  # noqa: E402

import lambda_function as lf  # noqa: E402

KST = lf.KST


def kst(*args):
    return dt.datetime(*args, tzinfo=KST)


class FakeResponse:
    def __init__(self, values):
        self.values = values

    def raise_for_status(self):
        pass

    def json(self):
        return {"data": {"resultType": "streams", "result": [{"stream": {}, "values": self.values}]}}


class FakeSession:
    def __init__(self, values_by_call=None, error=None):
        self.calls = []
        self.values_by_call = values_by_call or []
        self.error = error

    def get(self, url, params, timeout):
        self.calls.append(params)
        if self.error:
            raise self.error
        index = len(self.calls) - 1
        return FakeResponse(self.values_by_call[index] if index < len(self.values_by_call) else [])


def bedrock_response(*blocks):
    return {
        "output": {"message": {"role": "assistant", "content": list(blocks)}},
        "stopReason": "end_turn",
        "usage": {"inputTokens": 10, "outputTokens": 5},
    }


class SummaryStartTest(unittest.TestCase):
    def test_scheduled_runs_start_at_previous_slot(self):
        self.assertEqual(lf.summary_start(kst(2026, 12, 30, 7, 0, 30)), kst(2026, 12, 29, 23))
        self.assertEqual(lf.summary_start(kst(2026, 12, 30, 15, 0, 20)), kst(2026, 12, 30, 7))
        self.assertEqual(lf.summary_start(kst(2026, 12, 30, 23, 0, 10)), kst(2026, 12, 30, 15))

    def test_manual_run_starts_at_last_slot(self):
        self.assertEqual(lf.summary_start(kst(2026, 12, 30, 10, 30)), kst(2026, 12, 30, 7))

    def test_lookback_minutes_overrides_schedule(self):
        now = kst(2026, 12, 30, 10, 30)
        self.assertEqual(lf.summary_start(now, {"lookback_minutes": 60}), kst(2026, 12, 30, 9, 30))


class QueryLokiTest(unittest.TestCase):
    def test_queries_each_job_in_ranges_shorter_than_one_hour(self):
        session = FakeSession()
        start, end = kst(2026, 12, 29, 23), kst(2026, 12, 30, 7, 0, 30)

        lf.query_loki(start, end, session)

        per_job = len(session.calls) // len(lf.LOKI_JOB_LABELS_TO_ANALYZE)
        self.assertEqual(per_job, 9)
        for params in session.calls:
            self.assertLess(int(params["end"]) - int(params["start"]), 3600 * 10**9)
        first_job_calls = session.calls[:per_job]
        self.assertEqual(int(first_job_calls[0]["start"]), lf.to_ns(start))
        self.assertEqual(int(first_job_calls[-1]["end"]), lf.to_ns(end))
        for previous, current in zip(first_job_calls, first_job_calls[1:]):
            self.assertEqual(previous["end"], current["start"])

    def test_connection_error_stops_and_is_reported(self):
        session = FakeSession(error=requests.ConnectionError("refused"))

        entries, errors, _ = lf.query_loki(kst(2026, 12, 30, 7), kst(2026, 12, 30, 8), session)

        self.assertEqual(entries, [])
        self.assertEqual(len(session.calls), 1)
        self.assertIn("연결하지 못했습니다", errors[0])

    def test_reports_ranges_that_hit_the_line_limit(self):
        values = [[str(lf.to_ns(kst(2026, 12, 30, 7))), "ERROR x"]] * lf.LOKI_LINE_LIMIT
        session = FakeSession(values_by_call=[values])

        entries, errors, truncated = lf.query_loki(kst(2026, 12, 30, 7), kst(2026, 12, 30, 7, 30), session)

        self.assertEqual(len(entries), lf.LOKI_LINE_LIMIT)
        self.assertEqual(errors, [])
        self.assertEqual(truncated, ["springboot-app-logs 07:00~07:30"])


class GroupLogsTest(unittest.TestCase):
    def test_lines_that_differ_only_in_numbers_are_grouped(self):
        t1, t2, t3 = (lf.to_ns(kst(2026, 12, 30, 7, minute)) for minute in (1, 2, 3))
        entries = [
            (t2, "springboot-app-logs", "ERROR user 12 failed"),
            (t1, "springboot-app-logs", "ERROR user 7 failed"),
            (t3, "springboot-app-logs", "ERROR db down"),
        ]

        groups = lf.group_logs(entries)

        self.assertEqual(groups[0]["count"], 2)
        self.assertEqual(groups[0]["first"], t1)
        self.assertEqual(groups[0]["last"], t2)
        self.assertEqual(groups[1]["count"], 1)

    def test_rendered_samples_are_masked(self):
        group = {"job": "springboot-app-logs", "line": "ERROR from 10.0.1.2 user a@b.com", "count": 1, "first": 0, "last": 0}

        rendered = lf.render_group(group)

        self.assertNotIn("10.0.1.2", rendered)
        self.assertNotIn("a@b.com", rendered)


class MaskSecretsTest(unittest.TestCase):
    def assertMasked(self, line, *secrets):
        masked = lf.mask_secrets(line)
        for secret in secrets:
            self.assertNotIn(secret, masked)
        self.assertIn("[REDACTED]", masked)
        return masked

    def test_bearer_token_and_jwt(self):
        self.assertMasked("Authorization: Bearer abc.def-ghi_jkl", "abc.def-ghi_jkl")
        self.assertMasked(
            "ERROR Expired JWT token eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.c2lnbmF0dXJl",
            "eyJhbGciOiJIUzI1NiJ9", "eyJzdWIiOiIxMjMifQ", "c2lnbmF0dXJl",
        )

    def test_cookie_and_authorization_headers(self):
        self.assertMasked("Cookie: JSESSIONID=ABCDEF123; refresh=xyz789", "ABCDEF123", "xyz789")
        self.assertMasked("Set-Cookie: session=s3cr3tvalue; Path=/", "s3cr3tvalue")
        self.assertMasked("Authorization: Basic dXNlcjpwYXNz", "dXNlcjpwYXNz")

    def test_sensitive_json_fields_keep_other_fields(self):
        masked = self.assertMasked(
            'Request Body: {"studentNumber":"2412345","name":"김숙명","loginId":"snow01","postId":12}',
            "2412345", "김숙명", "snow01",
        )
        self.assertIn('"postId":12', masked)

    def test_sensitive_key_value_pairs(self):
        self.assertMasked(
            "failed for studentNumber=2412345, nickname=눈송이, phone=01012345678, accessToken=abcdefgh, user=홍길동",
            "2412345", "눈송이", "01012345678", "abcdefgh", "홍길동",
        )

    def test_phone_numbers_and_long_digit_runs(self):
        self.assertMasked("SMS failed to 010-1234-5678", "010-1234-5678", "1234-5678")
        self.assertMasked("Duplicate entry '2412345' for key 'users.student_number'", "2412345")
        self.assertMasked("transfer to 1002345678901 failed", "1002345678901")

    def test_keeps_short_numbers_and_plain_words(self):
        line = "ERROR Response Status: 500 on port 3100 for userId 30171 at 2026-12-30 13:00:00.123 name lookup failed"
        self.assertEqual(lf.mask_secrets(line), line)


class CallBedrockTest(unittest.TestCase):
    def setUp(self):
        self.client = mock.Mock()
        lf._clients["bedrock-runtime"] = self.client

    def tearDown(self):
        lf._clients.clear()

    def test_sends_model_and_reasoning_effort_and_ignores_reasoning_blocks(self):
        self.client.converse.return_value = bedrock_response(
            {"reasoningContent": {"reasoningText": {"text": "생각", "signature": "s"}}},
            {"text": "**요약:**\n문제 없음"},
        )

        text = lf.call_bedrock("prompt")

        kwargs = self.client.converse.call_args.kwargs
        self.assertEqual(kwargs["modelId"], lf.BEDROCK_MODEL_ID)
        self.assertEqual(kwargs["additionalModelRequestFields"], {"reasoning": {"effort": "low"}})
        self.assertEqual(text, "**요약:**\n문제 없음")

    def test_empty_reasoning_effort_omits_the_field(self):
        self.client.converse.return_value = bedrock_response({"text": "ok"})

        with mock.patch.object(lf, "BEDROCK_REASONING_EFFORT", ""):
            lf.call_bedrock("prompt")

        self.assertNotIn("additionalModelRequestFields", self.client.converse.call_args.kwargs)

    def test_response_without_text_raises(self):
        self.client.converse.return_value = bedrock_response(
            {"reasoningContent": {"reasoningText": {"text": "생각", "signature": "s"}}}
        )

        with self.assertRaises(RuntimeError):
            lf.call_bedrock("prompt")

    def test_code_fence_is_removed(self):
        self.client.converse.return_value = bedrock_response({"text": "```markdown\n**요약:**\n정상\n```"})

        self.assertEqual(lf.call_bedrock("prompt"), "**요약:**\n정상")


class HandlerTest(unittest.TestCase):
    def setUp(self):
        self.sns = mock.Mock()
        self.bedrock = mock.Mock()
        lf._clients.update({"sns": self.sns, "bedrock-runtime": self.bedrock})

    def tearDown(self):
        lf._clients.clear()

    def published(self):
        return [call.kwargs for call in self.sns.publish.call_args_list]

    def test_loki_failure_is_published_as_failure_not_stable(self):
        with mock.patch.object(lf, "query_loki", return_value=([], ["springboot-app-logs: Loki에 연결하지 못했습니다"], [])):
            with self.assertRaises(RuntimeError):
                lf.lambda_handler({}, None)

        (message,) = self.published()
        self.assertIn("로그 조회 실패", message["Subject"])
        self.bedrock.converse.assert_not_called()

    def test_no_logs_is_published_as_stable(self):
        with mock.patch.object(lf, "query_loki", return_value=([], [], [])):
            result = lf.lambda_handler({}, None)

        self.assertEqual(result["statusCode"], 200)
        self.assertIn("시스템 안정", self.published()[0]["Subject"])
        self.bedrock.converse.assert_not_called()

    def test_summary_is_published_with_loki_notes(self):
        entries = [(lf.to_ns(kst(2026, 12, 30, 7, 1)), "springboot-app-logs", "ERROR db down")]
        self.bedrock.converse.return_value = bedrock_response({"text": "**요약:**\nDB 연결 실패"})

        with mock.patch.object(lf, "query_loki", return_value=(entries, ["codedeploy-agent-logs: HTTPError: 400"], [])):
            lf.lambda_handler({}, None)

        (message,) = self.published()
        self.assertIn("비정상 로그 발생", message["Subject"])
        self.assertTrue(message["Message"].startswith("**요약:**\nDB 연결 실패"))
        self.assertIn("**조회 참고:**", message["Message"])

    def test_bedrock_failure_is_published_with_top_logs_and_raises(self):
        entries = [(lf.to_ns(kst(2026, 12, 30, 7, 1)), "springboot-app-logs", "ERROR db down")]
        self.bedrock.converse.side_effect = RuntimeError("AccessDenied")

        with mock.patch.object(lf, "query_loki", return_value=(entries, [], [])):
            with self.assertRaises(RuntimeError):
                lf.lambda_handler({}, None)

        (message,) = self.published()
        self.assertIn("요약 실패", message["Subject"])
        self.assertIn("ERROR db down", message["Message"])

    def test_dry_run_does_not_publish(self):
        with mock.patch.object(lf, "query_loki", return_value=([], [], [])):
            lf.lambda_handler({"dry_run": True}, None)

        self.sns.publish.assert_not_called()

    def test_preview_prints_masked_prompt_without_calling_model_or_publishing(self):
        entries = [(lf.to_ns(kst(2026, 12, 30, 7, 1)), "springboot-app-logs", "ERROR login failed for studentNumber=2412345")]

        with mock.patch.object(lf, "query_loki", return_value=(entries, [], [])):
            with mock.patch("builtins.print") as printed:
                lf.lambda_handler({"preview": True}, None)

        output = "\n".join(str(call.args[0]) for call in printed.call_args_list if call.args)
        self.assertIn("ERROR login failed for studentNumber=[REDACTED]", output)
        self.assertNotIn("2412345", output)
        self.bedrock.converse.assert_not_called()
        self.sns.publish.assert_not_called()

    def test_preview_without_logs_does_not_publish(self):
        with mock.patch.object(lf, "query_loki", return_value=([], [], [])):
            lf.lambda_handler({"preview": True}, None)

        self.sns.publish.assert_not_called()


if __name__ == "__main__":
    unittest.main()
