import datetime as dt
import json
import os
import re

import boto3
import requests
from botocore.config import Config

KST = dt.timezone(dt.timedelta(hours=9))

# 환경 변수는 snorose-infra의 terraform/envs/prod/service-lambdas.tf에서 관리한다.
SNS_TOPIC_ARN = os.environ.get("SNS_TOPIC_ARN")
LOKI_URL = os.environ.get("LOKI_URL", "").rstrip("/")
BEDROCK_MODEL_ID = os.environ.get("BEDROCK_MODEL_ID", "global.amazon.ergo-1.0")
# Ergo는 추론 강도를 additionalModelRequestFields의 reasoning.effort로 받는다. 이 필드를 받지 않는 모델이면 빈 값으로 둔다.
BEDROCK_REASONING_EFFORT = os.environ.get("BEDROCK_REASONING_EFFORT", "low")
# Scheduler가 이 함수를 부르는 시각(KST). 직전 실행 시각부터 지금까지를 요약한다.
SCHEDULE_HOURS_KST = sorted(int(hour) for hour in os.environ.get("SCHEDULE_HOURS_KST", "7,15,23").split(","))

# 분석할 로그 job 라벨. 앱 서버의 Alloy 설정이 붙이는 값과 같다.
LOKI_JOB_LABELS_TO_ANALYZE = ["springboot-app-logs", "codedeploy-agent-logs"]
INCLUDE_PATTERN = "ERROR|failed|500|Exception"
EXCLUDE_PATTERN = "IllegalArgumentException|AccessDeniedException"

# PROD Loki의 max_query_length가 1h라서 한 번에 1시간보다 짧게 나눠 조회한다.
LOKI_MAX_RANGE = dt.timedelta(seconds=3599)
LOKI_LINE_LIMIT = 5000
LOKI_TIMEOUT = (5, 30)
# 예약 실행이 조금 늦게 시작해도 직전 실행 시각을 고르도록 두는 여유
SCHEDULE_GRACE = dt.timedelta(minutes=30)

MAX_PROMPT_LOG_CHARS = 15000
MAX_SAMPLE_CHARS = 500
FAILURE_SAMPLE_GROUPS = 5

SYSTEM_INSTRUCTION = """
당신은 SRE 팀을 위한 로그 분석가입니다.
주어진 로그만 근거로 이 기간에 어떤 문제가 있었는지 한국어로 요약합니다.

규칙:
- 로그에 없는 내용은 추측하지 않습니다. 원인을 단정할 수 없으면 "불확실"이라고 적습니다.
- 같은 원인으로 보이는 로그 묶음은 하나의 사건으로 합칩니다.
- 비밀 키, 토큰, 개인정보는 적지 않습니다. [REDACTED]로 가려진 값은 그대로 둡니다.
- 아래 형식만 출력합니다. 절마다 800자 이내, 전체 2500자 이내로 씁니다.

**요약:**
이 기간의 상태를 2~3문장으로 씁니다.

**주요 사건:**
사건마다 한 줄로 무엇이, 몇 번, 언제부터 언제까지 났는지 씁니다.

**영향과 원인 가설:**
이용자 영향과 원인 가설을 씁니다. 근거가 약하면 그렇다고 적습니다.

**다음 조치:**
확인할 것과 Loki에서 볼 LogQL 질의를 씁니다.
""".strip()

# 서버 LogFilter의 SENSITIVE_KEYWORDS와 같은 필드 이름에 토큰, 비밀번호, API 키 형식의 이름을 더했다.
SENSITIVE_KEYS = (
    r"\w*(?:password|token|secret|api[_-]?key)\w*"
    r"|student_?number|login_?id|user|(?:user|nick|buyer|real)?_?name|phone(?:_?number)?|contact|email"
    r"|birth(?:day|date)|address|account_?(?:number|holder|identifier)|encrypted_?user_?id|pairing_?code"
)

# 순서대로 적용한다. 앞 패턴이 값 전체를 가린 뒤에 숫자 패턴이 남은 부분을 가린다.
SECRET_PATTERNS = [
    # Cookie, Set-Cookie, Authorization 헤더는 값 전체
    (re.compile(r"(?i)\b((?:set-)?cookie\s*[:=]\s*|authorization\s*[:=]\s*)[^\n]*"), r"\1[REDACTED]"),
    # JSON 필드와 key=value 형식의 민감한 값. 다른 필드는 그대로 둔다.
    (re.compile(rf"""(?i)(?<![A-Za-z0-9_])("?(?:{SENSITIVE_KEYS})"?\s*[:=]\s*)("[^"]*"|'[^']*'|[^\s,;&}}\]]+)"""), r"\1[REDACTED]"),
    (re.compile(r"(?i)\b(bearer\s+)[A-Za-z0-9\-._~+/]+=*"), r"\1[REDACTED]"),
    (re.compile(r"\beyJ[A-Za-z0-9_\-.]{10,}"), "[REDACTED]"),  # JWT
    (re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"), "[REDACTED]"),  # 이메일
    (re.compile(r"[0-9]{1,3}(?:\.[0-9]{1,3}){3}"), "[REDACTED]"),  # IP 주소
    (re.compile(r"(?<!\d)01[016789][-. ]?\d{3,4}[-. ]?\d{4}(?!\d)"), "[REDACTED]"),  # 휴대전화 번호
    # 학번(7~10자리), 계좌번호처럼 긴 숫자. 상태 코드, 포트, 시각 같은 6자리 이하 숫자는 남긴다.
    (re.compile(r"(?<!\d)\d{7,}(?!\d)"), "[REDACTED]"),
]

_clients = {}


def aws_client(name):
    if name not in _clients:
        config = Config(read_timeout=120, retries={"max_attempts": 3, "mode": "standard"})
        _clients[name] = boto3.client(name, config=config)
    return _clients[name]


def mask_secrets(text):
    """모델과 Discord로 보내는 로그 줄에서 비밀 값과 개인정보를 가린다. 실명은 패턴으로 다 가릴 수 없다."""
    for pattern, replacement in SECRET_PATTERNS:
        text = pattern.sub(replacement, text)
    return text


def summary_start(now, event=None):
    """이번 실행이 요약할 구간의 시작 시각을 돌려준다."""
    event = event or {}
    if event.get("lookback_minutes"):
        return now - dt.timedelta(minutes=int(event["lookback_minutes"]))

    reference = now - SCHEDULE_GRACE
    for days_back in (0, 1):
        day = (reference - dt.timedelta(days=days_back)).date()
        for hour in reversed(SCHEDULE_HOURS_KST):
            slot = dt.datetime.combine(day, dt.time(hour), tzinfo=KST)
            if slot <= reference:
                return slot
    raise ValueError("SCHEDULE_HOURS_KST가 비어 있습니다.")


def loki_ranges(start, end):
    cursor = start
    while cursor < end:
        upper = min(cursor + LOKI_MAX_RANGE, end)
        yield cursor, upper
        cursor = upper


def to_ns(moment):
    return round(moment.timestamp() * 1_000_000) * 1000


def query_loki(start, end, session=requests):
    """구간의 오류 로그와 조회 실패, 잘린 구간을 돌려준다."""
    entries, errors, truncated = [], [], []
    url = f"{LOKI_URL}/loki/api/v1/query_range"

    for job in LOKI_JOB_LABELS_TO_ANALYZE:
        query = f'{{job="{job}"}} |~ "{INCLUDE_PATTERN}" !~ "{EXCLUDE_PATTERN}"'
        print(f"Querying Loki: {query}")
        try:
            for lower, upper in loki_ranges(start, end):
                params = {
                    "query": query,
                    "start": str(to_ns(lower)),
                    "end": str(to_ns(upper)),
                    "direction": "forward",
                    "limit": LOKI_LINE_LIMIT,
                }
                response = session.get(url, params=params, timeout=LOKI_TIMEOUT)
                response.raise_for_status()
                count = 0
                for stream in response.json()["data"]["result"]:
                    for timestamp, line in stream["values"]:
                        entries.append((int(timestamp), job, line))
                        count += 1
                if count >= LOKI_LINE_LIMIT:
                    truncated.append(f"{job} {lower:%H:%M}~{upper:%H:%M}")
        except requests.ConnectionError as error:
            # Loki에 닿지 않으면 나머지 job도 같으므로 더 조회하지 않는다.
            errors.append(f"{job}: Loki에 연결하지 못했습니다 ({type(error).__name__})")
            break
        except (requests.RequestException, KeyError, TypeError, ValueError) as error:
            errors.append(f"{job}: {type(error).__name__}: {str(error)[:200]}")

    return entries, errors, truncated


def format_ns(timestamp):
    return dt.datetime.fromtimestamp(timestamp / 1e9, KST).strftime("%H:%M:%S")


def group_logs(entries):
    """숫자만 다른 줄을 한 묶음으로 세어 많은 순으로 돌려준다."""
    groups = {}
    for timestamp, job, line in entries:
        key = (job, re.sub(r"\d+", "#", line)[:300])
        group = groups.get(key)
        if group is None:
            groups[key] = {"job": job, "line": line, "count": 1, "first": timestamp, "last": timestamp}
        else:
            group["count"] += 1
            group["first"] = min(group["first"], timestamp)
            group["last"] = max(group["last"], timestamp)
    return sorted(groups.values(), key=lambda group: (-group["count"], group["first"]))


def render_group(group, limit=MAX_SAMPLE_CHARS):
    sample = mask_secrets(group["line"])[:limit]
    return f"[{group['count']}회, {format_ns(group['first'])}~{format_ns(group['last'])}] {group['job']} {sample}"


def render_groups(groups, max_chars=MAX_PROMPT_LOG_CHARS):
    lines, size = [], 0
    for group in groups:
        line = render_group(group)
        if size + len(line) + 1 > max_chars:
            lines.append(f"(나머지 {len(groups) - len(lines)}묶음은 길이 제한으로 뺐습니다)")
            break
        lines.append(line)
        size += len(line) + 1
    return "\n".join(lines)


def build_user_prompt(start, end, total, log_text):
    return f"""
분석 대상 환경 정보:
- env: prod
- service: snorose-backend
- region: ap-northeast-2
- 기간(KST): {start:%Y-%m-%d %H:%M} ~ {end:%Y-%m-%d %H:%M}
- Loki 라벨: job="springboot-app-logs"(앱 로그), job="codedeploy-agent-logs"(배포 에이전트 로그). LogQL 질의에는 이 job 라벨만 씁니다.
- 오류 로그 {total}줄. 숫자만 다른 줄은 한 묶음으로 세어 많은 순으로 적었습니다.

---LOGS START---
{log_text}
---LOGS END---
""".strip()


def call_bedrock(prompt):
    request = {
        "modelId": BEDROCK_MODEL_ID,
        "system": [{"text": SYSTEM_INSTRUCTION}],
        "messages": [{"role": "user", "content": [{"text": prompt}]}],
        "inferenceConfig": {"maxTokens": 4000},
    }
    if BEDROCK_REASONING_EFFORT:
        request["additionalModelRequestFields"] = {"reasoning": {"effort": BEDROCK_REASONING_EFFORT}}

    response = aws_client("bedrock-runtime").converse(**request)
    print(f"Bedrock usage={response.get('usage')} stopReason={response.get('stopReason')}")
    content = response["output"]["message"].get("content", [])
    text = "\n".join(block["text"] for block in content if "text" in block).strip()
    if not text:
        raise RuntimeError(f"모델 응답에 글이 없습니다 (stopReason={response.get('stopReason')})")
    return strip_code_fence(text)


def strip_code_fence(text):
    match = re.fullmatch(r"```[a-zA-Z]*\n(.*)\n```", text, re.DOTALL)
    return match.group(1).strip() if match else text


def loki_notes(errors, truncated):
    notes = []
    if errors:
        notes.append("일부 로그를 조회하지 못했습니다. " + "; ".join(errors))
    if truncated:
        notes.append(f"한 번에 {LOKI_LINE_LIMIT}줄을 넘어 잘린 구간이 있습니다. " + ", ".join(truncated))
    return "\n\n**조회 참고:**\n" + "\n".join(notes) if notes else ""


def failure_message(error, groups, notes):
    lines = [f"- {render_group(group, 200)}" for group in groups[:FAILURE_SAMPLE_GROUPS]]
    return (
        f"**요약 실패:**\n{type(error).__name__}: {str(error)[:300]}\n\n"
        f"**많이 나온 로그:**\n" + "\n".join(lines) + notes
    )


def publish(subject, message, event):
    if event.get("dry_run") or event.get("preview"):
        print(f"[dry_run] {subject}\n{message}")
        return
    aws_client("sns").publish(TopicArn=SNS_TOPIC_ARN, Subject=subject, Message=message)
    print(f"Published to SNS: {subject}")


def lambda_handler(event, context):
    event = event if isinstance(event, dict) else {}
    now = dt.datetime.now(KST)
    start = summary_start(now, event)
    label = f"{start:%H:%M}~{now:%H:%M}"
    print(f"Summary window (KST): {start.isoformat()} ~ {now.isoformat()}")

    entries, errors, truncated = query_loki(start, now)
    notes = loki_notes(errors, truncated)

    if not entries:
        if errors:
            # 조회에 실패했는데 안정이라고 보내면 장애를 놓친다.
            message = "**조회 실패:**\n" + "\n".join(errors) + "\n\n**확인할 것:**\n모니터링 서버의 Loki가 떠 있는지, 이 함수에서 3100 포트로 닿는지 확인하세요."
            publish(f"⚠️ {label} 로그 조회 실패", message, event)
            raise RuntimeError("Loki 조회 실패: " + "; ".join(errors))
        publish(f"✅ {label} 시스템 안정", "모니터링 주기 동안 심각한 에러 로그가 발견되지 않았습니다.", event)
        return {"statusCode": 200, "body": json.dumps("No critical logs to process.")}

    groups = group_logs(entries)
    prompt = build_user_prompt(start, now, len(entries), render_groups(groups))
    if event.get("preview"):
        # 마스킹이 빠뜨린 값이 없는지 사람이 보도록 모델에 보낼 글만 남기고 끝낸다.
        print(f"[preview] 모델에 보낼 프롬프트 ({len(entries)}줄, {len(groups)}묶음)\n{prompt}")
        return {"statusCode": 200, "body": json.dumps("Preview only.")}
    print(f"Sending {len(entries)} error log lines in {len(groups)} groups to Bedrock ({BEDROCK_MODEL_ID}).")

    try:
        summary = call_bedrock(prompt)
    except Exception as error:
        print(f"Bedrock summary failed: {error!r}")
        publish(f"⚠️ {label} 비정상 로그 {len(entries)}줄, 요약 실패", failure_message(error, groups, notes), event)
        raise

    publish(f"🚨 {label} 비정상 로그 발생", summary + notes, event)
    return {"statusCode": 200, "body": json.dumps("Log processing complete.")}
