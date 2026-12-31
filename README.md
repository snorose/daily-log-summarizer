## Daily Log Summarizer

daily-log-summarizer는 PROD 서버의 오류 로그를 Grafana Loki에서 모아 Amazon Bedrock의 Ergo 모델로 요약하고, SNS를 거쳐 Discord로 보내는 Lambda입니다.

<br>

## Architecture

![architecture](/images/architecture.png)<br>
1. 앱 서버의 Grafana Alloy가 Spring Boot 앱 로그와 CodeDeploy 에이전트 로그를 모니터링 서버의 Loki로 보냅니다. 그림의 Promtail은 Alloy로 바뀌었습니다.
2. EventBridge Scheduler가 KST 07시, 15시, 23시에 이 Lambda를 실행합니다.
3. Lambda가 직전 실행 시각부터 지금까지의 오류 로그를 Loki에서 조회하고, 숫자만 다른 줄을 묶어 Bedrock Converse API로 요약을 요청합니다.
4. 요약은 SNS `snorose-log-alerts-topic`으로 발행되고, 알림 Lambda가 Discord로 보냅니다.

<br>

## 동작

- 조회 구간: 실행 시각에서 30분을 뺀 시각 직전의 예약 시각부터 지금까지입니다. 07시 실행은 전날 23시부터, 15시 실행은 07시부터, 23시 실행은 15시부터 봅니다.
- Loki 조회: PROD Loki의 `max_query_length`가 1h라서 1시간보다 짧은 구간으로 나눠 조회합니다. 한 번에 5000줄을 넘으면 메시지 끝에 잘린 구간을 적습니다.
- 마스킹: 모델과 Discord에 보내는 로그 줄에서 다음 값을 `[REDACTED]`로 바꿉니다. 서버 `LogFilter`가 가리는 필드 이름(학번, 이름, 닉네임, 전화번호, 이메일, 로그인 ID, 생일, 주소, 계좌 등)과 토큰, 비밀번호, API 키 이름의 값, Cookie와 Authorization 헤더 값, Bearer 토큰과 JWT, 이메일, IP 주소, 휴대전화 번호, 7자리 이상 숫자(학번, 계좌번호)입니다. 상태 코드나 포트처럼 6자리 이하 숫자는 남깁니다. 문장 속 실명은 패턴으로 다 가릴 수 없으므로 처음 켜거나 조회 범위를 바꿀 때 `preview`로 보낼 내용을 확인합니다.
- 실패 알림: Loki에 닿지 못하면 "시스템 안정" 대신 "로그 조회 실패"를 보냅니다. 요약에 실패하면 많이 나온 로그 5묶음을 붙여 "요약 실패"를 보냅니다. 두 경우 모두 함수는 오류로 끝납니다.

## 수동 실행

Lambda 콘솔이나 CLI에서 다음 이벤트로 실행할 수 있습니다.

| 키 | 뜻 |
| --- | --- |
| `lookback_minutes` | 예약 시각 대신 지금부터 이 분만큼 거슬러 조회합니다. |
| `dry_run` | `true`이면 모델은 부르되 SNS에 발행하지 않고 결과를 로그에만 남깁니다. |
| `preview` | `true`이면 모델도 SNS도 부르지 않고, 마스킹을 거쳐 모델에 보낼 프롬프트만 로그에 남깁니다. |

```bash
aws lambda invoke --function-name SnoroseDailyLokiLogSummarizerECR \
  --cli-binary-format raw-in-base64-out \
  --payload '{"lookback_minutes": 60, "preview": true}' response.json
```

`preview` 결과에서 가려지지 않은 개인정보가 없는지 본 뒤에 `dry_run`, 그다음 실제 실행으로 넘어갑니다.

## Configuration Management

운영 Lambda의 환경 변수와 IAM 권한은 `snorose-infra` 저장소의 Terraform 설정(`terraform/envs/prod/service-lambdas.tf`)에서 관리합니다. 이 저장소의 GitHub Actions는 `main`에 push될 때 컨테이너 이미지만 PROD에 배포하고 Lambda 환경 변수는 건드리지 않습니다.

| 환경 변수 | 뜻 | 코드 기본값 |
| --- | --- | --- |
| `LOKI_URL` | Loki 주소 | 없음 |
| `SNS_TOPIC_ARN` | 요약을 발행할 SNS 주제 | 없음 |
| `BEDROCK_MODEL_ID` | Bedrock 모델 또는 추론 프로필 ID | `global.amazon.ergo-1.0` |
| `BEDROCK_REASONING_EFFORT` | Ergo 추론 강도. 이 필드를 받지 않는 모델이면 빈 값 | `low` |
| `SCHEDULE_HOURS_KST` | Scheduler 실행 시각(KST), 쉼표로 구분 | `7,15,23` |

## 테스트

```bash
python -m venv .venv && .venv/bin/pip install -r requirements.txt
.venv/bin/python -m unittest discover -s tests
```

## Tech Stack

- Language: Python 3.12
- AI: Amazon Bedrock Converse API, Amazon Ergo(`global.amazon.ergo-1.0`)
- Cloud: AWS (Lambda, EventBridge Scheduler, SNS, ECR)
- Monitoring: Grafana Loki, Grafana Alloy
- CI/CD: GitHub Actions, Docker
