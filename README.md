# asset-graph

> **상태: v0.1 (연구용 초기 구현).** 점수 기반 기준선과 평가기까지 동작합니다. 그래프 기반 우선순위 방법은 아직 없습니다(v0.2). 아래 ["v0.1에서 되는 것과 안 되는 것"](#v01에서-되는-것과-안-되는-것)을 먼저 보세요. 설계 전체는 [DESIGN.md](DESIGN.md)에 있습니다.

자산, 신원, 권한, 취약점을 **하나의 공격 그래프**로 모델링해 공격 경로를 찾고 위험 우선순위를 매기는 연구 라이브러리입니다. 합성 클라우드 환경 생성기가 들어 있어서, 정답을 아는 환경에서 우선순위 방법을 재현 가능하게 비교할 수 있습니다.

## 빠른 시작

필요한 것: [uv](https://docs.astral.sh/uv/)(검증한 버전 0.12.19), git. Python은 uv가 `.python-version`(3.12)에 맞춰 준비합니다. 지원 런타임은 **CPython 3.12, 3.13, 3.14**입니다.

```bash
git clone https://github.com/ch015/asset-graph.git
cd asset-graph
uv sync --locked                                        # 잠금 파일 그대로 설치
uv run pytest                                           # 전체 테스트 (네트워크 없음)
uv run asset-graph run experiments/sample-fixture.yaml  # 샘플 실행 (합성 fixture, 네트워크 없음)
uv run asset-graph report runs/sample-fixture           # 저장된 결과 다시 보기
```

샘플 실행은 `examples/fixture/`의 **합성 데이터**(ID가 `SYN-`로 시작)만 씁니다. 비밀값이나 API 키는 필요 없습니다. 출력 첫 부분은 다음과 같습니다.

```
Synthetic truth graph results (합성 진리 그래프 기준). These numbers describe synthetic
environments only and are not risk estimates for any real organization.

run: sample-fixture  profile=small-startup  truth=T-A  t0=2025-04-01  delta=180d
environments: 20 used / 20 generated (excluded: 0)  K=50  M_eval=1000
...
method      aurrc_mean  aurrc_sd  rr@5_mean  rr@10_mean  rr@20_mean  ...
B-random    ...
```

같은 커밋에서 다시 실행하면 `results.json`의 sha256(`results_sha256`)이 같습니다. CI가 이 점을 검사합니다.

## 실데이터로 실행 (네트워크 필요)

`experiments/e1-small.yaml`은 t₀ = 2025-04-01, Δ = 180일의 **실제 시점 스냅샷**으로 돌립니다(v0.1 완료 기준 실험).

```bash
uv run asset-graph fetch --manifest data/manifest.yaml   # 약 0.42 GB, sha256 검증
uv run asset-graph run experiments/e1-small.yaml          # 환경 200개
```

- `fetch`는 [data/manifest.yaml](data/manifest.yaml)에 적힌 4개 파일을 `data/raw/`에 내려받고 sha256을 확인합니다. KEV는 git 커밋 2개, EPSS는 2025-03-31 파일, CVE는 cvelistV5 2025-04-01 릴리스입니다. 체크섬이 다르면 실패합니다. 내려받은 데이터는 커밋하지 않습니다(`.gitignore`).
- 네트워크가 필요한 단계는 `fetch` 하나뿐입니다. 테스트는 `fetch`를 호출하지 않습니다.
- CVE 레코드 요약은 처음 한 번 `data/cache/`에 저장됩니다. 측정값(Apple Silicon 노트북 1대, Python 3.12): 첫 실행 약 23초(CVE 레코드 약 28.8만 건 파싱, 최대 메모리 약 0.58 GB), 캐시 사용 시 약 7초.

**v0.1 실측 결과** (e1-small, 커밋 `060b24f` 코드, 환경 200개, M_eval = 2000, 제외된 환경 0개). 두 번 실행한 `results.json`이 바이트 단위로 같았습니다(`results_sha256` `709229cb…`).

| 방법 | AURRC 평균 (표준편차) | RR@10 평균 | k₅₀ KM 중앙값 (중도절단/200) |
|---|---|---|---|
| B-random | 0.062 (0.099) | 0.021 | >50 (185) |
| B-cvss | 0.388 (0.219) | 0.277 | 27 (73) |
| B-epss | 0.165 (0.194) | 0.105 | >50 (154) |
| B-kev-cvss | 0.383 (0.214) | 0.238 | 27 (73) |
| B-combo | 0.273 (0.206) | 0.143 | 44 (86) |

이 숫자는 **임시 계수의 진리 모델 T-A와 `small-startup` 합성 환경 하나**에서 나온 값입니다. 진리 모델이 CVSS 기반 영향 유형에 크게 기대므로 CVSS 계열이 유리하게 나오는 것은 모델 구성의 영향일 수 있습니다. 통계 검정·신뢰구간은 아직 없습니다(v0.2). 실제 조직의 위험이나 실제 방법 우열로 읽지 마세요.

## v0.1에서 되는 것과 안 되는 것

| 구분 | 되는 것 (v0.1) | 아직 안 되는 것 |
|---|---|---|
| 데이터 | KEV git 커밋·EPSS 일자 파일·cvelistV5 일일 zip을 매니페스트와 sha256으로 내려받고 검증 | 여러 t₀ 반복 매니페스트(현재 t₀ 1개), KEV 중간 커밋을 이용한 "추가 후 삭제" 개수 보고 |
| 누수 방지 | `as_of` 접근자(t₀보다 늦은 스냅샷은 예외), 레코드 `dateUpdated`·ADP 날짜 검사, 누수 테스트 | — |
| CVE 풀 | 층화 추출(L1 KEV / L2 이후 등재 / L3 나머지), 포함 확률 기록, 결과 변수 yᵥ, KEV 삭제 규칙 (a) | 균등 추출 민감도 조건 자동 실행 |
| 생성기 | `small-startup` 프로파일 1종, 규칙 R1~R8로 AND/OR 공격 그래프 도출, 진리 모델 T-A | `mid-enterprise`·`multi-account-large`, T-B/T-C/T-A-corr, 관측 노이즈(ρ)·규칙 불일치(η), f_on 제어(측정만 함) |
| 우선순위 방법 | `B-random`, `B-cvss`, `B-epss`, `B-kev-cvss`, `B-combo` | **그래프 기반 방법 전부**(`G-*`), 오라클(`O-*`), `B-exposure`, `B-ssvc`, τ_e 보정 |
| 평가 | 비트셋 몬테카를로(공통 난수), RR@k, AURRC, k₅₀·k₉₀(Kaplan–Meier 중앙값), f_on 보고 | NG@k, Δ_filter/Δ_order, PCR@k, P@k, WPR@k, ρ\*, 통계 검정·부트스트랩 CI |
| 입력 | 합성 환경 | CycloneDX SBOM, Cartography 가져오기 |
| 기타 | CLI `fetch`·`synth`·`run`·`report`, 실행 매니페스트, 비밀 패턴 검사(pre-commit, CI) | 사전 등록 태그, 랩 실험(RQ5), 확장성 실험(RQ4) |

v0.1 결과는 **점수 기반 기준선끼리의 비교**일 뿐입니다. 이 프로젝트의 연구 질문(그래프 방법이 이득이 있는가)에 대한 답이 아닙니다. 진리 모델 계수는 임시 기본값이며 v0.2 사전 등록에서 고정합니다.

## 연구 질문

> 같은 패치 예산에서, 그래프 기반 우선순위(도달 가능성, 권한 상승 경로, 노출)는 CVSS 단독, EPSS 단독, CVSS+EPSS+KEV 조합보다 **합성 진리 그래프에서** 중요 자산으로 가는 공격 경로를 더 많이 끊는가? 그 이득은 경로 위 취약점 비율, 인벤토리 누락, 방어자 규칙과 실제 공격 가능성의 불일치에 따라 어떻게 달라지는가?

관측이 완전하면 그래프 방법이 이기는 것은 구성상 당연합니다. 그래서 이 프로젝트는 "이기는가"보다 **"어떤 조건까지 이득이 남는가"**를 측정합니다. 세부 질문(RQ1~RQ5)과 사전 등록 가설은 [DESIGN.md §2](DESIGN.md#2-연구-질문-research-questions)에 있습니다.

## 접근 방식

1. **합성 환경 생성**: 시드로 결정되는 생성기가 네트워크, 워크로드, 소프트웨어 구성 요소, 신원, 권한, 중요 자산을 만듭니다. 구성 요소에는 **실제 공개 CVE와 그 CVSS/EPSS/KEV 값**을 붙입니다. 값은 기준 시점 t₀에 실제로 존재했던 데이터 스냅샷에서 읽습니다.
2. **진리와 관측의 분리**: 생성기는 평가용 진리 그래프(G\*)와 방어자가 보는 관측 그래프(Ĝ)를 따로 만듭니다. 우선순위 방법은 Ĝ만 받습니다. 이 규칙은 정적 import 검사 테스트로 강제합니다. v0.1의 Ĝ는 아직 노이즈가 없습니다.
3. **우선순위 비교**: 각 방법이 패치할 CVE 인스턴스 순서를 정합니다.
4. **평가**: 진리 그래프에서 몬테카를로 공격자 시뮬레이션으로 중요 자산 침해 위험이 얼마나 줄었는지 측정합니다.

## 핵심 지표

| 지표 | 의미 | v0.1 |
|---|---|---|
| RR@k | 상위 k개 패치 후 합성 진리 그래프에서 중요 자산 침해 위험이 줄어든 비율 | ✔ |
| AURRC | 예산 1~K 구간의 위험 감소 곡선 아래 면적 | ✔ |
| k₅₀, k₉₀ | 위험을 50%/90% 줄이는 데 필요한 패치 수(K에서 우측 중도절단) | ✔ |
| f_on | 경로 위 취약점 인스턴스 비율 | ✔ (측정) |
| NG@k | 무작위(0)와 오라클(1) 사이의 정규화 이득 | v0.2 |
| Δ_filter / Δ_order | 이득 중 "경로 밖 걸러내기"와 "경로 위 순서 바꾸기"의 몫 | v0.2 |
| PCR@k, WPR@k | 끊긴 경로 쌍 비율, 낭비 패치 비율 | v0.2 |
| ρ\* | 그래프 방법의 우위가 사라지는 인벤토리 누락률 | v0.4 |

정의와 수식은 [DESIGN.md §7](DESIGN.md#7-평가-지표-정의)에 있습니다.

## 저장소 구조

```
src/asset_graph/
  model/       그래프 스키마, ObservedGraph / TrueGraph 분리
  ingest/      KEV·EPSS·CVE JSON 5 리더, 매니페스트·sha256 검증 다운로드
  signals/     as_of 스냅샷 접근자, 관측 신호, 누수 검사
  attack/      CVE 영향 유형 분류표 v0, 규칙 엔진(R1~R8)
  synth/       CVE 풀 층화 추출, 결과 변수, 생성기, 진리 모델 T-A
  sim/         비트셋 몬테카를로 전파
  prioritize/  점수 기반 기준선 (Ĝ만 사용)
  eval/        지표, 실험 실행기, 보고서
  cli.py
rules/ profiles/ experiments/   규칙 메타데이터, 생성기 프로파일, 실험 정의
data/manifest.yaml              실데이터 스냅샷 목록(파일은 커밋하지 않음)
examples/fixture/               합성 fixture (scripts/make_fixture.py로 재생성)
tests/                          누수·정보 흐름·결정론 테스트 포함
```

## 개발

```bash
uv run ruff check .                          # 린트
uv run python scripts/make_fixture.py        # fixture 재생성 (결정론적)
uvx pre-commit install                       # 선택: 계정 ID·키 형식 문자열 차단 훅
```

CI(`.github/workflows/ci.yml`)는 Python 3.12/3.13/3.14에서 잠금 설치, 린트, 비밀 패턴 검사, 테스트, 샘플 2회 실행 해시 비교를 합니다. 비밀값을 쓰는 job은 없습니다.

## 로드맵 요약

| 버전 | 내용 |
|---|---|
| **v0.1 (현재)** | 스키마, 시점 스냅샷 fetch와 누수 검사, 소형 생성기, 점수 기반 기준선, 평가기 |
| v0.2 | 그래프 기반 방법, 오라클, 진리 모델 T-B/T-C, 관측 노이즈, 계산량 실측, 사전 등록 |
| v0.3 | 전체 생성기, RQ1·RQ2 확증 실험 |
| v0.4 | 관측 노이즈(RQ3), CycloneDX·Cartography 입력, 설정 조치 |
| v0.5 | 의도적 취약 랩으로 준-외적 타당성(RQ5) |
| v0.6~0.9 | 확장성(RQ4), 안정화 |
| v1.0 | 벤치마크 동결과 기술 보고서 |

## 윤리와 안전

- 실제 환경에 사용하는 것은 **그 환경의 소유자 또는 명시적 권한을 받은 사람만** 가능합니다.
- 저장소, 예제, 공개 결과에는 **합성 데이터와 본인 소유 랩 데이터만** 사용합니다. 실제 조직의 인벤토리, 계정 ID, 자격 증명을 커밋하지 마세요. `scripts/check_secrets.py`가 계정 ID와 키 형식 문자열을 막습니다.
- 익스플로잇 코드나 실행 가능한 공격 절차를 포함하지 않습니다. 공격 간선은 방어 우선순위를 위한 추상 모델입니다.
- 합성 환경 결과를 특정 조직의 실제 위험 수치로 해석하지 마세요.

## 데이터와 표준 출처

저장소에는 서드파티 데이터가 없습니다. 실데이터는 `fetch`로 내려받습니다. 출처 표기와 재배포 조건은 [NOTICE](NOTICE)에 있습니다.

- **CISA Known Exploited Vulnerabilities Catalog**: CC0 1.0. CISA나 DHS의 보증을 뜻하지 않습니다.
- **EPSS**: FIRST EPSS SIG(first.org/epss) 제공, Empirical Security 생성. FIRST는 사용 시 출처 표기를 요청합니다. 정식 라이선스 문서가 없어서 EPSS 데이터는 재배포하지 않습니다.
- **CVE 레코드**(CVEProject/cvelistV5): CVE Program Terms of Use를 따릅니다. CVE 파생 데이터를 재배포할 때는 ToU의 "CVE Usage" 라이선스 문구와 다음 표시를 함께 제공합니다: "Copyright © 1999-YYYY, The MITRE Corporation. CVE is a trademark and the CVE logo is a registered trademark of The MITRE Corporation."
- **CWE**: CWE Terms of Use를 따릅니다. 재배포 시 MITRE 저작권 표시와 ToU 라이선스 문구를 함께 넣습니다.
- **CVSS**: FIRST CVSS 명세를 따릅니다. 각 CVE에서 t₀ 스냅샷에 있는 최신 버전(v4.0 > v3.1 > v3.0 > v2.0)의 Base 점수를 씁니다. CVSS가 없는 CVE는 점수 순서의 맨 뒤에 둡니다.
- **MITRE ATT&CK®**: 공격 간선 규칙의 기법 ID 주석에만 사용합니다. ATT&CK 데이터를 재배포하는 경우 다음 표시를 포함합니다: "© 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation."

개념 참고: MulVAL(Ou 외, USENIX Security 2005), BloodHound, Cartography. GPL/AGPL 도구의 코드는 사용하지 않습니다. 여기에는 MulVAL(GPL-3.0), PMapper(AGPL-3.0), awspx(GPL-3.0), BloodHound Legacy(GPL-3.0)가 포함됩니다. 라이선스 확인 현황은 [DESIGN.md §16](DESIGN.md#16-사실-확인-로그)에 있습니다.

## 라이선스

[MIT](LICENSE) © 2026 CH015(소유자의 공개 GitHub 핸들 `ch015`). 외부 데이터와 표준은 각자의 라이선스를 따릅니다.
