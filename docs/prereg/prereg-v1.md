# 사전 등록 v1 — 초안 (미서명, 미등록)

> **상태: 초안.** 이 문서는 사전 등록이 아니다. 저장소 소유자가 내용을 검토하고, 결정 대기 항목(`CHANGES.md` C1~C10)을 정하고, 서명 태그 `prereg-v1`을 만든 뒤에만 사전 등록이 된다(DESIGN.md §2.4). 그 전에는 `experiments/confirm-mid*.yaml`을 실행할 수 없다(실행기가 거부한다).

작성: 2026-11-30, 코드 v0.2.0. 설계 근거: DESIGN.md §2.1~§2.4, §7, §9.

## 1. 확증 가설

| ID | 가설 | 실행 파일 | 판정 |
|---|---|---|---|
| H1 | 기준 조건, k = 10에서 `G-greedy` 대 `B-combo`. dᵢ = RR@10(G-greedy)ᵢ − RR@10(B-combo)ᵢ. H₀: dᵢ − 0.10의 위치 ≤ 0. 단측 Wilcoxon 부호 순위 검정, HL 추정치와 단측 95% 하한 LB | `experiments/confirm-mid.yaml` | §3 |
| H3 | 기준 조건에서 요인 설계(§9.4, `G-factor-abc` 8셀, AURRC)의 reach 주효과가 세 주효과 중 가장 크고, reach × privesc 상호작용이 양수 | `experiments/confirm-mid.yaml` | §3 |
| H4 | η = 0.1, ρ_spur = ρ_stale = 0, ρ_miss ∈ {0, 0.1, …, 0.9}에서 ρ\*(§7.5)가 존재하고 0 < ρ\* ≤ 0.9 | `experiments/confirm-mid-sweep.yaml` | §3 |

다중 비교: 확증 계열은 {H1, H3, H4}. H3·H4는 CI로 판정하므로 p값 순서가 없다. H1의 p에 계열 크기 3의 Bonferroni 보정을 적용한다(Holm보다 보수적). 이 해석은 결정 대기 항목 C7이다.

## 2. 기준 조건

| 항목 | 값 |
|---|---|
| 프로파일 | `profiles/mid-enterprise.yaml` |
| 진리 모델 | T-A, β₀ = −2.0, β_type = {remote_code_exec 1.0, auth_rce 0.5, auth_bypass 0.5, client_exec 0.0, local_privesc 0.5, cred_disclosure 0.0}, β_y = 2.0, β_kev = 2.0, β_av = 0.5, τ = 1.0, τ_other = 0.5 |
| 관측 노이즈 | ρ_miss = 0.2, ρ_spur = 0, ρ_stale = 0(미구현), η_hidden = η_false = 0.1 |
| 규칙 | `rules/attack-rules-v0.yaml`, 변형 `rules/variants/variants-v0.yaml`, 영향 유형 `impact-v0.1` |
| f_on | 생성기 기본값(제어 없음) |
| 데이터 | `data/manifest.yaml`: t₀ = 2025-04-01, Δ = 180일(단일 t₀, 결정 대기 C2) |
| 방법 설정 | 조정 없음(결정 대기 C1): τ_e = EPSS 백분위 0.9, κ = 1.0. `G-greedy` M_sel = 512, K_g = 20 |
| 평가 | K = 50, M_eval = 2,000, RR@k 공통 난수 |
| N과 시드 | 평가 시드 0~199(N = 200). 보정 1000~1049, 예비 2000~2029와 겹치지 않음 |

## 3. 판정 규칙 (DESIGN.md §2.2 그대로)

| 가설 | 지지 | 부분 지지 | 지지 안 됨 |
|---|---|---|---|
| H1 | 보정 p < 0.05 **그리고** LB > 0.10 | LB > 0이지만 LB ≤ 0.10, 또는 보정 후 비유의 | LB ≤ 0 |
| H3 | 두 조건 모두 충족 | 하나만 충족 | 둘 다 불충족 |
| H4 | ρ\* CI ⊂ (0, 0.9] | 점추정만 (0, 0.9] 안 | 교차 없음(ρ\* > 0.9) 또는 ρ = 0에서 이미 열세 |

판정은 코드로 고정되어 있다: `src/asset_graph/eval/stats.py`의 `decide_h1`, `h3_test`, `h4_test`. 부분 지지와 지지 안 됨도 그대로 공개한다.

## 4. 지표 수식

DESIGN.md §7.1(R), §7.2(RR@k, AURRC), §7.5(D(ρ), ρ\*), §9.4(요인 효과)의 정의를 쓴다. 구현은 `src/asset_graph/eval/metrics.py`, `stats.py`다.

## 5. 고정 대상 파일의 해시 (초안 작성 시점, 태그 때 다시 계산)

| 파일 | sha256 |
|---|---|
| `rules/attack-rules-v0.yaml` | `d772944fc947845f64fe5b85a886dece7190912e6179e4723d7af8fef860c77b` |
| `rules/variants/variants-v0.yaml` | `e92b45bca921f56dc0df7fc0d9daf536c1a03fac43232fee3f833457f7479459` |
| `profiles/mid-enterprise.yaml` | `0d333abe29bd782911fe66aa56fff7d437b46fd6c110138235c66242def4a727` |
| `experiments/confirm-mid.yaml` | `45c06c2a4fc85427cce66abb7a15cb00da5a69dda2420ea0666e4e0841c2d260` |
| `experiments/confirm-mid-sweep.yaml` | `3182e918749742ddcc638d1416edb45d43d69cb5530410b83875a0453b97edd2` |
| `data/manifest.yaml` | `f1eea4ddf6f6fa7569591cc823c4f0753bfc40844613d47b9dcb1ac99611edce` |
| `src/asset_graph/attack/impact.py` | `c2edf1bcf9b1edb81e9c627a3bb1d36701bba49f3e1c4074438f731d2348be1f` |

같은 목록이 기계가 읽는 형식으로 `docs/prereg/prereg-v1.sha256`에 있다. 확증 실행 전에 실행기가 이 파일의 해시를 현재 파일과 대조한다(구현 검토 v0.2 m-02). 태그를 만들 때는 `shasum -a 256 <파일들> > docs/prereg/prereg-v1.sha256`으로 다시 만들고 이 표를 같이 고친 뒤, 태그가 가리키는 커밋 해시를 함께 적는다.

## 6. 검정력 (예비 실험)

`experiments/pilot-mid.yaml`: 기준 조건, 예비 시드 2000~2029(N = 30), 코드 커밋 `d871e4b`, `results_sha256` `af5b3708…`. 구현 검토 v0.2 수정 후 커밋 `52aeab7`에서 다시 돌린 결과(`080b9985…`)도 아래 H1 수치가 같다. H1은 `G-greedy`와 `B-combo`만 쓰고, 수정은 요인 설계(`G-factor-*`, `G-privesc`)의 정의만 바꿨기 때문이다. 평가 시드 0~199의 확증 셀은 실행하지 않았다.

| 항목 | 값 |
|---|---|
| dᵢ = RR@10(G-greedy) − RR@10(B-combo) | 평균 0.0344, 중앙값 0.0124, 표준편차 0.0460 |
| HL 추정치 | 0.0245 |
| 단측 95% 하한 LB | 0.0122 |
| dᵢ − 0.10의 단측 Wilcoxon p | 1.0 |
| 80% 검정력 N (여유 0.10) | **없음**: 예비 HL이 여유 0.10보다 작아 N을 늘려도 "지지" 판정을 기대할 수 없다 |
| 참고: 같은 근사로 여유 0 / 0.01 / 0.02일 때 N | 23 / 66 / 676 |

**해석과 결정 대기 (C10)**: 예비 효과(HL 0.025)가 설계의 여유 0.10의 약 4분의 1이다. N = 200으로 H1을 확증해도 §2.2 규칙으로는 LB가 0보다 크면 "부분 지지", 아니면 "지지 안 됨"이 예상되며 "지지"는 기대하기 어렵다. 이 셀에서는 경로를 아는 모든 방법의 RR@10이 작다(O-greedy 0.225, B-combo 0.005). 피싱 사용자와 유출 키처럼 취약점 없이 목표에 닿는 진입점이 위험의 큰 몫을 차지하기 때문이다. 여유 0.10은 결과를 보기 전에 정한 값이다. 예비 결과를 보고 여유를 낮추는 것은 연구자 자유도이므로, 바꾼다면 그 사실과 이유를 `CHANGES.md`에 남겨야 한다. 이 초안은 여유를 바꾸지 않았다.

## 7. 등록 절차 (소유자가 할 일)

1. `CHANGES.md`의 C1~C10을 정하고, 그 결정을 이 문서에 반영한다.
2. 필요하면 N을 늘린다(§6).
3. §5의 해시를 다시 계산한다.
4. 서명 태그를 만든다: `git tag -s prereg-v1 -m "pre-registration v1"`(소유자의 서명 키). 실행기는 `git verify-tag prereg-v1`이 통과해야 확증 실행을 시작하므로, 서명 검증 설정(GPG 공개 키 또는 SSH `gpg.ssh.allowedSignersFile`)이 실행 기기에 있어야 한다. 원하면 OSF에도 올린다(자유 형식 템플릿 여부는 미확인 ⚠️, DESIGN.md §2.4).
5. 그 뒤에만 `uv run asset-graph run experiments/confirm-mid.yaml`과 `uv run asset-graph sweep experiments/confirm-mid-sweep.yaml`을 실행한다. 결과 보고서에 태그 커밋을 넣는다(실행 매니페스트의 `prereg`).
