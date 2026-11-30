# 영향 유형 라벨링 안내 (미완: 라벨 없음)

DESIGN.md §6.3(검토 m-12). CVE 영향 유형 분류표 `impact-v0.1`(`src/asset_graph/attack/impact.py`)의 오분류율을 재기 위한 **사람 작업**이다. 코드는 표본과 양식을 만들고 점수를 계산할 뿐, 라벨을 만들지 않는다. **v0.2 시점에 라벨링은 하지 않았다.** 그래서 분류표의 오분류율은 미측정이다.

## 절차

1. **라벨러**: 규칙 작성자가 아닌 2인. 서로 상의하지 않고 독립적으로 라벨을 단다. 2인을 구하지 못하면 1인 결과와 그 한계를 함께 보고한다.
2. **표본 만들기** (실데이터 fetch 후):
   ```bash
   uv run asset-graph label-sample --experiment experiments/e1-small.yaml --per-type 50 --out runs/labeling
   ```
   유형 8개 × 최대 50건을 t₀ 신호에서 층화 추출한다(`labeling` 난수 스트림, `--seed` 기본 0). 결과:
   - `labeling-form.csv`: 라벨러에게 주는 양식. CVE ID, 공개 레코드 링크, t₀ CVSS 벡터, CWE, 빈 `label` 열. **규칙이 정한 유형은 들어 있지 않다.**
   - `labeling-key.csv`: 규칙 유형 정답표. 두 라벨러가 양식을 다 채울 때까지 보여 주지 않는다.
   - 이 파일들은 CVE 파생 데이터이므로 커밋하지 않는다(`runs/`는 `.gitignore` 대상). 공유할 때는 NOTICE의 CVE ToU 표시를 붙인다.
3. **라벨 달기**: 각 라벨러가 `labeling-form.csv`를 복사해 `label` 열에 아래 8개 값 중 하나를 쓴다. 판단 근거는 `note`에 짧게 남긴다. CVE 레코드(링크)의 설명과 참조를 읽어도 되지만, **이 저장소의 분류 코드와 정답표는 보지 않는다.**
4. **점수 계산**:
   ```bash
   uv run asset-graph label-score --key runs/labeling/labeling-key.csv --rater-a a.csv --rater-b b.csv
   ```
   라벨러 간 Cohen's κ, 라벨러별·유형별 규칙 일치율과 Wilson 95% 구간, 혼동행렬을 JSON으로 낸다.
   - **무엇을 추정하나 (검토 m-08)**: 표본은 규칙 유형마다 같은 수(최대 50)를 뽑는다. 그래서 유형별 일치율은 "규칙이 t라고 한 것 중 라벨러도 t라고 한 비율", 곧 유형 t에 대한 규칙의 **정밀도(precision)**다. 재현율(실제 t 중 규칙이 t라고 한 비율)은 이 표본으로 바로 낼 수 없다. 전체 오분류율은 유형 t의 모집단 비율 πₜ(`labeling-key.csv`의 `rule_type_population` / 합)로 가중한 Σₜ πₜ(1 − 정밀도ₜ)이며, `label-score`가 라벨러별 `weighted_error_rater_a`·`_b`로 낸다.
5. **보고**: κ, 유형별 일치율과 구간, 혼동행렬, 라벨러 수, 표본 시드, 분류표 버전을 DESIGN.md §16과 결과 보고서에 남긴다. 결과에 따라 분류표를 고치면 버전을 올리고(`impact-v0.2`), 이전 버전 결과를 보존한다.

## 유형 정의 (라벨러용)

공격자가 그 취약점 하나로 **무엇을 얻는가**를 기준으로 고른다. 여러 개가 맞으면 위에 있는 것을 고른다.

| 값 | 뜻 |
|---|---|
| `remote_code_exec` | 인증 없이 네트워크로 대상에서 코드를 실행한다 |
| `auth_rce` | 저권한 계정이 있어야 네트워크로 코드를 실행한다 |
| `auth_bypass` | 네트워크로 인증·인가를 우회한다 |
| `local_privesc` | 대상에서 이미 코드를 실행 중인 공격자가 사용자 상호작용 없이 더 높은 권한을 얻는다 |
| `client_exec` | 사용자(또는 서비스)가 공격자가 만든 파일·내용을 열거나 처리할 때 코드가 실행된다 |
| `cred_disclosure` | 자격 증명이나 비밀값이 드러난다 |
| `dos_only` | 서비스 거부만 가능하다 |
| `other` | 위 어느 것도 아니다(정보 노출 일반, 물리·인접망 접근 필요, 고권한 필요 등) |

## 상태

| 항목 | 상태 |
|---|---|
| 표본·양식·점수 도구 | ✔ 구현(`src/asset_graph/labeling.py`, `tests/test_labeling.py`) |
| 라벨러 2인 확보 | · 미완 |
| 라벨링, κ, 오분류율 | · 미완 (사람 작업) |
