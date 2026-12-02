# asset-graph 설계 문서 (DESIGN.md)

- 상태: **v1.3 (독립 검토 반영 + v0.1·v0.2·v0.3 구현 반영)**. 구현 범위와 미구현 항목은 §15의 v0.1·v0.2·v0.3 "구현 상태"에 있다. v0.3에서 실사용 모드(triage, §18)를 추가했다. 이 문서의 나머지 절은 v0.3 이후를 포함한 전체 설계다. 구현된 것처럼 읽히지 않도록, 구현과 다른 곳은 그 자리에 "v0.1 구현"·"v0.2 구현" 메모를 붙였다.
- 작성일: 2026-11-29 (v0 작성, 같은 날 v1 개정, 같은 날 보강과 v0.1 구현). v0.2 구현 반영 2026-11-30, v0.3 구현 반영 2026-12-02
- 라이선스: MIT (본 저장소의 코드와 문서. 외부 데이터와 표준은 각자의 라이선스를 따른다. §4 참조)

> **사실 확인 표기 규칙**
> - ✅ **확인**: 1차 출처(저장소 LICENSE 파일, GitHub API 메타데이터, 원본 데이터 파일, 공식 문서 원문)를 작성일 기준으로 직접 확인함. 확인 방법은 §16 "사실 확인 로그"에 기록.
> - ⚠️ **미확인**: 일반 지식, 2차 출처 또는 추정에 기반함. 구현 전에 확인해야 함.
> - ⚖️ **법적 해석 필요**: 사실은 확인했지만 적용 방식이 법적 해석에 달려 있음. 이 문서는 법률 자문이 아님.
> - 📐 **추정치**: 설계 단계의 계산 추정. 구현 후 실측으로 대체한다.

## 목차

0. 한 줄 요약 · 1. 배경과 동기 · 2. 연구 질문과 가설 · 3. 범위와 비범위 · 4. 데이터셋, 표준과 라이선스 · 5. 관련 연구 · 6. 정답과 평가 데이터 구성 · 7. 평가 지표 · 8. 그래프 모델과 공격 간선 · 9. 실험 설계와 기준선 · 10. 아키텍처와 디렉터리 · 11. 언어와 의존성 · 12. 재현성 · 13. 윤리와 안전 · 14. 위험, 한계, 타당성 위협 · 15. 로드맵 · 16. 사실 확인 로그 · 17. 열린 질문 · 18. 실사용 모드(triage, v0.3)

---

## 0. 한 줄 요약

자산(호스트·컨테이너·함수·스토리지), 신원(사용자·역할·서비스 계정·자격 증명), 권한(정책·허용 동작), 취약점(CVE 인스턴스)을 **하나의 공격 그래프**로 모델링한다. 그리고 이 그래프에서 계산한 우선순위(도달 가능성·권한 상승 경로·노출)가 **CVSS 단독, 또는 CVSS+EPSS+KEV 조합보다 같은 패치 예산에서 합성 진리 그래프의 공격 경로를 더 많이 끊는지**, 그 이득이 **환경 구조와 인벤토리 불완전성에 따라 어떻게 달라지는지** 재현 가능하게 측정하는 연구 라이브러리다.

## 1. 배경과 동기

- 취약점 우선순위는 흔히 CVE 단위 점수(CVSS 심각도, EPSS 악용 확률, CISA KEV 등재 여부)로 매긴다. 이 점수들은 **"이 CVE가 일반적으로 얼마나 위험한가"**를 말하지만, **"우리 환경에서 이 인스턴스가 중요 자산으로 가는 경로 위에 있는가"**는 말하지 않는다.
- 같은 CVE라도 인터넷에 노출된 호스트에서 관리자 역할을 가진 인스턴스 프로파일과 함께 실행되면 치명적이고, 격리된 서브넷의 권한 없는 배치 작업에서는 거의 무의미하다. 그래프 기반 접근(공격 그래프, BloodHound류의 신원 경로 분석, Cartography류의 자산 그래프)은 이 맥락을 다룬다.
- "그래프 기반 우선순위가 점수 기반보다 경로 차단 효과가 얼마나 큰가"를 공개 데이터와 고정된 실험 조건으로 비교한 재현 가능한 기준이 있는지 예비 검색(2026-11-29)을 했다. 가까운 선행 연구 2편을 찾았다(§5 항목 8, 9). 다수 환경에 걸쳐 같은 예산으로 그래프 방법과 CVSS·EPSS·KEV를 비교하고 CI를 낸 연구는 이 검색에서 찾지 못했다. 다만 검색은 체계적 조사가 아니다 ⚠️. 신규성 주장은 §5 체계적 조사(v0.2) 후에만 한다.
- **설계상 주의**: 관측이 완전하고 규칙이 정확하다면, 경로 밖 인스턴스를 거르는 것만으로 그래프 방법이 이기는 것은 정의상 당연하다(§6.1, §14). 따라서 이 연구가 측정하려는 것은 "그래프가 이기는가"가 아니라 **"경로 위 인스턴스 비율, 인벤토리 누락, 규칙 불일치가 어느 수준일 때까지 이득이 남는가"**다.

## 2. 연구 질문 (Research Questions)

| ID | 질문 | 핵심 지표(§7) |
|---|---|---|
| **RQ1 효과** | 같은 패치 예산 k에서, 그래프 기반 우선순위는 CVSS 단독, EPSS 단독, CVSS+EPSS+KEV 조합보다 합성 진리 그래프에서 중요 자산 침해 위험을 더 많이 줄이는가? 그 이득은 경로 위 인스턴스 비율 f_on에 따라 어떻게 변하는가? | RR@k, AURRC, k₅₀/k₉₀, NG@k, Δ_filter/Δ_order |
| **RQ2 구성 요소 기여** | 그래프 신호 중 무엇이 효과를 만드는가: 도달 가능성, 권한 상승 경로, 외부 노출, 그리고 그 상호작용? | 2³ 요인 설계의 주효과·상호작용(§9.4) |
| **RQ3 관측·모델 불완전성** | 방어자 그래프의 간선 누락·허위 간선·노후화, 그리고 방어자 규칙과 실제 규칙의 불일치에서 이득은 어디까지 유지되는가? | AURRC(ρ), 손익분기 ρ\*(§7.5) |
| **RQ4 확장성** | 그래프 크기(노드 10³~10⁶)에 따라 계산 시간과 메모리는 어떻게 증가하는가? 근사 방법(§9.6)은 정확도를 얼마나 잃는가? | 실행 시간, 최대 메모리, 근사 대비 RR 손실 |
| **RQ5a 규칙 커버리지** (v0.5+) | 동결된 공격 간선 규칙이, 동결 이후 처음 보는 의도적 취약 랩 시나리오의 문서화된 공격 경로를 표현하는가? | PathRecall(평가 세트) |
| **RQ5b 랩에서의 우선순위** (v0.5+) | 랩 환경의 관측 그래프에서도 방법 간 순위(RQ1 결론의 방향)가 유지되는가? | 랩 문서 경로 기준 PCR@k |

RQ5a·b는 의도적 취약 환경을 쓰므로 **준-외적(semi-external) 타당성**으로 부른다. 실제 조직 환경에 대한 외적 타당성은 이 프로젝트 범위에서 주장하지 않는다.

### 2.1 확증 가설 (사전 등록 대상, §2.3 절차로 고정)

공통 정의: 환경 i에서 방법 A와 B의 쌍대 차이 dᵢ = RR@k(A)ᵢ − RR@k(B)ᵢ. **기준 조건(reference condition)**은 `mid-enterprise` 프로파일, 진리 모델 `T-A`, ρ_miss = 0.2, η_hidden = η_false = 0.1, ρ_spur = ρ_stale = 0, 그리고 f_on은 생성기 기본값이다. 이 수준들은 실증 근거가 있는 "현실 값"이 아니라 **사전에 정한 참조 값**이며, 결론은 §9.5의 스윕과 함께 보고한다.

- **H1 (RQ1, 주 검정 1개)**: 기준 조건, k = 10에서 `G-greedy` 대 `B-combo`. 귀무가설 H₀: dᵢ − 0.10의 위치 모수 ≤ 0. 단측 Wilcoxon 부호 순위 검정(dᵢ − 0.10에 적용)을 하고, Hodges–Lehmann(HL) 추정치와 단측 95% 하한 LB를 보고한다.
- **H3 (RQ2)**: 기준 조건에서 §9.4 요인 설계의 도달 가능성(reach) 주효과가 세 주효과 중 가장 크고, reach × privesc 상호작용이 양수다. 검정: 각 효과의 환경 단위 부트스트랩 95% CI. 판정은 "reach 주효과 − 다른 주효과의 CI 하한 > 0" 그리고 "상호작용 CI 하한 > 0".
- **H4 (RQ3)**: η = 0.1, ρ_spur = ρ_stale = 0, ρ_miss ∈ {0, 0.1, …, 0.9}에서 ρ\*(§7.5)가 존재하고(교차 발생) 0 < ρ\* ≤ 0.9다. 판정: ρ\*의 부트스트랩 95% CI가 (0, 0.9] 안에 있다.
- **다중 비교**: 확증 계열은 {H1, H3, H4} 3개이고 Holm–Bonferroni로 보정한다(H3는 두 조건을 모두 만족해야 하므로 하나의 판정으로 센다). 그 밖의 모든 셀(프로파일 3 × 진리 모델 3 × k 3 × 스윕)은 **탐색적**이며 효과 크기와 CI만 보고한다. 탐색 계열 안에서는 보정된 p값을 참고로만 붙인다.

### 2.2 판정 규칙표 (사전 고정)

| 가설 | 지지 | 부분 지지 | 지지 안 됨 |
|---|---|---|---|
| H1 | Holm 보정 p < 0.05 **그리고** LB > 0.10 | LB > 0이지만 LB ≤ 0.10, 또는 보정 후 비유의 | LB ≤ 0 |
| H3 | 두 조건 모두 충족 | 하나만 충족 | 둘 다 불충족 |
| H4 | ρ\* CI ⊂ (0, 0.9] | 점추정만 (0, 0.9] 안 | 교차 없음(ρ\* > 0.9) 또는 ρ = 0에서 이미 열세 |

"부분 지지"와 "지지 안 됨"도 그대로 공개한다(H0 공개 원칙). 이 프로젝트의 목적은 그래프 방법을 홍보하는 것이 아니라 측정하는 것이다.

### 2.3 생성기 건전성 점검 (가설 아님)

- **S1 (구 H2)**: `B-combo` > `B-cvss`. 진리 모델 T-A는 관측 신호(KEV(t₀), AV)를 직접 포함하므로 T-A에서의 S1은 구성상 거의 참이다. 따라서 **관측 신호를 포함하지 않는 T-C**(§6.4)에서 보고하고, 이 값은 "EPSS·KEV가 미래 KEV 등재를 얼마나 예측하는가"를 뜻한다.
- S1이 실패해도 **진리 모델을 바꾸지 않는다**. 진리 모델이나 β를 바꿔야 한다면 (1) 변경 사유를 `docs/prereg/CHANGES.md`에 기록하고, (2) 생성기 버전을 올리고, (3) 이전 버전 결과를 보존·병기한다.

### 2.4 사전 등록 절차

- 확증 실험 **전에** `docs/prereg/` 아래에 가설, 판정 규칙, 기준 조건, 지표 수식, N, β, 시드 범위, 규칙 집합 해시를 기록한다. 이것을 서명된 git 태그(`prereg-v1`)로 고정하고, 가능하면 OSF에도 등록한다. COS는 OSF 사전 등록을 공개 서비스로 운영한다 ✅(cos.io/initiatives/prereg). 자유 형식(open-ended) 템플릿과 무료 여부는 2차 출처로만 확인했다 ⚠️. v0.2 사전 등록 직전에 osf.io/registries에서 확인한다. 주 수단은 서명 태그이므로 OSF를 쓸 수 없어도 절차는 그대로다. 예비 실험(§7.7, 시드 2000~2029)은 검정력과 N을 정하는 단계이므로 사전 등록 **전에** 돌린다(검토 m-03에 따라 "예비 실험 전에"에서 고침).
- 모든 보고서에는 사전 등록 태그의 커밋 해시를 넣는다. 이후 변경은 `CHANGES.md`에 기록하고 "사전 등록 후 변경"으로 표시한다.
- **v0.2 구현 메모**: 사전 등록 **초안**은 `docs/prereg/prereg-v1.md`, 변경 기록은 `docs/prereg/CHANGES.md`에 있다. 서명 태그 `prereg-v1`은 만들지 않았다. 서명은 저장소 소유자의 키로 소유자가 해야 하고, 초안의 기준 조건·β·N을 소유자가 검토해야 하기 때문이다. OSF 등록도 하지 않았다. 확증 실행 파일 `experiments/confirm-mid.yaml`(H1·H3)과 `confirm-mid-sweep.yaml`(H4)은 정의만 했고 돌리지 않았다. 실행기는 `stats.label: confirmatory`인 실험을 다음 중 하나라도 어기면 거부한다(구현 검토 v0.2 m-02, `tests/test_review_v02.py`): `prereg-v1` 태그가 HEAD의 조상이다, `git verify-tag`가 서명을 받아들인다(서명 없는 태그는 실패), `docs/prereg/prereg-v1.sha256`에 적힌 파일의 sha256이 그대로다. 예비 실험(시드 2000~2029)은 사전 등록 전에 허용된 실행이므로 돌렸다(§15 v0.2).

## 3. 범위와 비범위

### 3.1 범위 (In scope)

- 제공자 중립적 **자산-신원-권한-취약점 그래프 스키마**(§8.1)와 AWS 유사 IAM 의미론 프로파일 1개.
- 그래프에서 **공격 간선을 도출하는 규칙**(취약점 악용, 역할 위임, 자격 증명 탈취, 권한 상승 원시 동작). 규칙은 데이터(YAML)로 두고 MITRE ATT&CK 기법 ID를 주석으로 붙인다.
- **합성 클라우드 환경 생성기**: 시드로 결정되는 파라메트릭 생성기. 숨겨진 진리(G\*, R\*)와 방어자 관측(Ĝ, R̂)을 분리해서 출력한다.
- 실제 공개 CVE 레코드와 그 CVSS/EPSS/KEV 값을 **t₀ 시점 스냅샷**으로 합성 소프트웨어 구성 요소에 붙인다(환경은 합성, 점수는 실데이터).
- 우선순위 방법: 기준선(점수 기반)과 그래프 기반 방법(§9).
- 평가기: 몬테카를로 공격자 시뮬레이션, 지표 계산, 통계 검정, 보고서.
- 입력 형식: 자체 JSON 그래프, CycloneDX SBOM(구성 요소와 취약점), CISA KEV JSON, EPSS CSV, CVE JSON 5.x. Cartography 그래프 가져오기는 v0.4 선택 기능.

### 3.2 비범위 (Out of scope)

- **실제 조직 환경 스캐닝과 실데이터 분석**. 연구 결과는 합성 데이터와 본인이 소유한 랩 계정 데이터로만 낸다(§13). v0.3 변경: 사용자가 **자기 환경**의 스캔·인벤토리를 넣어 패치 순서를 얻는 triage 모드(§18)를 추가했다. 도구가 사용자 데이터를 읽을 뿐이며, 저장소·예제·공개 결과에는 여전히 실제 조직 데이터를 넣지 않는다.
- 익스플로잇 코드, 페이로드, 실제 공격 자동화 도구. 공격 간선은 "가능성"을 표현하는 추상 모델이며 실행 가능한 절차가 아니다.
- 실시간 탐지, SIEM 연동, 운영용 CSPM 제품 기능.
- Active Directory 공격 경로(BloodHound의 주 영역)의 완전한 재구현. 개념만 참고한다.
- 취약점 스캐너 구현. CVE 인스턴스는 입력(SBOM/스캐너 결과)으로 받는다.
- CVSS/EPSS 점수 자체의 정확도 평가.
- **NVD API 보강**. 과거 시점 값을 재현할 수 없어서 시간 누수 경로가 되므로 쓰지 않는다(§6.3).

### 3.3 클린룸 원칙

- 공개 표준, 공개 도구의 공개 문서, 공개 데이터셋, 공개 논문, 일반 지식만 사용한다.
- 비공개 자료, 특정 조직의 내부 자료, 업무상 취득한 환경 정보는 열람·참조·인용하지 않는다.
- GPL/AGPL 도구(MulVAL, BloodHound Legacy, PMapper, awspx 등)는 **개념과 공개 문서·논문만** 참고하고 코드를 복사하거나 포팅하지 않는다(§4.4).
- 권한 상승 원시 동작 목록은 AWS 공식 IAM 문서의 동작 의미와 공개 연구의 개념 수준 설명에서 독자적으로 작성한다. 제3자 목록을 그대로 옮기지 않는다.
- **정답 노출 기록**: 규칙 작성자가 열람한 랩 시나리오 문서(CloudGoat, iam-vulnerable 등)를 `docs/exposure-log.md`에 날짜와 함께 기록한다. 이 기록이 RQ5a의 개발/평가 세트 분리 근거가 된다(§6.5).

## 4. 데이터셋, 표준과 라이선스

### 4.1 취약점 신호 데이터 (실데이터, 공개)

| 소스 | 용도 | 라이선스/이용 조건 | 상태 |
|---|---|---|---|
| CISA KEV (`cisagov/kev-data`) | KEV(t₀) 등재 여부(t₀ 시점 **git 커밋**), 결과 변수 yᵥ(커밋 간 차이) | **CC0 1.0**(LICENSE 원문). CISA 로고·DHS 인장 사용 불가, 보증 아님 명시 | ✅ |
| KEV JSON 필드 | `cveID, vendorProject, product, vulnerabilityName, dateAdded, shortDescription, requiredAction, dueDate, knownRansomwareCampaignUse, forensicTriage, notes, cwes` | — | ✅ (2026-11-27판, 1,808건) |
| KEV 항목 삭제 | 카탈로그는 항목을 삭제하기도 한다. 2025-06-01 직전 커밋 `d6971759`(catalogVersion 2025.05.22, 1,352건)에 있던 CVE-2025-4664가 현재판에 없다 | — | ✅ |
| KEV git 이력 시작 | `cisagov/kev-data` 첫 커밋 2025-01-27. 그 이전 t₀는 이 저장소로 재구성할 수 없다 | — | ✅ |
| FIRST EPSS | CVE별 30일 내 악용 확률과 백분위 | FAQ: "Attribution is requested when EPSS data is used in publications or products". 구체적 귀속 문구와 정식 라이선스 문서는 없다. 사이트 하단 "Copyright © 2015—2026 by Forum of Incident Response and Security Teams, Inc. All Rights Reserved." | ✅ 귀속 요청·저작권 표시 / ⚖️ 재배포 조건 |
| EPSS 생성·배포 주체 | "Scores are generated by Empirical Security and published freely to the community." 일일 파일 `https://epss.empiricalsecurity.com/epss_scores-current.csv.gz`(리다이렉트, `curl -L`) | — | ✅ (first.org/epss/data) |
| EPSS 모델 버전 | v1 2021-04-14~, v2 2022-02-04~, v3 2023-03-07~, v4(v2025.03.14) 2025-03-17~, **v5(v2026.06.15) 2026-06-15~** | — | ✅ (first.org/epss/data) |
| EPSS API 과거 조회 | `https://api.first.org/data/v1/epss?cve=…&date=YYYY-MM-DD`. 문서: "date … Date in the format YYYY-MM-DD (since April 14, 2021), shows the historic values". 실제 호출(CVE-2021-44228, 2022-03-01)로 확인했다. 주 경로는 일자 파일이고 API는 교차 검증용이다 | — | ✅ (api.first.org/epss 문서 + 호출) |
| EPSS 과거 데이터 | `github.com/empiricalsec/epss_scores`, 2021-04-14부터, 필드 `cve, epss, percentile`. **2022-02-04 이후 파일만** 첫 줄에 `#` 모델 버전 주석이 있다(v1 파일은 주석 없음). 이 저장소 README의 버전 목록은 v4까지만 있다 | 저장소 라이선스 없음(API `license: null`) | ✅ 존재·필드·주석 규칙 / ⚖️ 재배포 조건 |
| CVE 레코드 (`CVEProject/cvelistV5`) | t₀ 시점 CVE JSON 5.x 레코드(CNA 컨테이너, CVE Program 컨테이너, CISA-ADP "Vulnrichment" 컨테이너의 CVSS·CWE) | CVE Program Terms of Use: MITRE가 영구·무상·취소 불가 저작권 라이선스로 복제·2차 저작물 작성·배포를 허락. 사본에 **MITRE 저작권 표시와 이 라이선스를 재현**해야 함 | ✅ (cve-website 저장소의 ToU 원문) |
| cvelistV5 일일 스냅샷 | 릴리스 자산 `YYYY-MM-DD_all_CVEs_at_midnight.zip`. 예: 태그 `cve_2025-06-01_0000Z`에 `2025-05-31_all_CVEs_at_midnight.zip.zip`(실제 파일명에 `.zip`이 두 번 붙음)이 있다. 바깥 zip 안에 `cves.zip` 하나가 들어 있는 이중 구조다 | — | ✅ |
| cvelistV5 과거 릴리스 가용성 | 이 설계가 쓰는 날짜의 `cve_YYYY-MM-DD_0000Z` 태그 11개(2024-06-01, 2025-01-27, 2025-03-17, 반복 t₀ 4개, 그 t₀+180 4개 중 3개, 2026-06-29)를 직접 조회해 모두 존재함을 확인했다. 자산 크기는 0.30~0.54 GB다. 보존 정책 문서는 찾지 못했다. 릴리스 목록 API는 최근 10,000개만 돌려주므로, 날짜별 태그를 직접 조회해야 한다 | — | ✅ 필요한 날짜 존재 / ⚖️ 장래 보존은 보장 없음 → 매니페스트에 sha256을 기록하고, 사라지면 커밋 SHA로 재구성 |
| cvelistV5 날짜 정규화 | README: 2026-02-16~02-28 "Date Normalization" 동안 많은 레코드가 수정되었다. 그 구간 이후 스냅샷의 `dateUpdated`는 실제 내용 변경과 무관하게 바뀌었을 수 있다 | — | ✅ (README) |
| CISA-ADP 소급 | README: CISA-ADP 컨테이너는 6월 4일(2024년으로 보임) 시작, 2024년 2월까지 소급 적용 | — | ✅ 문구 / ⚠️ 연도 표기는 문맥 추론 |

**정책**:
- 원본 데이터는 기본적으로 저장소에 커밋하지 않는다. `data/manifest.yaml`에 각 소스의 **t₀ 스냅샷과 t₀+Δ 스냅샷을 따로** 기록한다: KEV 커밋 SHA와 `catalogVersion`, cvelistV5 릴리스 태그(또는 커밋 SHA), EPSS 파일 날짜·모델 버전·sha256. `asset-graph fetch`가 내려받아 sha256을 검증한다.
- KEV(CC0)는 재현용 고정 스냅샷을 저장소에 포함해도 된다(§17-2에서 결정).
- CVE 파생 데이터(CVE ID, 벡터, CWE)를 재배포할 때는 §4.4의 MITRE 표시를 넣는다.

### 4.2 표준과 분류 체계

| 표준 | 사용 방식 | 버전/라이선스 | 상태 |
|---|---|---|---|
| CVSS v4.0 (FIRST) | 기준선 점수, 벡터에서 AV/PR/UI를 읽어 공격 간선 유형 추론 | 현재 버전 4.0. 명세 문서 버전 1.2. Version History 원문: "2023-11-01 v1.0 Initial Publication", "2023-11-09 v1.1 Correct impact metric order …", "2024-06-18 v1.2 Corrected None metric in Section 2.2.3 Table 7" | ✅ (명세 페이지 HTML 원문) |
| CVSS v4.0 명명 규칙 | CVSS-B, CVSS-BT, CVSS-BE, CVSS-BTE를 보고서에서 구분 표기 | — | ✅ (명세 Nomenclature 표) |
| CVSS v4.0 Exploit Maturity(E) | 값 X/A/P/U. 명세 Table 12: X는 "the default value and is equivalent to Attacked (A) for the purposes of the calculation of the score by assuming the worst case" | — | ✅ |
| CVSS v3.1 | 많은 CVE가 v3.1 벡터만 가짐 → 기준선은 "t₀ 시점에 가용한 최신 버전 Base" 규칙 사용 | t₀ = 2025-04-01 스냅샷(2025-03-31 자정판), PUBLISHED 272,405건 중 CNA·ADP 컨테이너 기준 최신 버전: v4.0 5,404(2.0%), v3.1 78,095(28.7%), v3.0 13,583(5.0%), v2.0만 4, **CVSS 없음 175,319(64.4%)** | ✅ (직접 집계) |
| CycloneDX | SBOM 입력(구성 요소, purl, 취약점·VEX) | 최신 스키마 1.7(`bom-1.7.schema.json`), 최신 릴리스 태그 1.7.2(2026-09-17). 명세 저장소 Apache-2.0 | ✅ |
| ECMA-424 | CycloneDX의 Ecma 표준판. 2판(2025-12)은 "defines the CycloneDX v1.7". 1판(2024-06) PDF §1 Scope: "This standard defines the CycloneDX v1.6 Bill of materials specification." | — | ✅ (Ecma 페이지, 1판 PDF 원문) |
| MITRE ATT&CK | 공격 간선 규칙에 기법 ID 주석, 보고서의 기법 분포 | STIX 데이터 최신 v20.1(2026-11-05). 비독점·무료 라이선스, 사본에 MITRE 저작권 표시와 라이선스 재현 필수 | ✅ |
| ATT&CK 기법 ID (§8.3) | 간선 규칙 주석 | v20.1 STIX에서 13개 ID 모두 유효(폐기·대체 아님) | ✅ |
| CWE | CVE 영향 유형 분류 보조 | 현재 "CWE List Version 5.0"(cwe.mitre.org/data). ToU: MITRE가 비독점·무상 라이선스를 주고, 사본에 "MITRE's copyright designation and this license"를 재현해야 함 | ✅ |
| CISA SSVC | 추가 기준선 후보 | CISA 페이지: CISA SSVC Guide(PDF)와 결정점(Exploitation, Technical impact, Automatable, Mission prevalence, Public well-being impact). SEI 백서는 Version 2.0. `CERTCC/SSVC` 저장소 최신 릴리스 2026.10.0, 문서는 **CC BY-NC 4.0**(디렉터리별 라이선스 상이) | ✅ / ⚖️ 비상업 조건 → 문서·코드를 복사하지 않고 결정점 개념만 참조해 독자 구현 |

### 4.3 관련 공개 도구 (참조만, 코드 재사용 여부는 라이선스에 따름)

| 도구 | 개념 | 라이선스 | 최근 활동 | 상태 |
|---|---|---|---|---|
| Cartography (`cartography-cncf/cartography`, 구 `lyft/cartography`에서 리다이렉트) | 클라우드 자산·관계를 Neo4j 그래프로 수집 | Apache-2.0, 최신 0.145.0(2026-11-19). CNCF 프로젝트 페이지: "accepted to CNCF on August 23, 2024 at the Sandbox maturity level" | 활발 | ✅ |
| BloodHound CE (`SpecterOps/BloodHound`) | 신원·권한 관계의 공격 경로 그래프 | Apache-2.0, 최신 v9.10.1(2026-11-19) | 활발 | ✅ |
| BloodHound Legacy / SharpHound | 동일 개념의 구 버전과 수집기 | GPL-3.0 / GPL-3.0 | Legacy 마지막 푸시 2026-03-02 | ✅ |
| MulVAL (`risksense/mulval` 미러) | Datalog 기반 AND/OR 공격 그래프 | **GPL-3.0 이상**(LICENSE 원문: "Copyright (c) 2012, Argus Cybersecurity Lab, Kansas State University", GPL v3 or later) | 미러 마지막 푸시 2023-01. 원 배포처(KSU Argus Lab) 라이선스 페이지 보관본(Wayback 2021-06-24)도 "Copyright (C) 2012, Argus Cybersecurity Lab, Kansas State University", GPL v3 or later. 원 페이지는 현재 이동되어 열리지 않음 | ✅ 미러 + 원 배포처 보관본 |
| PMapper (`nccgroup/PMapper`) | AWS IAM 주체 간 권한 상승 그래프 | **AGPL-3.0** | 2024-08 이후 없음 | ✅ |
| awspx (현 `ReversecLabs/awspx`) | AWS 리소스·IAM 공격 경로 시각화 | **GPL-3.0** | 2022-10 이후 없음 | ✅ |
| Cloudsplaining (`salesforce/cloudsplaining`) | IAM 정책 과다 권한 평가 | BSD-3-Clause | 활발 | ✅ |
| CloudMapper (`duo-labs/cloudmapper`) | AWS 네트워크 노출 분석 | BSD-3-Clause | 2024-07 이후 없음 | ✅ |
| Prowler (`prowler-cloud/prowler`) | 클라우드 보안 점검 | Apache-2.0 | 활발 | ✅ |
| CloudGoat (`RhinoSecurityLabs/cloudgoat`) | 의도적 취약 AWS 시나리오 (RQ5) | BSD-3-Clause | 활발 | ✅ |
| iam-vulnerable (`BishopFox/iam-vulnerable`) | IAM 권한 상승 경로 랩 (RQ5) | MIT | 2026-03 | ✅ |
| Stratus Red Team (`DataDog/stratus-red-team`) | 클라우드 공격 기법 에뮬레이션 (참고만) | Apache-2.0 | 활발 | ✅ |
| FIRST cvss-v4-calculator | CVSS v4.0 계산 참조 구현 | BSD-2-Clause | 2024-08 | ✅ |

### 4.4 라이선스 준수 정책

- **MIT 저장소와 양립 가능한 의존성만 필수 의존성으로 둔다**: MIT, BSD, Apache-2.0, PSF. LGPL은 선택 의존성으로만 허용하고 import만 한다 ⚖️.
- **GPL/AGPL 코드는 사용하지 않는다**: MulVAL(GPL-3.0+), PMapper(AGPL-3.0), awspx(GPL-3.0), BloodHound Legacy(GPL-3.0), SharpHound(GPL-3.0), python-igraph(GPL-2.0). 설계 개념은 논문과 공개 문서 수준에서만 참고하고 출처를 §5에 밝힌다.
- **ATT&CK 데이터를 재배포하면** "© 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation."와 라이선스 문구를 함께 넣는다 ✅. 기본은 재배포하지 않고 fetch한다.
- **CVE 파생 데이터를 재배포하면** CVE Program ToU에 따라 MITRE 저작권 표시와 ToU의 "CVE Usage" 라이선스 문구 사본을 `data/NOTICE-CVE.md`에 넣는다 ✅(ToU 원문). 저작권 표시 문구는 cve.org 하단 표기를 그대로 쓴다: "Copyright © 1999-YYYY, The MITRE Corporation. CVE is a trademark and the CVE logo is a registered trademark of The MITRE Corporation." ✅(`CVEProject/cve-website`의 `FooterModule.vue` 원문, YYYY는 사이트에서 현재 연도). CWE 파생 데이터도 같은 방식으로 CWE ToU 문구를 넣는다.
- **EPSS**는 재배포하지 않고 fetch만 한다. 정식 라이선스가 없고 FIRST 사이트에 "All Rights Reserved" 표시가 있기 때문이다 ⚖️. 보고서와 README에 보수적 귀속 표기 "EPSS scores: FIRST EPSS SIG (first.org/epss), generated by Empirical Security, retrieved YYYY-MM-DD"를 쓴다. FIRST가 권장 문구를 공개하면 그것으로 바꾼다.
- **KEV**는 CC0이지만 CISA/DHS 보증으로 오해될 표현과 로고를 쓰지 않는다 ✅.
- 저작권자 표기는 `CH015`로 통일한다. 소유자가 "CH015는 소유자의 공개 GitHub 핸들(ch015)"이라고 확인했다. 커밋 메타데이터에는 이메일을 넣지 않는다.

## 5. 관련 연구와 선행 작업

> 아래 목록은 출발점이다. 서지 정보는 ✅ 표시 항목만 확인했다. 체계적 문헌 조사(검색식, 포함·제외 기준)는 v0.1 과제다.

1. **공격 그래프**: Ou, Govindavajhala, Appel, "MulVAL: A Logic-based Network Security Analyzer", 14th USENIX Security Symposium, 2005 ✅. Datalog(Horn 절)로 취약점·설정·권한 모델을 표현하는 AND/OR 공격 그래프. 본 프로젝트의 공격 간선 규칙 모델(§8.3)이 이 개념을 따른다(코드는 GPL이라 사용하지 않음).
2. O. Sheyner, J. Haines, S. Jha, R. Lippmann, J. M. Wing, "Automated Generation and Analysis of Attack Graphs", Proceedings 2002 IEEE Symposium on Security and Privacy, doi:10.1109/SECPRI.2002.1004377 ✅(Crossref).
3. **확률적 공격 그래프와 위험 지표**(베이지안 공격 그래프, 공격 그래프 기반 보안 지표) ⚠️ 구체 문헌 미선정.
4. **EPSS** ✅(Crossref): J. Jacobs, S. Romanosky, B. Edwards, I. Adjerid, M. Roytman, "Exploit Prediction Scoring System (EPSS)", Digital Threats: Research and Practice, 2021, doi:10.1145/3436242. J. Jacobs 외, "Improving vulnerability remediation through better exploit prediction", Journal of Cybersecurity, 2020, doi:10.1093/cybsec/tyaa015. J. Jacobs 외, "Enhancing Vulnerability Prioritization: Data-Driven Exploit Predictions with Community-Driven Insights", IEEE EuroS&PW 2023, doi:10.1109/EuroSPW59978.2023.00027. S1(§2.3)의 배경.
5. **신원 그래프**: BloodHound의 경로 기반 권한 분석 개념(공개 문서), PMapper/awspx의 AWS IAM 권한 상승 그래프 개념(공개 README 수준).
6. **최소 절단, 영향 최대화, 방어 자원 배분**: 공격 그래프에서 최소 비용으로 목표를 분리하는 문제, 확률적 전파에서 노드 제거의 효과(영향 최대화·면역화 문헌), 표본 평균 근사(SAA) ⚠️ 문헌 미선정. 본 연구의 오라클·`G-mincut`·`G-greedy` 설계의 배경.
7. **취약점 우선순위 실증 연구**: CVSS 단독 우선순위의 한계, KEV 기반 패치 정책의 효과 ⚠️ 미조사.
8. **IaC 공격 그래프 기반 우선순위**: Tiță, Corățu, Cujbă, Țăpuș, "Topology-Aware Vulnerability Prioritization on Automated Attack Graphs from Infrastructure-as-Code", Future Internet, 2026, doi:10.3390/fi18060283. 서지 ✅(Crossref). 검색 요약에 따르면 같은 패치 예산(10)에서 그래프 인식 순위와 EPSS 단독 순위를 비교한다. 원문을 읽지 않아 내용은 ⚠️다. v0.2 조사에서 원문으로 확인한다.
9. **고정 예산 CVSS 대 EPSS 시점 비교**: G. Martinuz, P. Ceravolo, "Ties at the Top: A Point-in-Time Comparison of CVSS and EPSS at a Fixed Budget", arXiv:2611.24983, 2026-11-17. 서지 ✅(arXiv 메타데이터). 제목상 시점 스냅샷과 고정 예산, 동점 처리 문제를 다룬다. 본 설계의 §6.3, §9.2 동점 규칙과 직접 관련이 있다. 내용은 ⚠️(원문 미열람)다.

**조사 과제 (v0.1)**: "그래프 기반 취약점 우선순위 vs 점수 기반"을 같은 예산에서 비교한 선행 실험이 있는지 확인한다. 있으면 실험 설계와 차별점을 이 절에 기록한다. 없다는 것을 확인하기 전에는 신규성을 주장하지 않는다.

## 6. 정답(Ground Truth)과 평가 데이터 구성

### 6.1 진리와 관측의 분리, 그리고 그 한계

합성 환경 하나는 다음을 만든다.

- **진리 그래프 G\***: 진리 규칙 집합 **R\***로 도출한 모든 공격 간선과 각 간선의 실제 성공 확률 p\*ₑ. 평가 전용이며 우선순위 방법에는 보이지 않는다.
- **관측 그래프 Ĝ**: 방어자가 인벤토리 도구로 보는 구조 그래프(간선 누락 ρ_miss, 허위 간선 ρ_spur, 노후화 ρ_stale, §6.6)에 **방어자 규칙 집합 R̂**를 적용해 도출한다. 공격 간선 확률은 알 수 없고, CVSS/EPSS/KEV 같은 t₀ 관측 신호만 주어진다.
- **규칙 불일치**: R\* = (R̂ ∖ R_false) ∪ R_hidden. R_hidden은 방어자가 모르는 공격 규칙이다(예: 방어자 원시 동작 목록에 없는 권한 상승, 모델링하지 않은 횡적 이동 경로). R_false는 방어자는 가능하다고 믿지만 실제로는 막힌 규칙이다(예: 모델링하지 않은 조직 단위 가드레일이나 권한 경계로 차단됨). 비율 η_hidden은 R_hidden에서 나온 진리 공격 간선의 비율, η_false는 R_false에서 나온 관측 공격 간선의 비율이다. 규칙 변형 목록은 `rules/variants/`에 둔다.

**알려진 구성적 효과 (검토 B-01)**: ρ = 0이고 η = 0이면 Ĝ의 구조와 규칙이 G\*와 같다. 이때 위험 R은 진입점→목표 도달만 세므로, 경로 밖 인스턴스를 패치한 효과는 정확히 0이다. 그러면 `G-reach`가 `B-combo`를 이기는 폭은 경로 위 인스턴스 비율 f_on(§7.4)이 거의 결정하고, 실증 정보는 담기지 않는다. 그래서 다음과 같이 다룬다.

1. ρ = η = 0 조건은 **"완전 관측 상한(upper reference)"**으로만 보고하고, 확증 가설의 검정 조건으로 쓰지 않는다(§2.1 기준 조건 참조).
2. f_on을 **명시적 독립 변수**로 스윕한다(§9.5). 결론은 "f_on = x, ρ_miss = y, η = z에서 이득이 d(CI)"라는 조건부 형태로만 쓴다.
3. 이득을 **Δ_filter**(경로 밖 인스턴스를 걸러서 생긴 몫)와 **Δ_order**(경로 위 인스턴스의 순서를 바꿔서 생긴 몫)로 분해해 보고한다(§7.2).
4. 남는 순환성, 즉 R̂와 R\*가 같은 규칙 문법과 대부분의 규칙을 공유한다는 점은 §14에 한계로 둔다.

### 6.2 합성 환경 생성기

시드 s와 프로파일 θ로 결정되는 생성기 `synth(θ, s) → (G*, Ĝ, meta)`.

| 단계 | 내용 | 주요 파라미터 θ |
|---|---|---|
| 1. 조직 구조 | 계정(테넌트) 수, 계정별 VPC/서브넷, 환경 등급(prod/staging/dev) | `n_accounts`, `subnets_per_vpc` |
| 2. 네트워크 | 서브넷 간 허용 규칙, 보안 그룹, 인터넷 노출 엔드포인트 | `p_internet_facing`, `p_sg_overpermissive` |
| 3. 워크로드 | 호스트/컨테이너/함수, 각 워크로드의 실행 신원 | `workloads_per_subnet`, `p_workload_identity` |
| 4. 소프트웨어 | 구성 요소 카탈로그(purl 형식의 합성 이름)에서 스택 샘플링 | `stack_size`, 카탈로그 |
| 5. 취약점 | §6.3의 CVE 풀에서 구성 요소별 CVE 인스턴스 할당 | `vulns_per_component` 분포, 층화 가중치 |
| 6. 신원 | 사용자, 그룹, 역할, 신뢰 관계, 장기 자격 증명 | `n_users`, `p_cross_account_trust` |
| 7. 권한 | 정책 템플릿 할당, 권한 상승 원시 동작 포함 확률 | `p_overprivileged`, `p_privesc_primitive` |
| 8. 비밀 노출 | 워크로드에 저장된 자격 증명 | `p_secret_on_host` |
| 9. 중요 자산 | 목표 집합 T와 가치 w_t | `n_targets`, 가치 분포 |
| 10. 진입점 | 진입 집합 S(인터넷, 피싱된 사용자, 유출 키)와 가중치 π_s | 공격자 프로파일 |
| 11. 이전 시점 | 노후화용 "이전 에폭" 상태(구성 요소 버전, 정책 부착, SG 규칙) | 에폭 간 변경률 |
| 12. 관측 변환 | G\* → Ĝ 노이즈와 규칙 불일치 적용(§6.6) | `ρ_miss`, `ρ_spur`, `ρ_stale`, `η_hidden`, `η_false` |
| 13. f_on 제어 | 목표 f_on에 맞도록 경로 위 인스턴스 비율을 조정(구성 요소 배치 재샘플링, 허용 오차 ±0.02) | `f_on_target` |

- 프로파일은 3종이다: `small-startup`, `mid-enterprise`, `multi-account-large`. 파라미터 값의 현실성을 주장하지 않으며, 민감도 분석(E5) 대상으로 공개한다.
- **v0.2 구현 메모**: 세 프로파일을 모두 구현했다(`profiles/`). `small-startup`은 v0.1 단일 계정 생성기(`synth/world.py`의 `generate`, 난수 사용 순서 그대로)를 쓰고, 나머지 둘은 다계정 생성기(`generate_multi`)를 쓴다. 다계정 생성기는 서브넷 틀을 계정마다 복제하고, 계정 간 app→app 흐름(`p_cross_account_flow`), 계정 간 역할 신뢰(`p_cross_account_trust`), 계정별 관리자 역할과 데이터 저장소, 유출 키 여러 개를 만든다. 12단계(관측 변환)는 구현했다(§6.6 메모). 11단계(이전 에폭, ρ_stale)와 13단계(f_on 제어)는 구현하지 않았다. f_on은 측정만 하고, Ĝ 기준 f̂_on과 V_crit·V̂_crit 겹침 수를 `meta`에 함께 기록한다.
- **규모 목표** 📐: `small-startup` 노드 ~10³·VulnInstance ~200, `mid-enterprise` 노드 ~10⁴·VulnInstance ~2,000, `multi-account-large` 노드 ~10⁵·VulnInstance ~20,000. 10⁶은 RQ4 확장성 실험에만 쓴다.
  - v0.2 실측 ✅(실데이터 t₀ = 2025-04-01 풀, 기준 노이즈, 환경 시드 2000 한 개): VulnInstance 193 / 1,966 / 19,277, 공격 그래프 사실 노드 63 / 390 / 3,488, 간선(action) 168 / 1,624 / 29,274. VulnInstance 수는 목표와 맞는다. 그래프 노드 수는 사실 노드만 세면 목표보다 한 자릿수 작다(구성 요소·정책 노드는 공격 그래프에 사실 노드로 들어가지 않는다).
- 생성기 출력에는 생성 파라미터, 시드, 데이터 스냅샷 ID, 실현된 f_on이 들어간 `meta.json`이 붙는다.

### 6.3 CVE 풀, 시점 스냅샷, 결과 변수 (누수 방지)

**시점 스냅샷 원칙 (검토 B-02)**: 방어자 관측 신호는 **t₀에 실제로 존재했던 데이터 파일**에서만 읽는다. 현재 데이터로 과거를 재구성(예: 현재 KEV에서 `dateAdded ≤ t₀`로 거르기)하지 않는다. 삭제나 정정 같은 사후 변경이 섞이기 때문이다.

| 신호 | t₀ 스냅샷 출처 | 금지 |
|---|---|---|
| KEV(t₀) | `cisagov/kev-data`에서 t₀ 이전 마지막 커밋의 JSON | 현재판 + `dateAdded` 필터 |
| CVSS, CWE, 공개일 | cvelistV5의 t₀ 날짜 `*_all_CVEs_at_midnight.zip` 릴리스 자산(또는 t₀ 이전 마지막 커밋). CNA, CVE Program, CISA-ADP 컨테이너 중 **t₀ 스냅샷에 있는 것만** 쓰고 출처 컨테이너를 기록 | 현재 커밋, NVD API |
| EPSS(t₀) | `epss_scores`에서 **score_date ≤ t₀ 00:00Z인 마지막 파일**. 실제로는 t₀−1일 파일이다. t₀ 날짜 파일은 t₀ 당일 12:55Z에 채점되어 t₀보다 늦다 ✅(`epss_scores-2025-04-01.csv.gz` 첫 줄 `score_date:2025-04-01T12:55:00Z` 직접 확인) | t₀ 날짜 파일, API의 현재 값 |

- **결과 변수**: yᵥ = 1 iff (v ∉ KEV(t₀)) ∧ (v ∈ KEV(t₀+Δ))이다. KEV(t₀+Δ)는 t₀+Δ 이전 마지막 커밋의 카탈로그다. Δ 기본값은 180일이고 90일은 민감도 조건이다.
- **삭제 처리** (v0.1 구현: (a)는 구현. (b)는 두 스냅샷만으로는 개수를 셀 수 없어 KEV 중간 커밋 조회가 필요하므로 v0.2로 미룸. (b)의 yᵥ = 0은 정의상 자동으로 성립한다): (a) v ∈ KEV(t₀)였다가 t₀+Δ 전에 삭제된 경우, 관측 신호 KEV(t₀) = 1은 그대로 둔다(방어자가 실제로 본 값). 진리 모델에서는 "알려진 악용" 성분을 0으로 둔다. 이런 항목 수를 보고하고, 풀에서 뺀 민감도 조건도 함께 낸다. (b) t₀ 이후 추가되었다가 t₀+Δ 전에 삭제된 경우는 yᵥ = 0으로 두고 개수를 보고한다.
- **풀 자격**: v의 CVE 공개일(t₀ 스냅샷의 `datePublished`)이 t₀ 이전이어야 한다. t₀ 이후 공개된 CVE는 t₀에 관측할 수 없으므로 풀에 넣지 않는다. 그래서 t₀ 이후 KEV에 새로 오른 CVE 중 일부는 yᵥ 양성이 될 수 없다.
- **실현 가능한 t₀ 범위**: KEV git 이력은 2025-01-27부터 있고, EPSS v4 구간은 2025-03-17에 시작한다. t₀+Δ ≤ 데이터 동결일(2026-11-29 기준)이어야 한다. 따라서 Δ = 180이면 **t₀ ∈ [2025-03-17, 2026-06-02]이고 전부 EPSS v4 구간**이다. v5(2026-06-15~)는 Δ = 90일 때만 t₀ ∈ [2026-06-15, 2026-08-31]로 가능하다. 결과 구간은 EPSS 버전 경계를 넘어도 된다. yᵥ는 KEV로 정의되고, 관측 신호는 t₀ 시점 하나의 모델 버전으로 고정되기 때문이다.
- **반복 t₀**: 주 실험은 t₀ ∈ {2025-04-01, 2025-07-01, 2025-10-01, 2026-01-01}(Δ = 180) 4개를 쓴다. 환경 시드를 4개 t₀에 균등 배정하고, t₀를 층으로 하는 분석을 함께 보고한다.
- **기저율** ✅(현재 KEV `dateAdded`로 계산, 삭제 미반영): 180일 구간의 신규 등재는 t₀ = 2025-06-01 → 113건, 2025-09-01 → 123건, 2025-12-01 → 143건이다. 그중 CVE 연도가 t₀ 연도−2 이하인 오래된 CVE가 각각 31건, 28건, 29건(약 20~27%)이다.
- **풀 크기와 양성 비율** ✅(직접 집계, t₀ = 2025-04-01, cvelistV5 `2025-03-31_all_CVEs_at_midnight` 스냅샷): t₀ 이전 공개(PUBLISHED) CVE는 272,405건이다. [t₀, 2025-09-28) 구간(178일)에 새로 공개된 CVE는 23,131건이다(`2025-09-27` 스냅샷). 같은 구간 KEV 신규 등재 105건 중 **t₀에 관측 가능한 CVE는 38건**이다. 자연 기저율은 38 / 272,405 ≈ 1.4 × 10⁻⁴다. 나머지 67건은 t₀ 이후 공개되어 풀 자격이 없다. 이 숫자가 층화 추출의 근거다.
- **CVSS 결측** ✅(같은 스냅샷): 풀의 64.4%(175,319건)는 CNA·ADP 컨테이너에 CVSS가 없다. NVD를 쓰지 않으므로(§3.2) 이 결측은 메우지 않는다. 위 38건의 양성 중 18건도 CVSS v3.0 이상이 없다. 그래서 "CVSS 있는 CVE만 풀에 넣기"는 양성의 절반을 버린다. **규칙**: 풀에서 빼지 않는다. 점수 기반 기준선은 결측을 §9.2의 정해진 값으로 다룬다. 결측 비율을 환경마다 보고하고, "CVSS 보유 CVE만" 풀을 민감도 조건으로 함께 낸다.
- **층화 추출 (검토 M-03)**: 균등 추출로는 환경당 양성 인스턴스가 거의 0이 되어 T-A와 T-B를 구분할 수 없다. 그래서 풀을 층으로 나눈다: L1 = KEV(t₀) 등재, L2 = yᵥ = 1, L3 = 나머지. L3는 다시 CVSS 심각도 구간 × CVE 연도(t₀ 기준 0–1년, 2–5년, 그 이상)로 나눈다. 층별 추출 가중치를 고정해서 **환경당 L1 인스턴스 비율 목표 3%, L2 목표 2%**로 맞춘다 📐. 포함 확률은 `meta.json`에 기록한다. (v0.1 구현: 정확한 포함 확률은 계산하지 않는다. 추출이 비복원이고 고갈된 그룹의 확률을 다시 정규화하기 때문이다. 대신 층별 **1회 추출 확률**을 `results.json`의 `pool.per_draw_prob`에, 환경별 실현 층 개수(`cves_by_stratum`)와 근사 포함 확률 1 − (1 − p)ⁿ(`approx_inclusion_prob`, n = 그 환경의 추출 횟수)을 `meta`에 기록한다. 근사값이 모의 추출 빈도와 15% 안에서 맞는지 테스트한다. 검토 m-07)
  - 해석: 이 비율은 실제 조직의 분포를 추정한 값이 아니라 **실험 설계상의 선택**이다. RR은 "그 환경 안에서"의 위험 감소이므로 방법 비교는 유효하다. 다만 효과 크기의 절대값은 층 비율에 의존한다. 그래서 (a) 환경당 L1·L2 인스턴스 수 분포를 보고하고, (b) 균등 추출(자연 기저율) 조건을 민감도로 함께 보고한다.
- **CVE 영향 유형 분류**: CVSS 벡터의 AV, PR, UI와 CWE를 규칙표로 매핑해 `remote_code_exec`, `auth_rce`, `auth_bypass`, `local_privesc`, `client_exec`, `cred_disclosure`, `dos_only`, `other`로 나눈다(v0.1 분류표 `impact-v0.1`, 규칙 대응은 §8.3). 이 분류는 **휴리스틱**이다. 오분류율 측정(검토 m-12)은 이렇게 한다: (1) 분류 규칙을 먼저 동결하고, (2) 유형별 층화 표본 50건(총 300건)을 **규칙 작성자가 아닌 2인**이 독립적으로 라벨링하고, (3) Cohen's κ, 혼동행렬, Wilson 95% CI를 보고한다. 독립 라벨러 2인을 확보하지 못하면 1인 결과와 그 한계를 명시한다.

### 6.4 진리 확률 생성 (숨겨진 모델)

취약점 공격 간선 e(CVE v의 인스턴스)의 성공 확률은 세 변형으로 만든다. 모든 변형에 관측 불가 잡음 ε_e ~ 𝒩(0, τ²)가 들어간다.

| 변형 | 식 | 관측 신호 직접 포함 | 용도 |
|---|---|---|---|
| `T-A` | $p^*_e = \sigma(\beta_0 + \beta_{\text{type}(e)} + \beta_y y_v + \beta_{\text{kev}}\,\text{kev}_v(t_0) + \beta_{\text{av}}\mathbb{1}[\text{AV}=N] + \varepsilon_e)$ | 예(KEV, AV) | 기준 조건 |
| `T-B` | $p^*_e = \sigma(\beta_0 + \beta_{\text{type}(e)} + \varepsilon_e)$ | 아니오 | 점수 신호가 진리와 무관한 최악 조건 |
| `T-C` | $p^*_e = \sigma(\beta_0 + \beta_y y_v + \varepsilon_e)$, τ를 크게 | 아니오(미래 결과만) | S1 건전성 점검, 점수 신호의 예측력만 남은 조건 |

- 취약점과 무관한 간선(역할 위임, 비밀 탈취, 권한 상승 원시 동작)은 유형별 기본 확률 + 잡음.
- β와 τ는 사전 등록(§2.4) 때 고정한다. 결과를 본 뒤 바꾸지 않는다. 바꿔야 하면 §2.3 절차를 따른다.
- 한 변형에서만 성립하는 결론은 "진리 모델 의존적"으로 표기한다.
- **v0.2 구현 메모**: T-A, T-B, T-C를 구현했다(`synth/truth.py`, 실험 파일의 `truth_model`로 고른다). 세 변형은 인스턴스별 같은 표준정규 난수를 쓰고 τ로만 크기를 바꾼다. T-C의 τ는 `tau_c` = 2.0이다("τ를 크게", 설계 값). β와 τ는 v0.1 임시값 그대로이며, 사전 등록 초안(§2.4)이 이 값을 고정 대상으로 적는다.
- **상관 변형** `T-A-corr`(v0.3, 검토 m-16): 같은 CVE의 인스턴스들은 공유 잠재변수 u_v ~ 𝒩(0, τ_u²)를 갖고, 시행마다 공유 성분을 함께 샘플링한다. RQ1·RQ2 결과를 공개할 때 독립 변형과 상관 변형을 함께 보고한다.

### 6.5 준-외적 정답: 의도적 취약 랩 (RQ5, v0.5+)

- CloudGoat(BSD-3) 시나리오와 iam-vulnerable(MIT) 경로를 **본인 소유의 격리된 랩 계정**에 배포하고, 인벤토리를 수집해 Ĝ를 만든다.
- **지식 누수 통제 (검토 M-05)**:
  1. 규칙 집합(R̂, 원시 동작 프로파일)을 **동결**하고 해시를 기록한다(태그 `rules-freeze-1`).
  2. `docs/exposure-log.md`에 동결 전에 규칙 작성자가 문서를 열람한 시나리오를 남긴다. 이것이 **개발 세트**다. 동결 이후에만 처음 연 시나리오가 **평가 세트**다. 가장 깨끗한 평가 세트는 동결일 이후에 공개된 새 시나리오다.
  3. 규칙 작성자는 이 분야의 일반 지식으로 일부 시나리오를 이미 알고 있을 수 있다. 그래서 개발 세트 결과는 낙관적 상한으로만 보고한다.
- **RQ5a**: 평가 세트에서 PathRecall(§7.6)을 낸다.
- **RQ5b**: 랩 Ĝ에서 각 방법이 상위 k를 고르고, 문서화된 경로 집합을 정답 경로로 PCR@k(§7.3)를 계산해 방법 간 순위가 RQ1과 같은 방향인지 본다. 랩 수가 적으므로 통계 검정은 하지 않고 기술 통계만 보고한다.
- 랩 운영 규칙은 §13을 따른다. 수집 데이터의 계정 ID 등 식별자는 가명화한다.

### 6.6 관측 노이즈 정의 (검토 M-07)

| 기호 | 대상 | 정의 |
|---|---|---|
| ρ_miss | 구조 간선 | 구조 간선(§8.2) 각각을 확률 ρ_miss로 Ĝ에서 제거한다. `CONTAINS`는 제외한다 |
| ρ_spur | 구조 간선 | 같은 유형의 존재하지 않는 간선을 (진리 구조 간선 수 × ρ_spur)개 무작위로 추가한다 |
| ρ_stale | 노드 상태 | VulnInstance 존재 여부, 정책 부착, SG 규칙 각각을 확률 ρ_stale로 "이전 에폭" 상태로 바꾼다. 이미 패치된 취약점이 남아 보이거나, 새 취약점이 안 보이는 경우가 생긴다 |
| η_hidden, η_false | 규칙 | §6.1 |

**v0.2 구현 메모** (`src/asset_graph/synth/observe.py`, `rules/variants/variants-v0.yaml`):
- ρ_miss와 ρ_spur를 적용하는 구조 관계는 7종이다: 인터넷 노출, 워크로드 간 흐름(R8의 근거), 실행 신원(`RUNS_AS`), 저장 자격 증명(`STORES`), 역할 신뢰(assume), 권한 상승 원시 동작 허용, 데이터 저장소 읽기 허용. 허위 관계는 같은 유형의 존재하지 않는 관계에서 균등 추출하고, 실행 신원은 워크로드당 하나를 넘지 않는다.
- **취약점 인벤토리(`HAS_VULN`, `RUNS`)는 흔들지 않는다**. 점수 기준선을 포함한 모든 방법이 같은 인스턴스 목록을 순위화하게 하려는 것이다. 인스턴스가 보이지 않거나 남아 보이는 경우는 ρ_stale(미구현)의 몫으로 둔다.
- 규칙 불일치는 방어자 규칙을 **진리 구조에 적용한 그래프 R̂(W\*)** 위에서 고른다. R_false는 R2·R4·R5·R7·R8 간선 중 round(η_false × R̂(W\*)의 공격 간선 수)개를 G\*에서 지운다. 취약점 간선은 R_false 대상이 아니다. R_hidden은 방어자 규칙이 만들 수 없는 간선 3종(H1 흐름 인벤토리에 없는 같은 서브넷 이동, H2 방어자 목록에 없는 권한 상승 원시 동작, H3 저권한 실행으로 읽히는 저장 자격 증명)의 후보에서 G\* 공격 간선의 η_hidden 비율이 되도록 추가한다. 후보가 모자라면 전부 쓰고 실현값을 낮게 보고한다(`meta.rule_mismatch.eta_hidden_realized`).
- 구조 노이즈는 `noise`, 규칙 불일치는 `rule_mismatch` 스트림에서만 뽑는다. 그래서 G\*와 p\*는 ρ_miss·ρ_spur에 따라 바뀌지 않고, ρ 스윕이 환경 단위로 쌍대가 된다(§7.5). 첫 구현은 R_false를 Ĝ에서 같은 스트림으로 골라 G\*가 ρ에 따라 바뀌었다. 스윕 테스트가 이를 잡았고 고쳤다.
- 네 비율이 모두 0이면 Ĝ는 G\*와 구조가 같다(v0.1 동작). 이때 v0.1의 모든 방법 기록이 바이트 단위로 같음을 확인했다.

## 7. 평가 지표 정의

표기: G\*는 진리 그래프, S_k는 방법이 고른 상위 k개 조치(기본: CVE 인스턴스 패치), G\* ∖ S_k는 해당 조치를 적용한 진리 그래프.

### 7.1 위험 함수 (공통)

공격 그래프는 AND/OR 구조다. 사실 노드(예: "공격자가 워크로드 h에서 역할 r의 권한을 가짐")는 OR, 공격 간선 노드(예: "h의 CVE v 악용")는 전제 조건의 AND다.

한 번의 몬테카를로 시행 m에서 각 공격 간선을 독립적으로(상관 변형에서는 공유 성분과 함께) p\*ₑ 확률로 "작동"으로 샘플링하고, 진입점 s ~ π에서 고정점까지 사실을 전파한다. 목표 t 도달 여부를 Reachₘ(s, t)라 하면

$$R(G) = \sum_{t \in T} w_t \cdot \Pr_{s \sim \pi,\, m}\big[\text{Reach}_m(s, t)\big] \approx \frac{1}{M} \sum_{m=1}^{M} \sum_{t \in T} w_t \, \text{Reach}_m(s_m, t)$$

- **평가 표본과 선택 표본의 분리**: 평가는 시드 스트림 `eval`의 M_eval = 2,000개 세계로 한다. 몬테카를로를 쓰는 방법(`G-greedy`, 오라클)은 별도 스트림 `select`의 M_sel개 세계로 선택한다. 같은 표본으로 고르고 채점하면 오라클과 탐욕법이 표본 잡음에 과적합하기 때문이다.
- **공통 난수(CRN)**: 모든 방법은 같은 `eval` 세계로 채점한다.
- 몬테카를로 표준오차를 함께 보고한다.

### 7.2 주 지표: 위험 감소율과 예산 곡선 (RQ1)

- **위험 감소율**
  $$\text{RR@}k = \frac{R(G^*) - R(G^* \setminus S_k)}{R(G^*)}$$
  R(G\*) ≤ ε_R(몬테카를로 표준오차의 2배)인 환경은 제외하고 제외 수를 보고한다.
- **예산 곡선 아래 면적**
  $$\text{AURRC}_K = \frac{1}{K} \sum_{k=1}^{K} \text{RR@}k,\qquad K = 50$$
- **목표 달성 예산**: $k_\alpha = \min\{k : \text{RR@}k \ge \alpha\}$, α ∈ {0.5, 0.9}. K 안에 도달하지 못하면 "> K"로 우측 중도절단하고 Kaplan–Meier 중앙값으로 요약한다.
- **정규화 이득 (검토 M-08)**: 무작위와 오라클 사이에서의 위치. 환경별 비율을 평균하지 않고 **합의 비율**로 집계한다.
  $$\text{NG@}k = \frac{\sum_{i \in I_k} \big(\text{RR@}k_{\text{method},i} - \text{RR@}k_{\text{random},i}\big)}{\sum_{i \in I_k} \big(\text{RR@}k_{\text{oracle},i} - \text{RR@}k_{\text{random},i}\big)}$$
  - I_k = 분모 항 > ε_NG(= 0.01)인 환경. 제외된 환경 수를 보고한다.
  - 탐욕 오라클은 최적이 아니므로 NG > 1이 나올 수 있다. 잘라내지 않고 그대로 보고하며, 이 경우 "오라클 부최적"의 증거로 기록한다.
  - 오라클 종류를 아래첨자로 표기한다: NG_greedy(모든 환경), NG_exact(§9.3 정확 최적이 가능한 소형 환경만).
  - 환경 단위 부트스트랩으로 CI를 낸다.
  - v0.2 구현: NG_greedy@k는 `summary`의 `NG@k` 열(분모는 `O-greedy`, 무작위는 `B-random`), NG_exact@k(k ≤ 3)는 `results.json`의 `oracle_exact`에 있다. NG의 부트스트랩 CI는 아직 내지 않는다.
- **이득 분해 (검토 B-01)**:
  $$\Delta_{\text{filter}} = \text{AURRC}(\texttt{G-reach}) - \text{AURRC}(\texttt{B-combo}),\qquad \Delta_{\text{order}} = \text{AURRC}(\texttt{G-greedy}) - \text{AURRC}(\texttt{G-reach})$$
  `G-reach`는 `B-combo` 순서를 Ĝ 경로 위 인스턴스로 제한한 것이다. 그래서 Δ_filter는 "경로 밖 인스턴스 제거"의 몫이고, Δ_order는 "경로 위에서 순서를 바꾼" 몫이다. 두 값의 합은 `G-greedy` − `B-combo`와 같다. v0.2 구현: `results.json`의 `stats.decomposition`(HL, BCa 95% CI)에 있다.

### 7.3 경로 기반 보조 지표

- **경로 차단율** (확률 무시. p\*ₑ > 0인 간선은 모두 존재한다고 보는 결정론적 그래프 G\*_det에서)
  $$\text{PCR@}k = \frac{\big|\{(s,t) : s \leadsto t \text{ in } G^*_{\text{det}}\} \setminus \{(s,t) : s \leadsto t \text{ in } G^*_{\text{det}} \setminus S_k\}\big|}{\big|\{(s,t) : s \leadsto t \text{ in } G^*_{\text{det}}\}\big|}$$
  RQ5b에서는 G\*_det 대신 랩 문서의 경로 집합을 쓴다.
- **공격자 노력 증가**: 간선 비용 $c_e = -\ln p^*_e$, 최소 비용 경로 $d(s,t)$.
  $$\Delta\text{Effort@}k = \frac{1}{|P|}\sum_{(s,t)\in P} \big(\min(d_{G^*\setminus S_k}(s,t), C_{\max}) - d_{G^*}(s,t)\big)$$
  P는 처음에 도달 가능한 쌍, C_max는 차단 시 상한(기본 $-\ln 10^{-6}$). AND 노드는 전제 비용의 합으로 계산한다(근사).
- v0.2 구현: PCR@k는 구현했다(k ∈ {5, 10, 20}). 진입점 하나와 목표 하나의 쌍을 센다. `multi-account-large`에서는 계산량 때문에 끌 수 있다(`pcr: false`). ΔEffort@k는 구현하지 않았다.

### 7.4 선택 품질 지표

- **경로 위 집합과 비율**: $V_{\text{crit}}$ = G\*_det에서 어떤 진입점→목표 경로 위에 있는 CVE 인스턴스 집합. $f_{\text{on}} = |V_{\text{crit}}| / |V_{\text{inst}}|$. 모든 환경에서 보고하고 독립 변수로도 쓴다.
- **경로 위 정밀도**: $\text{P@}k = |S_k \cap V_{\text{crit}}|/k$.
- **낭비 패치 비율**: 진리 위험의 한계 감소가 몬테카를로 해상도 이하인 선택의 비율.
  $$\text{WPR@}k = \frac{1}{k}\sum_{i=1}^{k} \mathbb{1}\big[R(G^* \setminus S_{i-1}) - R(G^* \setminus S_i) \le \epsilon_{\text{MC}}\big]$$
  ε_MC는 몬테카를로 표준오차의 2배다.
- v0.2 구현: P@k와 WPR@k를 구현했다. WPR의 ε_MC는 그 환경 R(G\*)의 몬테카를로 표준오차의 2배다. 한 번의 패치가 줄이는 위험은 대개 이보다 작아서, 이 정의로는 오라클도 WPR이 높게 나온다(§15 v0.2 결과). 정의를 바꿀지는 사전 등록 전에 정한다(`docs/prereg/CHANGES.md`).

### 7.5 강건성 지표 (RQ3)

- **노이즈 격자**: ρ_miss ∈ {0, 0.1, 0.2, …, 0.9}. 이때 다른 노이즈는 0이고, η는 기준값 0.1이다. ρ_spur와 ρ_stale은 {0, 0.1, 0.3, 0.5}에서 단독으로 스윕한다(탐색적).
- **환경 평균 차이 곡선**: $D(\rho) = \frac{1}{N}\sum_i \big(\text{AURRC}_{\texttt{G-greedy},i}(\rho) - \text{AURRC}_{\texttt{B-combo},i}(\rho)\big)$. 같은 환경 시드에서 ρ만 바꿔서 계산하므로 노이즈 수준 간에도 쌍대 비교다.
- **손익분기 노이즈**: $\rho^* = \min\{\rho : D(\rho) \le 0\}$. 격자 사이는 선형 보간한다.
  - 교차가 없으면 "ρ\* > 0.9"로 보고한다.
  - D(0) ≤ 0이면 "ρ\* = 0(우위 없음)"으로 보고한다.
  - 여러 번 교차하면 첫 교차점과 교차 횟수를 보고한다.
  - CI: 환경을 복원 추출(B = 2,000)하고 매번 D(ρ)와 ρ\*를 다시 계산한 백분위 95% 구간.
- **순위 안정성 (검토 m-14)**: ρ = 0과 ρ의 상위 K 목록을 **RBO**(rank-biased overlap, p = 0.9, 외삽형)로 비교하고, 상위 K 교집합 비율을 함께 보고한다. Kendall τ는 쓰지 않는다. 두 목록의 항목 집합이 다르기 때문이다.

### 7.6 준-외적 타당성과 확장성 지표

- **경로 재현율** (RQ5a): $\text{PathRecall} = |\{\pi \in \Pi_{\text{doc}} : \pi \text{가 도출 그래프에 존재}\}| / |\Pi_{\text{doc}}|$. Π_doc은 평가 세트 랩 문서의 의도된 경로다. 일치 기준은 이렇다: 문서 경로의 각 단계를 (주체, 획득 권한, 대상 리소스)로 정규화하고, 도출 그래프에 같은 순서의 단계 열이 있으면 일치로 본다. 중간 단계가 더 있어도 된다. 동등 권한은 사전 정의된 동치표로 허용한다. 상세 기준은 랩 문서를 열기 전 v0.5 초에 동결한다.
- **확장성** (RQ4): 노드 수 n ∈ {10³, 10⁴, 10⁵, 10⁶}에서 그래프 구축, 공격 간선 도출, 각 우선순위 방법의 벽시계 시간, CPU 시간, 최대 RSS를 잰다. 근사 방법(§9.6)은 정확 방법 대비 AURRC 손실도 함께 잰다. 하드웨어 명세를 보고서에 기록한다.

### 7.7 통계

- 구성마다 독립 환경 N = 200개(시드 0~199, 4개 t₀에 균등 배정). 예외로 `multi-account-large`는 N = 30(탐색 전용, §9.6)이다. 한 환경 안에서 모든 방법을 비교하므로 **환경 단위 쌍대 비교**를 쓴다.
- 확증 가설의 검정과 판정은 §2.1과 §2.2를 따른다. 탐색 셀: 쌍대 차이의 HL 추정치, BCa 부트스트랩 95% CI(재표본 10,000), Cliff's δ.
- 검정력: v0.2 예비 실험(N = 30, 사전 등록 전 별도 시드 2000~2029)의 분산으로 N = 200이 H1의 기준(LB > 0.10)을 판정하기에 충분한지 확인한다. 부족하면 **사전 등록 전에** N을 늘린다.
- **v0.2 구현 메모** (`src/asset_graph/eval/stats.py`):
  - H1: dᵢ − 0.10에 단측 Wilcoxon(SciPy), HL과 Walsh 평균 순서통계량의 단측 95% 하한(정규 근사 지수). H3·H4는 p값이 아니라 CI로 판정하므로 Holm 순서를 정할 수 없다. 그래서 H1의 p에 계열 크기 3의 Bonferroni 보정(Holm보다 보수적인 상한)을 붙여 판정한다(`p_family_adjusted`).
  - 탐색 셀: HL, HL에 대한 BCa 부트스트랩 95% CI(재표본 10,000, SciPy `bootstrap`), Cliff's δ.
  - H3: 요인 효과별 환경 단위 백분위 부트스트랩 CI(B = 2,000). H4: `asset-graph sweep`, ρ\* 선형 보간, 환경 복원 추출(B = 2,000)의 역 CDF 백분위 구간(교차 없음 = ∞).
  - 검정력: 예비 실험의 HL과 표준편차로 단측 검정(위치 > 0.10)의 80% 검정력 N을 정규 근사로 구하고 Wilcoxon의 점근 상대 효율 3/π로 나눈다(`n_required_power80`). 근사이며 시뮬레이션 검정력은 아니다.

## 8. 그래프 모델과 공격 간선

### 8.1 노드 유형 (스키마 v0)

| 범주 | 노드 유형 | 주요 속성 |
|---|---|---|
| 네트워크 | `Internet`, `Network`(VPC), `Subnet`, `SecurityGroup`, `Endpoint` | CIDR(합성), 노출 여부 |
| 자산 | `Workload`(host/container/function), `DataStore`, `SecretStore` | 환경 등급, 가치 w |
| 소프트웨어 | `Component` | purl, 버전 |
| 취약점 | `VulnInstance` (CVE × Component × Workload) | cve_id, CVSS 벡터·점수·버전·출처 컨테이너, EPSS(t₀), 백분위, KEV(t₀), 영향 유형, 풀 층(L1/L2/L3) |
| 신원 | `User`, `Group`, `Role`, `ServiceIdentity`, `Credential` | 계정, 장기/단기 |
| 권한 | `Policy`, `Permission`(action, resource 패턴, 조건) | 와일드카드 여부 |

### 8.2 구조 간선 (관측 가능한 사실)

`CONTAINS`, `ATTACHED_TO`(SG→Endpoint), `ALLOWS_TRAFFIC(port, proto)`, `RUNS`(Workload→Component), `HAS_VULN`, `RUNS_AS`(Workload→Role/ServiceIdentity), `MEMBER_OF`, `HAS_POLICY`, `GRANTS`(Policy→Permission), `TRUSTS`(Role→Principal), `STORES`(Workload→Credential), `BELONGS_TO`(Credential→Identity).

### 8.3 공격 간선 도출 규칙

규칙은 `rules/*.yaml`에 Datalog 유사 형식으로 둔다(MulVAL의 AND/OR 개념 ✅, 코드 비사용).

| 규칙 | 전제(AND) | 결론 | ATT&CK 주석 (v20.1에서 유효 ✅) |
|---|---|---|---|
| R1 원격 악용 | 공격자 위치가 Workload h에 네트워크 도달 ∧ h의 VulnInstance 영향 ∈ {`remote_code_exec`, `auth_rce`, `auth_bypass`, `client_exec`} (v0.1 구현 메모 참조) | 공격자가 h에서 코드 실행 | T1190 Exploit Public-Facing Application (내부 서비스면 T1210 Exploitation of Remote Services) |
| R2 실행 신원 획득 | h에서 코드 실행 ∧ h `RUNS_AS` r | 공격자가 r의 권한 보유 | T1552.005 Cloud Instance Metadata API |
| R3 저장 자격 증명 | h에서 코드 실행 ∧ h `STORES` c ∧ c `BELONGS_TO` i | 공격자가 i의 권한 보유 | T1552 Unsecured Credentials, T1078.004 Cloud Accounts |
| R4 역할 위임 | i의 권한 ∧ i에 assume 계열 허용 ∧ r `TRUSTS` i | r의 권한 보유 | T1548.005 Temporary Elevated Cloud Access |
| R5 권한 상승 원시 동작 | i의 권한 ∧ i가 정책 수정/역할 전달 계열 동작 허용 | 상위 신원 권한 | T1098.003 Additional Cloud Roles (역할 전달형은 T1548.005) |
| R6 로컬 상승 | h에서 저권한 실행 ∧ 영향=`local_privesc` | h에서 고권한 실행 | T1068 Exploitation for Privilege Escalation |
| R7 데이터 접근 | i의 권한 ∧ i가 DataStore d 읽기 허용 | d 침해(목표) | T1530 Data from Cloud Storage |
| R8 횡적 이동 | h에서 코드 실행 ∧ h→h' 네트워크 허용 | h'에 네트워크 도달 | T1021 Remote Services (클라우드 관리 평면은 T1021.007 Cloud Services) |

- ATT&CK ID는 주석일 뿐 평가 계산에 쓰지 않는다. 위 13개 ID(T1190, T1210, T1552, T1552.005, T1078, T1078.004, T1548.005, T1098, T1098.003, T1068, T1530, T1021, T1021.007)는 `enterprise-attack-20.1.json`에서 폐기·대체되지 않은 기법으로 확인했다 ✅. 규칙과 기법의 대응이 적절한지는 설계 판단이다.
- R5의 구체 목록은 AWS 공식 IAM 동작 문서 기준으로 독자 작성한다(§3.3). 목록은 "예시 프로파일"이며 완전하다고 주장하지 않는다. 이 불완전성 자체가 η_hidden(§6.1)의 근거다.
- **v0.1 구현 메모** (설계와 다른 점):
  - 규칙 논리는 `src/asset_graph/attack/rules.py`에 Python으로 구현했다. `rules/attack-rules-v0.yaml`에는 규칙 ID, 설명, ATT&CK 주석, 비취약점 간선의 기본 확률만 둔다. Datalog 유사 YAML 규칙 해석기는 규칙 변형(`rules/variants/`, η)이 필요한 v0.2에 만든다.
  - 사실 노드는 `entry`, `net`(네트워크 도달), `exec_low`·`exec_high`(저·고권한 실행), `priv`(신원 권한), `data`(목표)다. R1은 `exec_low`를, R6은 `exec_low` → `exec_high`를 만든다. R2(메타데이터 자격 증명)는 `exec_low`, R3(저장 자격 증명)은 `exec_high`가 필요하다. 구조 간선 `IMPLY`(`exec_high` → `exec_low`, p = 1)와 `EXPOSE`(인터넷 → 노출 워크로드, p = 1)를 추가했다.
  - `cred_disclosure` 인스턴스는 규칙 `R1c`(네트워크 도달 + 그 호스트에 저장된 자격 증명 → 해당 신원 권한)로 쓴다.   - **영향 유형 → 규칙 대응** (분류표 `impact-v0.1`, `src/asset_graph/attack/rules.py`의 `VULN_IMPACT_RULE`, 테스트 `tests/test_impact.py`가 이 목록과 코드를 대조한다):
    - `remote_code_exec` → `R1`
    - `auth_rce` → `R1` (AV:N ∧ PR:L ∧ C:H ∧ I:H. 저권한 계정이 필요하다는 전제는 v0.1에서 별도 사실 노드로 두지 않고 진리 모델의 β_type을 낮춰서만 반영한다)
    - `auth_bypass` → `R1` (인증 우회 뒤 코드 실행까지 간다고 가정. 위 R1 표의 전제에는 원래 `remote_code_exec`만 있었으나 구현은 처음부터 `auth_bypass`도 R1로 처리했다. 검토 m-05)
    - `client_exec` → `R1` (AV:L ∧ 사용자 상호작용 ∧ C:H ∧ I:H, 예: 파일을 여는 순간 실행되는 취약점. 공격자가 만든 내용을 그 워크로드의 사용자나 서비스가 처리하는 경로를 네트워크 도달로 근사한다. β_type을 가장 낮게 둔다)
    - `cred_disclosure` → `R1c`
    - `local_privesc` → `R6` (AV:L ∧ PR ∈ {N, L} ∧ 사용자 상호작용 없음 ∧ C:H ∧ I:H)
    - `dos_only` → 간선 없음
    - `other` → 간선 없음 (AV:A 인접망, AV:P 물리 접근, PR:H 고권한 필요, C/I가 H가 아닌 경우, CVSS도 해당 CWE도 없는 경우)
  - `impact-v0`(첫 구현)은 `auth_rce`와 `client_exec`가 없어 인증 후 네트워크 RCE와 사용자 상호작용형 로컬 RCE를 모두 `other`로 보냈다. 그 결과 KEV(t₀) 1,312건 중 377건(28.7%)이 간선 없는 `other`였다(검토 M-04, 직접 재측정 ✅). `impact-v0.1`에서 두 유형을 추가해 201건(15.3%)으로 줄었다(`client_exec` 121, `auth_rce` 51, `local_privesc` +7). 남은 201건은 CVSS 없음 52건, C·I가 둘 다 H가 아닌 벡터(예: AV:N/PR:N/C:L/I:L 21건), PR:H 17건 등이다. L2(t₀ 뒤 KEV 등재) 38건 중 23건이 `other`이고 그중 16건이 CVSS 없음이다. 이 남은 부분은 2인 라벨링에서 CWE 단독 규칙을 넓힐지와 함께 판단한다(§15 v0.2). 표는 2인 라벨링(§6.3) 전이므로 아직 동결하지 않는다. 라벨링 표본에는 두 새 유형을 포함한다.
  - R5의 결론은 계정 관리자 역할(`role-admin`) 하나로 단순화했다. 권한(Policy/Permission)은 신원별 능력 집합(assume 가능 역할, 권한 상승 원시 동작 여부, 읽기 가능 데이터 저장소)으로 표현한다.

## 9. 실험 설계와 기준선

### 9.1 조치 공간

- **주 실험**: 조치 = CVE 인스턴스 1개 패치(해당 VulnInstance 제거). 모든 방법이 같은 조치 공간을 쓰므로 점수 기반 방법과 공정하게 비교된다.
- **확장 실험** (v0.4+): 설정 조치(SG 규칙 축소, 정책에서 동작 제거, 저장 비밀 제거)를 추가한다. 조치별 비용 c(a)를 두고 예산 B = Σc(a) 제약으로 비교한다. 이 실험에서는 점수 기반 기준선이 설정 조치를 고를 수 없으므로 "조치 공간 확장의 이득"을 따로 보고한다.

### 9.2 기준선 (점수 기반, 그래프 정보 미사용)

| ID | 방법 | 정의 |
|---|---|---|
| `B-random` | 무작위 | 시드 고정 무작위 순서 |
| `B-cvss` | CVSS 단독 | t₀에 가용한 최신 버전 Base 점수 내림차순. CVSS가 없으면 점수 결측으로 두고 맨 뒤(점수 있는 인스턴스 다음)에 둔다 |
| `B-epss` | EPSS 단독 | EPSS(t₀) 내림차순 |
| `B-kev-cvss` | KEV 우선 | KEV(t₀) 등재 먼저, 그 안에서 CVSS 내림차순 |
| `B-combo` | CVSS+EPSS+KEV | 사전순 키 (KEV, 𝟙[EPSS ≥ τ_e], CVSS, EPSS) 내림차순 |
| `B-exposure` | 노출 휴리스틱 | 인터넷 노출 워크로드 먼저, 그 안에서 `B-combo` 순서 |
| `B-ssvc` (선택, v0.3) | SSVC 유사 트리 | CISA SSVC 결정점 개념(Exploitation, Technical impact, Automatable)만 써서 독자 정의한다. CERTCC 문서가 CC BY-NC 4.0이므로 문서·코드를 복사하지 않는다 ⚖️ |

- **결측 처리**: CVSS 결측은 "점수 있음"보다 뒤에 둔다. EPSS 결측(t₀ 파일에 CVE가 없음)은 0으로 둔다. KEV는 결측이 없다(등재/미등재). 모든 정렬 키에서 같은 규칙을 쓴다.
- **공통 동점 처리 (검토 m-14)**: 마지막 키를 (CVE 연도 정수, CVE 일련번호 정수, Component ID, Workload ID) 오름차순으로 둔다. CVE ID 문자열 사전순은 쓰지 않는다.
- **v0.2 구현 메모**: `B-exposure`를 구현했다(관측 Ĝ의 인터넷 노출 워크로드). τ_e 보정은 구현하지 않았다. 모든 v0.2 결과는 "조정 없음" 조건(τ_e = 백분위 0.9, κ = 1.0, 유형별 기본 확률)이다. 설계의 주 결과는 "조정함"이므로, 사전 등록 전에 보정을 구현하거나 "조정 없음"을 주 결과로 바꾸는 변경을 `CHANGES.md`에 남겨야 한다.
- **조정 대칭성 (검토 m-13)**: τ_e는 후보 {0.1(절대값), 백분위 0.9, 백분위 0.95} 중에서 **그래프 방법과 같은 보정 시드(1000~1049)**로 고른다. 모든 방법을 "조정함"(주 결과)과 "조정 없음"(사전 지정 기본값: τ_e = 백분위 0.9, κ = 1.0, 유형별 기본 확률) 두 조건으로 보고한다.

### 9.3 그래프 기반 방법 (Ĝ와 관측 신호만 사용)

관측 그래프의 공격 간선 확률은 추정값 p̂ₑ로 대체한다. 기본 추정은 취약점 간선 $\hat p_e = \max(\text{EPSS}_v, \kappa \cdot \mathbb{1}[\text{KEV}_v])$이고, 나머지 간선은 유형별 고정값이다.

| ID | 방법 | 정의 |
|---|---|---|
| `G-reach` | 도달 가능성 필터 | Ĝ_det에서 진입점→목표 경로 위의 인스턴스만 `B-combo` 순서로 먼저, 나머지는 그 뒤 `B-combo` 순서 |
| `G-exposure-hop` | 노출 거리 | 진입점으로부터 최소 홉 수 오름차순, 동점은 `B-combo` |
| `G-privesc` | 권한 상승 경로 | 인스턴스가 열어 주는 신원의 상위 권한 도달 집합 크기로 가중 |
| `G-centrality` | 경로 중심성 | 진입점–목표 쌍에 대한 가중 매개 중심성 내림차순 |
| `G-mincut` | 최소 절단 | Ĝ의 결정론적 OR 근사 그래프에서 진입점–목표 최소 가중 절단에 속한 인스턴스 먼저(비용 = −ln(1−p̂)) |
| `G-factor[a,b,c]` | 요인 점수(§9.4) | RQ2 절제용 |
| `G-greedy` | 탐욕 위험 감소 | Ĝ와 p̂의 `select` 세계에서 R의 한계 감소가 최대인 인스턴스를 반복 선택(§9.6) |
| `G-greedy-noepss` | 절제 | `G-greedy`에서 p̂ = 유형별 고정값 |

- **오라클**:
  - `O-greedy`: G\*와 p\*의 `select` 세계에서 `G-greedy`와 같은 절차. 상한 참조용이며 방법이 아니다. `src/asset_graph/oracle/`에 둔다(§10.1).
  - `O-exact` (소형 환경): 공격 간선 ≤ 200인 `small-startup` 환경에서 k ≤ 3에 대해, G\*_det 경로 위 후보(최대 60개로 제한, 초과 시 해당 환경은 제외)를 **전수 열거**한다. 고정된 `select` 세계에서 R을 최소화하는 조합을 구하고, `eval` 세계로 채점한다. C(60, 3) = 34,220 조합이다. k > 3의 정확 최적은 정의하지 않는다. 표본 평균 근사 정수계획(SAA-ILP: 세계 m과 사실 노드마다 도달 변수를 두고 AND/OR 제약을 선형화)은 순환 의존이 있는 AND/OR 그래프에서 정식화가 까다롭다. 그래서 연구 과제(§17-6)로 남긴다.
- 그래프 방법의 하이퍼파라미터(κ, 유형별 고정값)는 보정 시드 집합(1000~1049)에서만 정하고, 평가 시드(0~199)에서는 고정한다.
- **v0.2 구현 메모** (`src/asset_graph/prioritize/graph.py`, `src/asset_graph/oracle/oracles.py`). 표의 방법과 `O-greedy`, `O-exact`를 모두 구현했다. 설계가 정하지 않은 부분은 이렇게 정했다.
  - p̂: EPSS가 없는 인스턴스는 EPSS = 0이므로 KEV가 아니면 p̂ = 0이다. 실데이터에서 EPSS는 대부분 매우 작아서, p̂로 고른 `G-greedy`는 KEV 인스턴스와 소수의 높은 EPSS에 끌린다. `G-greedy-noepss`의 유형별 고정값은 remote_code_exec 0.5, auth_rce·auth_bypass·local_privesc·cred_disclosure 0.3, client_exec 0.2다(조정 없음 기본값).
  - h(v): Ĝ_det에서 진입점부터 v 간선의 전제 사실까지의 최소 간선 수.
  - g_priv(v)와 요인 점수의 p̂_v는 §9.4 메모를 따른다(구현 검토 v0.2 M-01·M-02로 고침). `G-privesc`는 `G-factor[0,1,0]`과 같다.
  - `G-centrality`: 진입점(π_s 가중)→목표(w_t 가중) 최단 경로에 대한 간선 단위 Brandes 매개 중심성, 비용 −ln p̂ + 10⁻⁶(p̂ = 1인 간선이 만드는 비용 0 순환을 막는 작은 홉 비용). p̂ = 0인 간선은 지나지 않는다.
  - `G-mincut`: **설계의 비용 −ln(1 − p̂)을 쓰지 않았다.** κ = 1이면 KEV 간선은 모두 p̂ = 1이라 용량이 무한대(절대 안 끊김)이고, EPSS가 없는 인스턴스는 p̂ = 0이라 용량이 0(공짜로 끊김)이기 때문이다. 대신 인스턴스 간선마다 용량 1, 패치로 없앨 수 없는 간선은 무한대로 두고, (진입점, 목표) 쌍마다 π_s·w_t가 큰 순서로(최대 200쌍) 최소 절단을 구한다. 앞선 절단은 패치된 것으로 보고, 절단의 새 인스턴스를 `B-combo` 순서로 붙인 뒤 나머지는 `G-reach` 순서다. 진입점 하나를 묶은 전역 절단은 피싱 사용자처럼 취약점 없이 목표에 닿는 진입점 때문에 거의 항상 무한대가 되어 쓰지 않았다. 최소 절단은 Dinic 구현이고 작은 그래프에서 전수 탐색과 같음을 테스트한다.
  - `G-greedy`·`O-greedy`: §9.6의 후보 축소, 비트셋, K_g 뒤 마지막 단계 한계 감소 순서를 따른다. 동점은 `B-combo` 순서다. 매 단계 후보 전체를 재평가한다(지연 평가 없음). 영향 세계만 다시 계산하는 최적화(§9.6 3항)는 하지 않았고, 대신 후보 여러 개를 단어 축으로 쌓아 한 번에 전파한다.
  - `O-exact`: 공격 간선 ≤ 200, 경로 위 후보 ≤ 60인 환경에서 k = 1, 2, 3 각각의 최적 집합을 `select` 세계에서 전수 열거로 찾고 `eval` 세계로 채점한다. 작은 그래프에서 전수 탐색과 같음을 테스트한다.
  - 방어자는 진입점 집합과 π를 안다(유출 키가 누구의 것인지 포함). 공격자 프로파일을 양쪽에 공통인 설계 가정으로 둔 것이다. 이것이 그래프 방법에 유리한 정보라는 점을 §14에 둔다.

### 9.4 RQ2 요인 설계 (검토 M-06)

공통 점수 함수로 세 신호를 켜고 끈다.

$$\text{score}_{a,b,c}(v) = \hat p_v \cdot \big(\mathbb{1}[v \in \hat V_{\text{crit}}]\big)^{a} \cdot \big(1 + g_{\text{priv}}(v)\big)^{b} \cdot \Big(\frac{1}{1 + h(v)}\Big)^{c},\qquad a,b,c \in \{0,1\}$$

- $\hat p_v$: 관측 신호 기반 취약점 확률(§9.3). $\hat V_{\text{crit}}$: Ĝ_det 경로 위 인스턴스(a = 1이면 경로 밖 인스턴스의 점수가 0이 되어 맨 뒤로 간다. 그 안의 순서는 `B-combo`).
- $g_{\text{priv}}(v)$: v를 악용해 얻는 신원에서 R4·R5로 추가 도달하는 신원·목표 가치 합을 환경 내 최댓값으로 나눈 값(0~1).
- **v0.2 구현 메모** (구현 검토 v0.2 M-01·M-02, 사전 등록 전 수정):
  - $\hat p_v$ = max(EPSS_v, κ·𝟙[KEV_v])를 **관측 신호에서 바로** 계산한다. Ĝ에 공격 간선이 없는 인스턴스(영향 유형 `other`·`dos_only` 등, e1-small-ref에서 평균 84%)도 같은 값을 갖는다. 첫 구현은 p̂_v를 Ĝ의 취약점 간선에서 모아, 간선 없는 인스턴스가 0이 되었다. 그래서 (0,0,0) 셀에 "간선 있음" 필터가 숨어 ME_reach가 작아졌다.
  - $g_{\text{priv}}(v)$의 "v를 악용해 얻는 신원"은 v 간선의 결론에서 **같은 호스트 간선**(IMPLY, R2 실행 신원, R3 저장 자격 증명)과 R1c만 따라 얻는 신원 권한 사실이다. 그 신원에서 **R4·R5만** 따라간다. 값 = R4·R5로 추가된 신원 수 + 도달한 모든 신원(시작 신원 포함)이 R7로 읽는 데이터 저장소의 w_t 합이다. 측면 이동(R8)과 다른 호스트의 취약점 간선은 따라가지 않는다. 그것은 reach 요인의 몫이다. 첫 구현은 모든 간선 종류로 전방 폐포를 구해 b 요인이 하류 도달 가능성이 되었다.
  - 신원 수와 가치(w_t ∈ [1, 3])를 단순히 더하는 가중은 설계 선택이다.
- $h(v)$: 진입점에서 v가 있는 워크로드까지의 Ĝ 최소 홉 수.
- 동점은 §9.2 공통 키로 처리한다. (0,0,0)은 "p̂만 쓰는 점수 기준선"이다.
- **효과 정의**: 8개 셀의 AURRC를 $A_{abc}$라 하자. reach 주효과는 $\text{ME}_a = \frac{1}{4}\sum_{b,c}(A_{1bc} - A_{0bc})$이고, b와 c도 같은 방식이다. reach × privesc 상호작용은 $\text{IE}_{ab} = \frac{1}{2}\sum_{c}\big[(A_{11c} - A_{01c}) - (A_{10c} - A_{00c})\big]$다. 모든 효과는 환경 단위로 계산한 뒤 부트스트랩 CI를 낸다.
- **ΔAURRC의 기준**: RQ2의 모든 Δ는 같은 요인 설계 안의 대비이고, (0,0,0) 셀이 기준점이다. `G-greedy`와 `B-combo`는 참조선으로 함께 표시한다.

### 9.5 실험 행렬

| 실험 | 변수 | 고정 | 성격 |
|---|---|---|---|
| E0 | ρ = η = 0 | 프로파일 3, T-A/B/C | 완전 관측 상한 (참조) |
| E1 (RQ1) | 방법 × 프로파일 3 × 진리 모델 3(+T-A-corr) × k ∈ {5, 10, 20} | 기준 조건 노이즈 | H1 주 검정 1셀 + 나머지 탐색 |
| E1-fon (RQ1) | f_on ∈ {0.05, 0.1, 0.2, 0.4} | `mid-enterprise`, T-A, 기준 노이즈 | 탐색. 결론의 조건부 형태 |
| E1-eta (RQ1/RQ3) | (η_hidden, η_false) ∈ {(0,0), (0.1,0.1), (0.2,0.2), (0.3,0)} | `mid-enterprise`, T-A, ρ_miss = 0.2 | 탐색 |
| E2 (RQ2) | 요인 8셀 | 기준 조건 | H3 |
| E3 (RQ3) | ρ_miss 격자(H4), ρ_spur·ρ_stale 단독 | `mid-enterprise`, T-A | H4 + 탐색 |
| E4 (RQ4) | 그래프 크기 n, 근사 방법 | 단일 하드웨어 | 기술 |
| E5 (RQ5) | 생성기 파라미터 단일 변수 스윕, 랩 평가 세트 | — | 기술 |
| 민감도 | Δ ∈ {90, 180}, 균등 추출 풀, KEV 삭제 항목 제외, 조정 없음 | 기준 조건 | 탐색 |

### 9.6 계산 설계와 예산 (검토 M-04)

**나이브 비용**: `G-greedy`는 단계마다 모든 후보에 대해 M_sel번 전파한다. 비용은 대략 K × |C| × M_sel × T_prop이다. |C| = 2,000, K = 50, M_sel = 2,000이면 환경당 2×10⁸번 전파가 필요하다. 이것은 실행할 수 없다.

**설계**:
1. **후보 축소**: `G-greedy`와 오라클의 후보는 각자의 결정론적 그래프(Ĝ_det, G\*_det)에서 경로 위에 있는 인스턴스로 제한한다. 경로 밖 후보의 한계 감소는 정확히 0이기 때문이다. 후보가 바닥나면 나머지는 `B-combo` 순서로 채운다.
2. **세계 비트셋 전파**: M_sel개 세계를 한 번 샘플링해 간선별 작동 여부를 비트셋(uint64 배열, 세계 64개/워드)으로 저장한다. AND/OR 고정점 전파를 비트 연산으로 모든 세계에 동시에 수행한다(AND 노드는 전제 비트셋의 교집합, OR 노드는 합집합).
3. **영향 세계만 재계산**: 후보 v를 제거하면 v가 작동하고 목표가 도달된 세계에서만 결과가 바뀔 수 있다. 그 세계들의 비트만 다시 계산한다.
4. **지연 평가는 쓰지 않는다**: AND/OR 그래프에서 패치 집합에 따른 위험 감소는 일반적으로 부분모듈(submodular)이 아니다. 예를 들어 같은 목표로 가는 두 병렬 경로가 있으면 각각의 단독 패치 효과는 0이지만, 둘을 함께 패치하면 효과가 크다. 그래서 탐욕법에는 근사 보장이 없고, CELF 같은 지연 평가도 정당화되지 않는다. 매 단계 후보 전체를 다시 평가한다. 이 비부분모듈성 때문에 탐욕법이 병렬 경로를 늦게 끊을 수 있다는 점을 §14에 둔다.
5. **2단계 선택**: 상위 K_g = 20개는 탐욕법으로 고르고, 21~50위는 마지막 단계의 한계 감소 점수 순서로 채운다. RQ4에서 K_g = 50 대비 AURRC 손실을 잰다.

**예산 추정** 📐 (검증 전 가정. 전파 시간은 M_sel에 비례한다고 본다):

| 프로파일 | 경로 위 후보 \|C\| | M_sel | 전파 1회(전체 세계) | K_g | 환경당 1방법 | E1 몬테카를로 방법 2개(G-greedy, O-greedy) × 진리 모델 4 |
|---|---|---|---|---|---|---|
| `small-startup` | ~100 | 512 | ~1 ms | 20 | ~2 s | N 200 → ~0.04 CPU-일 |
| `mid-enterprise` | ~500 | 512 | ~10 ms | 20 | ~100 s | N 200 → 160,000 s ≈ 1.9 CPU-일 |
| `multi-account-large` | ~5,000 | 128 | ~25 ms | 10 | ~1,250 s | **N 30**(탐색 전용) → 300,000 s ≈ 3.5 CPU-일 |

- E3(`mid-enterprise`, T-A, ρ_miss 10수준 × 2방법 × N 200 × 100 s)은 약 4.6 CPU-일이다. E1-fon, E1-eta, E2는 이보다 작다.
- 합계는 대략 10~12 CPU-일이다. 16코어 기준 하루 안팎이 걸린다.
- `multi-account-large`는 계산량 때문에 N = 30과 축소 설정(K_g = 10, M_sel = 128)으로만 돌리고, 확증 가설에 쓰지 않는다.
- **클라우드 환산 비용** 📐 (추정치, AWS 공식 온디맨드 가격 데이터, us-east-1 Linux, 데이터 게시일 2026-11-24, 조회일 2026-11-29): 이 프로젝트는 LLM을 호출하지 않으므로 토큰 단가 계산은 해당이 없다. 대신 "CPU-시간 × 단가"로 환산한다. 가정: 합계 12 CPU-일 = 288 vCPU-시간, 16 vCPU 인스턴스 1대를 쓰면 18 인스턴스-시간, vCPU 1개를 CPU 1개로 본다.

  | 인스턴스 | vCPU / 메모리 | 시간당 단가 | 가정 사용량 | 추정 비용 | 실측이 추정의 5배일 때 |
  |---|---|---|---|---|---|
  | c7g.4xlarge (Graviton) | 16 / 32 GiB | USD 0.580 | 18 h | **USD 10.4** | USD 52 |
  | c7i.4xlarge (x86) | 16 / 32 GiB | USD 0.714 | 18 h | **USD 12.9** | USD 64 |
  | 로컬 워크스테이션 | — | 0 | 16코어 약 18 h | 전기료 외 0 | — |

  저장소·전송 비용은 뺐다(스냅샷 합계 약 1~2 GB). 이 값은 추정치이며 v0.2 실측 뒤 갱신한다.
- **v0.2 DoD**: 위 가정(T_prop, |C|)을 실측해 이 표를 갱신한다. 실측이 추정의 5배를 넘으면 M_sel과 K_g를 줄이고, 그 영향을 RQ4에서 보고한다. 필요하면 Rust 확장을 검토한다.

## 10. 아키텍처와 디렉터리 구조

### 10.1 파이프라인

```
 data fetch(t₀ / t₀+Δ 시점 스냅샷)       synth(θ, seed)
 KEV git / EPSS 일자 / CVE 일일 zip ──┐   ┌───────────────────────────┐
                                     ├─▶ │ G*(R*, p*)   Ĝ(R̂, 관측 신호)│
 CycloneDX SBOM ─────────────────────┘   └─────────────┬─────────────┘
 (선택: Cartography)                                   │
                                                       ▼
                               attack: 규칙으로 공격 간선 도출 (AND/OR)
                                                       │
           ┌───────────────────────────────────────────┼───────────────────────┐
           ▼                                           ▼                       ▼
  prioritize/baselines                    prioritize/graph (Ĝ만)        oracle (G*만)
           └───────────────────────────────────────────┼───────────────────────┘
                                                       ▼
                               sim: 몬테카를로 공격자 (G*, eval 세계, CRN)
                                                       ▼
                               eval: 지표 → 통계 → 보고서(+매니페스트)
```

**정보 흐름 규칙**:
- `prioritize/`는 `TrueGraph`, `p*`, `oracle/`, `sim/`의 진리 측 API를 import할 수 없다. 타입 분리(`ObservedGraph`/`TrueGraph`)와 정적 import 검사 테스트로 강제한다. v0.1 구현(검토 m-04): 검사는 **허용 목록** 방식이다. `prioritize/`는 표준 라이브러리 일부, numpy, `asset_graph.model.{observed, vuln, graph, ids}`, `asset_graph.prioritize`만 import할 수 있고, 상대 import와 `open()`·`import_module()`·`__import__()`·`exec()`·`eval()` 호출도 막는다. 처음의 금지 목록 방식은 `asset_graph.ingest`(미래 KEV 파일을 직접 읽는 경로)와 동적 import를 놓쳤다. 또 Ĝ는 G\*의 그래프 객체를 공유하지 않고 깊은 복사본을 받는다. 방법이 Ĝ를 고쳐도 평가 그래프는 바뀌지 않는다.
- v0.2 구현: 비트셋 전파 엔진은 진리를 모르는 범용 모듈 `asset_graph.propagate`로 옮겼다. `prioritize/`는 이 모듈을 import할 수 있고, 정보 흐름 테스트가 이 모듈 자체도 같은 허용 목록으로 검사한다. `sim/bitset.py`는 이를 다시 내보낸다.
- `oracle/`은 `prioritize/` 밖에 두며 `TrueGraph`만 받는다.
- 관측 신호 생성기 `signals.build(as_of=t₀)`는 날짜가 붙은 데이터 접근자로만 데이터를 읽는다. 접근자는 t₀보다 늦은 스냅샷을 요청받으면 예외를 던진다. **누수 검사 테스트**는 스냅샷 날짜, 레코드의 `dateUpdated`, CISA-ADP 컨테이너 날짜 중 하나라도 t₀를 넘으면 실패한다.

### 10.2 디렉터리 구조 (v0.2 구현 반영)

✔ = 있음(v0.1 또는 v0.2), · = 계획(아직 없음).

```
asset-graph/
├── DESIGN.md  README.md  LICENSE  NOTICE        ✔
├── pyproject.toml  uv.lock  .python-version     ✔ 의존성 고정
├── .pre-commit-config.yaml                      ✔ 계정 ID·키 형식 문자열 차단(§13)
├── .github/workflows/ci.yml                     ✔ 비밀값 없는 job만
├── src/asset_graph/
│   ├── model/        ✔ 그래프 스키마(dataclass), TrueGraph/ObservedGraph
│   ├── ingest/       ✔ kev.py, epss.py, cve5.py(일일 zip), cvss.py, manifest.py(fetch)
│   │                 · cyclonedx.py, cartography.py(v0.4)
│   ├── signals/      ✔ as_of 접근자, 관측 신호 생성, 누수 검사
│   ├── synth/        ✔ CVE 풀, 결과 변수, 생성기 2종(단일·다계정), 진리 모델 T-A/T-B/T-C,
│   │                   관측 노이즈(ρ_miss, ρ_spur), 규칙 불일치(η)
│   │                 · T-A-corr, ρ_stale, f_on 제어
│   ├── attack/       ✔ 규칙 엔진(R1~R8), CVE 영향 유형 분류표 v0
│   ├── analysis/     · 최단 비용 경로(ΔEffort). 최소 절단·중심성은 prioritize/graph.py 안에 있다
│   ├── propagate.py  ✔ 범용 비트셋 전파 엔진(벡터화), 탐욕 선택
│   ├── prioritize/   ✔ baselines.py(B-*), graph.py(G-* 전부, B-exposure). · B-ssvc
│   ├── oracle/       ✔ O-greedy, O-exact
│   ├── sim/          ✔ 평가 측 비트셋(CRN, propagate 재수출)
│   ├── eval/         ✔ 지표(RR·AURRC·k_α·NG·PCR·P·WPR), 실행기, ρ 스윕, 보고서, stats.py(검정·판정)
│   ├── triage/       ✔ v0.3 실사용 모드(§18): scans, k8s, iam, context, feeds, graph, build, output, collect
│   ├── labeling.py   ✔ 영향 유형 라벨링 표본·양식·점수(라벨은 사람 작업)
│   ├── seeds.py      ✔ SeedSequence 스트림
│   └── cli.py        ✔ asset-graph triage | feeds | collect-k8s | context-template | fetch | synth | run | sweep | report | label-sample | label-score
├── rules/            ✔ attack-rules-v0.yaml(메타데이터), variants/variants-v0.yaml(R_hidden, R_false)
├── profiles/         ✔ small-startup.yaml, mid-enterprise.yaml, multi-account-large.yaml
├── experiments/      ✔ sample-fixture(오프라인), e1-small*(실데이터), pilot-mid*(예비),
│                       large-sample, confirm-mid*(확증, 사전 등록 전 실행 금지)
├── data/manifest.yaml                           ✔ 실데이터 스냅샷 목록과 sha256(파일은 커밋 안 함)
├── examples/fixture/ ✔ 합성 fixture(SYN- ID), scripts/make_fixture.py로 재생성
├── scripts/          ✔ make_fixture.py, check_secrets.py, kind-lab.sh(실사용 검증), bench_triage.py(처리량)
├── examples/kind-lab/ ✔ kind 검증 랩 매니페스트, 맥락 파일, 손으로 쓴 IAM 예제
├── docs/             ✔ prereg/(초안, 미서명), exposure-log.md, labeling-guide.md, validation/(v0.3 실사용 검증 기록). · lab-runbook.md
├── docker/           · (컨테이너가 필요한 단계가 아직 없다)
└── tests/            ✔ 결정론, 정보 흐름, 누수 검사, fixture 재현성
```

- CVE 재배포 표시는 `data/NOTICE-CVE.md` 대신 루트 `NOTICE`에 모았다. v0.1은 서드파티 데이터를 커밋하지 않는다.

## 11. 언어와 의존성 선택 근거

| 선택 | 근거 | 라이선스 | 상태 |
|---|---|---|---|
| Python: `requires-python >=3.12,<3.15`, `.python-version` 3.12, CI는 3.12/3.13/3.14 | 보안 데이터 생태계, 통계·그래프 라이브러리, 연구자 접근성 | PSF | ✅ (v0.1 고정) |
| NumPy `==2.5.5` | 비트셋 전파(§9.6), 난수(PCG64, SeedSequence) | BSD-3-Clause 외 허용형(PyPI `license_expression`: BSD-3-Clause AND 0BSD AND MIT AND Zlib AND CC0-1.0) | ✅ (v0.1 고정) |
| PyYAML `==6.0.4` | 매니페스트·프로파일·실험 YAML | MIT | ✅ (v0.1 고정) |
| 개발: pytest `==9.2.0`, ruff `==0.17.6`, 빌드: hatchling `==1.33.0` | 테스트, 린트, 패키징 | MIT | ✅ (v0.1 고정, `uv.lock`) |
| NetworkX 3.x (최신 3.7, 2026-09-21) | 기준 구현, 분석 알고리즘(절단, 중심성). **v0.2도 쓰지 않음**: 3.7의 `requires_python`이 `!=3.14.1,>=3.12`라서 지원 범위(3.12~3.14)를 한 패치 버전만큼 깎는다. 필요한 알고리즘(Dinic 최대 유량, 간선 단위 Brandes, Tarjan SCC)이 작아서 직접 구현하고 전수 탐색과 대조하는 테스트를 두었다 | BSD-3-Clause | ✅ (PyPI JSON, 2026-11-30) |
| rustworkx | 대형 그래프(RQ4) 가속 경로 | Apache-2.0 | ✅ |
| python-igraph | **사용하지 않음** | GPL-2.0 | ✅ (배제 근거) |
| SciPy `==1.18.1` | Wilcoxon 부호 순위 검정, BCa 부트스트랩, 정규 분위수 | BSD-3-Clause(배포 LICENSE.txt). 바이너리 휠은 GCC 런타임 라이브러리를 "GPL-3.0-or-later WITH GCC-exception-3.1"로 함께 싣는다. 이 프로젝트는 휠을 재배포하지 않고 uv로 설치만 한다 | ✅ 버전·라이선스 문서 / ⚖️ 런타임 예외 해석 |
| pydantic | 스키마 검증, JSON 직렬화. **v0.1은 쓰지 않음**: 스키마가 작아 표준 라이브러리 `dataclasses`와 명시적 검증으로 충분했다. 외부 입력(CycloneDX 등)을 받는 v0.4에 다시 검토 | MIT | ✅ |
| cyclonedx-python-lib | SBOM 파싱 | Apache-2.0 | ✅ |
| mitreattack-python | ATT&CK STIX 조회 | Apache-2.0 | ✅ |
| CVSS 파서 | 직접 구현(벡터 파싱만). 점수는 데이터 값 사용. FIRST 참조 구현(BSD-2)과 대조. RedHat `cvss`(LGPL-3.0)는 선택 의존성 후보 | — | ✅ 라이선스 |
| 그래프 DB(Neo4j) | **필수 의존성으로 두지 않음**. Cartography 가져오기는 내보내기 파일 기반 | — | Community 에디션 저장소 `neo4j/neo4j` GPL-3.0 ✅. 필수 의존성이 아니므로 영향 없음 |
| uv (의존성 잠금) | 잠금 파일 재현성 | GitHub API는 Apache-2.0으로 표시. 저장소에 `LICENSE-APACHE`와 `LICENSE-MIT`가 모두 있음 | ✅ README 원문: "uv is licensed under either of Apache License, Version 2.0 … or MIT license … at your option." |

Rust 확장은 §9.6 실측 결과로 필요성이 확인될 때만 검토한다.

## 12. 재현성

### 12.1 고정(pinning) 대상

- 데이터(t₀와 t₀+Δ 각각): KEV git 커밋 SHA·`catalogVersion`·sha256, cvelistV5 릴리스 태그(또는 커밋 SHA)·sha256, EPSS 파일 날짜·모델 버전·sha256. EPSS 모델 버전은 파일 주석에서 읽고, 주석이 없는 파일(2022-02-04 이전)은 날짜와 first.org 버전 표로 추론한다. 두 결과가 다르면 오류로 처리한다. ATT&CK STIX 버전(v20.1)도 고정한다.
- 코드: 잠금 파일, 컨테이너 이미지 다이제스트.
- 실험: 실험 YAML 해시, 규칙 집합 해시, 사전 등록 태그 커밋.

### 12.2 시드

- 루트 시드 하나에서 `numpy.random.SeedSequence.spawn`으로 다음 스트림을 분리한다: `synth`, `noise`, `select`(방법·오라클의 선택용 몬테카를로), `eval`(채점용 몬테카를로), `random_baseline`, `bootstrap`. 한 스트림의 사용량 변화가 다른 스트림 결과를 바꾸지 않게 하기 위해서다. v0.1 구현은 두 스트림을 뒤에 덧붙였다(기존 스트림의 번호와 난수는 그대로): `baseline_sensitivity`(`B-cvss-na-random`), `truth`(진리 모델의 εₑ와 비취약점 간선 잡음). 첫 구현은 εₑ를 `synth`에서 뽑아, 생성기의 난수 사용량이 바뀌면 진리 확률도 바뀌었다(검토 m-03). 테스트가 생성기에 난수 사용을 더해도 진리 확률이 같은지 확인한다. v0.2는 두 스트림을 더 덧붙였다: `labeling`(라벨링 표본), `rule_mismatch`(R_false·R_hidden 선택, §6.6 메모). 관측 노이즈는 처음부터 있던 `noise`, `G-greedy`·오라클의 선택 표본은 `select`, 통계의 부트스트랩은 `bootstrap`(실험 첫 시드)을 쓴다.
- 시드 범위: 평가 0~199, 보정 1000~1049, 예비 실험 2000~2029. 범위끼리 겹치지 않는다.

### 12.3 결정론

- 모든 집합·딕셔너리 순회는 정렬된 노드 ID 순서로 한다. 동점 처리는 §9.2 공통 키로 한다.
- 부동소수점 합은 순서 고정. 병렬 실행은 환경 단위로만 나누고 결과는 시드 순으로 합친다.
- CI: 같은 커밋에서 소형 실험을 두 번 돌려 결과 파일 해시가 같은지 검사한다. v0.1 구현: `experiments/sample-fixture.yaml`을 두 번 돌려 `results.json`을 `cmp`로 비교하고, `tests/test_end_to_end.py`도 같은 검사를 한다. 시간·호스트 정보는 해시 대상이 아닌 `timing.json`에 따로 둔다.

### 12.4 실행 매니페스트

모든 보고서에 `run_manifest.json`을 붙인다: 코드 커밋, 이미지 digest, 데이터 스냅샷 ID(t₀, t₀+Δ), 실험 해시, 규칙 해시, 사전 등록 태그, 하드웨어 정보, 실행 시간, 몬테카를로 표준오차.

## 13. 윤리와 안전

- **허가된 대상만**: 이 라이브러리를 실제 환경에 쓰는 것은 그 환경의 소유자 또는 명시적 권한을 받은 사람만 할 수 있다. README와 CLI 도움말에 명시한다. v0.3의 triage 모드(§18)는 사용자가 넘긴 파일과 `kubectl get`(읽기 전용)만 쓰고, 모델링하는 시스템에 트래픽을 보내지 않는다.
- **실데이터 금지(연구 산출물)**: 저장소, 예제, 테스트, 공개 결과에는 합성 데이터와 본인 소유 랩 데이터만 쓴다. 실제 조직의 인벤토리, 계정 ID, 정책 문서, 자격 증명을 커밋하지 않는다. `.pre-commit-config.yaml`로 12자리 계정 ID 패턴과 액세스 키 형식 문자열을 차단한다(v0.1).
- **익스플로잇 비포함**: 공격 간선은 "가능성"의 추상 모델이다. 실행 가능한 공격 절차, 페이로드, 우회 기법을 포함하지 않는다. 경로 출력은 방어 조치(어떤 인스턴스·권한을 고칠지) 중심으로 보여 준다.
- **이중 용도 고려**: 이 프로젝트는 공개된 개념(공격 그래프, 신원 경로 분석) 수준을 넘는 새로운 공격 능력을 만들지 않는다. 새 권한 상승 원시 동작을 발견하면 공개 전에 해당 제공자의 취약점 공개 절차를 따른다.
- **랩 운영 (v0.5, 검토 m-17)**:
  - 조직 내 다른 자원과 분리된 전용 계정에서만 운영한다.
  - 랩 계정마다 월 비용 상한 **USD 50**을 설정한다(설계 값, 결과에 따라 조정). 예산 알림은 50%·80%·100%에 둔다.
  - 배포 후 72시간 안에 자동 파기 스크립트로 모든 리소스를 삭제한다. 파기 확인 결과를 `docs/lab-runbook.md` 절차에 따라 기록한다.
  - 각 랩 프로젝트(CloudGoat, iam-vulnerable)의 비용·안전 안내를 따른다.
  - **제공자 정책 (AWS 기준)** ✅(aws.amazon.com/security/penetration-testing, 2026-11-29 열람): "AWS customers are welcome to carry out security assessments or penetration tests of their AWS infrastructure without prior approval for the services listed … under 'Permitted Services'"(EC2, RDS, Lambda 등). DoS, Route 53 DNS 존 워킹·하이재킹 등은 금지 활동이다. RQ5는 본인 계정에 랩을 배포하고 인벤토리를 **읽기만** 한다. 공격을 실행하지 않으므로 이 정책의 사전 승인 대상이 아니라고 판단한다 ⚖️. 공격 단계를 실제로 실행할 일이 생기면 허용 서비스 목록 안에서만 하고, 목록 밖 서비스(IAM 등)는 AWS Support에 문의한 뒤에만 한다. 다른 제공자는 쓰지 않는다.
  - **랩 비용 추정** 📐 (추정치, AWS 공식 온디맨드 가격 데이터, us-east-1 Linux, 데이터 게시일 2026-11-24, 조회일 2026-11-29). 가정: 시나리오 1개 = EC2 2대 × 72시간(자동 파기 상한), 월 10개 시나리오.

    | 인스턴스 | 시간당 단가 | 시나리오당 (2대 × 72 h) | 월 10개 시나리오 | 월 상한 USD 50 대비 |
    |---|---|---|---|---|
    | t3.micro | USD 0.0104 | USD 1.50 | USD 15.0 | 30% |
    | t3.small | USD 0.0208 | USD 3.00 | USD 30.0 | 60% |
    | t3.medium | USD 0.0416 | USD 5.99 | USD 59.9 | **초과** → 시나리오 수를 8개 이하로 제한 |

    EBS, 공용 IPv4, NAT 게이트웨이, RDS 등 시나리오별 추가 리소스는 포함하지 않았다. 이 값은 추정치다. 첫 시나리오(파일럿)를 배포해 Cost Explorer 실측값으로 갱신한 뒤에야 나머지를 배포한다.
  - 랩 자격 증명은 저장소에 두지 않는다.
- **결과 해석 경고**: 합성 환경 결과를 특정 조직의 실제 위험 수치로 제시하지 않는다. 보고서 첫머리에 "합성 진리 그래프 기준" 문구를 넣는다.

## 14. 위험, 한계와 타당성 위협

| 위협 | 설명 | 대응 |
|---|---|---|
| **구성적 결정성** (B-01) | ρ = η = 0이면 그래프 방법의 이득은 f_on이 거의 결정한다 | 완전 관측은 상한 참조로만 사용, f_on 스윕, 규칙 불일치 η, 기준 조건 노이즈에서 확증 검정, Δ_filter/Δ_order 분해(§6.1, §7.2, §9.5) |
| **남는 순환성** | R\*와 R̂가 같은 규칙 문법과 대부분의 규칙을 공유한다. 생성기가 만들 수 없는 공격 유형은 어떤 조건에서도 나타나지 않는다 | 한계로 명시. RQ5a 평가 세트로 규칙 표현력 점검 |
| **시간 누수** (B-02) | 현재 데이터로 과거 관측을 재구성하면 미래 정보가 섞인다 | 시점 스냅샷 원칙, NVD 비사용, 누수 검사 테스트(§6.3, §10.1) |
| 합성 환경 현실성 | 파라미터 분포에 실증 근거가 약함 | 민감도 분석, 파라미터 공개, 조건부 결론 형태, "현실 대표성" 주장 금지 |
| 층화 추출의 영향 | 양성 과대 추출로 효과 크기 절대값이 바뀜 | 포함 확률 기록, 균등 추출 민감도(§6.3) |
| KEV 편향 | KEV는 특정 벤더·제품에 치우치고 등재가 지연되며, 항목이 삭제되기도 함 | yᵥ를 진리 성분 하나로만 사용, T-B 변형, 삭제 처리 규칙과 민감도 |
| EPSS 모델 변경 | 버전 전환 시 점수 이동 | t₀ 관측을 한 모델 버전으로 고정, 버전 기록. 현재 데이터로는 Δ = 180이면 v4 구간만 가능(§6.3) |
| CVSS 버전 혼재·결측 | t₀ = 2025-04-01 풀에서 v4.0 2.0%, v3.1 28.7%, v3.0 5.0%, 결측 64.4% ✅, CISA-ADP 소급 보강 | t₀ 스냅샷 기준 "가용한 최신 Base" 규칙, 결측 규칙(§9.2), 출처 컨테이너 기록, 버전별 층화 보고, CVSS 보유 풀 민감도 |
| 영향 유형 휴리스틱 오류 | 벡터·CWE로 효과를 추론하면 오분류 | 2인 독립 라벨링 κ, 오분류 주입 민감도 |
| 독립성 가정 | 간선 성공 독립 가정은 비현실적일 수 있음 | T-A-corr를 v0.3 결과 공개에 포함 |
| 비부분모듈성 | 탐욕법에 근사 보장이 없음 | O-exact와 비교(소형), NG > 1 그대로 보고 |
| 계산량 | 나이브 탐욕은 실행 불가 | §9.6 설계, v0.2 실측, 근사 손실 보고 |
| 연구자 자유도 | 기준선·하이퍼파라미터를 결과를 보고 조정 | 사전 등록 태그, 보정 시드 분리, 조정 대칭성, 변경 기록 |
| 연구자 지식 누수 | 규칙 작성자가 랩 정답을 미리 앎 | 규칙 동결, 노출 기록, 개발/평가 세트 분리(§6.5) |
| 일반화 범위 | AWS 유사 IAM 의미론 하나 | 결론 범위 명시. 다른 제공자 프로파일은 로드맵 |
| 방어자에게 주어진 공격자 정보 (v0.2) | 방어자 그래프 Ĝ는 진입점 집합과 π를 그대로 받는다. 어느 신원의 키가 유출되었는지도 포함된다. 실제 방어자는 이를 모른다 | 그래프 방법에 유리한 정보로 명시. 유출 키를 "모든 키 보유자에 대한 사전 분포"로 바꾼 조건을 v0.3 민감도로 검토 |
| 단일 t₀ (v0.2) | 모든 v0.2 결과는 t₀ = 2025-04-01 하나다 | 반복 t₀ 매니페스트(§6.3)는 사전 등록 전 과제 |

## 15. 로드맵

### v0.1: 스키마, 시점 데이터, 기준선
- 그래프 스키마 v0, TrueGraph/ObservedGraph 분리, 정보 흐름 검사 테스트, `.pre-commit-config.yaml`.
- `fetch`: KEV git 커밋 스냅샷, cvelistV5 일일 zip, EPSS 일자 파일. t₀/t₀+Δ 매니페스트, sha256 검증.
- `signals.build(as_of)`와 **누수 검사 테스트**.
- CVE 풀 층화 추출, yᵥ와 삭제 처리, 환경당 L1/L2 분포 보고.
- CVE 영향 유형 분류표 v0 동결 → 2인 독립 라벨링.
- 소형 생성기(`small-startup`), 규칙 R1~R8, 비트셋 몬테카를로 평가기, RR@k·AURRC.
- 기준선 `B-random`, `B-cvss`, `B-epss`, `B-kev-cvss`, `B-combo`.
- 선행 연구 조사(§5), §16 미확인 항목 중 라이선스 항목 해소.
- **DoD**: `asset-graph run experiments/e1-small.yaml` 한 번으로 기준선 예산 곡선이 나오고, 같은 커밋에서 다시 실행하면 같은 해시가 나온다. 누수 검사 테스트가 CI에서 돈다.

#### v0.1 구현 상태 (2026-11-29)

| 항목 | 상태 | 비고 |
|---|---|---|
| 그래프 스키마 v0, TrueGraph/ObservedGraph 분리, 정보 흐름 검사 테스트, pre-commit | ✔ 구현 | `tests/test_information_flow.py`(AST import 검사) |
| `fetch`(KEV 커밋, cvelistV5 일일 zip, EPSS 일자 파일), 매니페스트, sha256 검증 | ✔ 구현 | 실데이터 4개 파일 내려받기와 체크섬 일치 확인 |
| `signals.build(as_of)`, 누수 검사 테스트 | ✔ 구현 | |
| CVE 풀 층화 추출, yᵥ, 삭제 처리 (a), L1/L2 분포 보고 | ✔ 구현 | 삭제 (b) 개수 보고는 v0.2(§6.3). 포함 확률은 근사값만(§6.3) |
| 민감도 조건 "CVSS 보유 CVE만" 풀(§6.3) | ✔ 구현 | `experiments/e1-small-cvss-only.yaml`(검토 M-03) |
| 민감도 조건 "삭제 (a) 항목을 풀에서 뺀" 풀(§6.3) | · 미구현 | v0.2. 실데이터 t₀ = 2025-04-01, Δ = 180에서는 해당 항목이 0건이라 결과가 기준 조건과 같다(`kev_deleted_total` 0) |
| 균등 추출 민감도 조건 | · 미구현 | v0.2 |
| CVSS 결측 처리 민감도(`B-cvss-na-random`, `B-cvss-na-median`), CVSS 유무별 경로 위 비율, 층별 영향 유형 분포 | ✔ 구현 | 검토 M-03·M-04. 설계에 없던 보고 항목을 추가 |
| CVE 영향 유형 분류표 | ✔ 구현(1인 작성, `impact-v0.1`) | **2인 독립 라벨링은 사람 작업이라 미완료**. 검토 M-04로 `auth_rce`·`client_exec`를 추가했다(§8.3). 라벨링 결과에 따라 다시 바뀔 수 있다 |
| `small-startup`, 규칙 R1~R8(+R1c, IMPLY, EXPOSE), 비트셋 몬테카를로, RR@k·AURRC | ✔ 구현 | 규칙 해석기 대신 Python 구현(§8.3 메모) |
| 진리 모델 T-A | ✔ 앞당겨 구현 | 원래 v0.2. 계수는 임시값이며 v0.2 사전 등록에서 고정 |
| 기준선 5종 | ✔ 구현 | |
| RR@k·AURRC 몬테카를로 표준오차(§7.1) | ✔ 구현 | 공통 난수 위의 비율 추정량, 델타 방법. 반복 표본의 실제 편차와 20% 안에서 맞는지 테스트(검토 m-08) |
| CI(비밀값 없는 job, 3.12/3.13/3.14, 결과 해시 비교) | ✔ 워크플로 구현 | 원격 실행은 커밋 `060b24f`~`4f02934`에서 린트 오류로 실패. `fb65b29`에서 수정. 수정을 포함한 커밋 `2a89065`의 원격 CI는 세 job 모두 성공(메인 세션이 Actions에서 확인, 2026-11-30). Linux 결과 해시와 macOS 값의 일치는 미확인 |
| 선행 연구 체계적 조사(§5) | · 미완료 | 문헌 선정 기준 미정. v0.2 |
| §16 라이선스 항목 | 일부 해소 | NVD 이용 약관 등 남음(§16) |
| 여러 t₀ 반복 | · 미구현 | v0.1은 t₀ = 2025-04-01 하나 |

**DoD 확인** (2026-11-29, Apple Silicon 노트북 1대, Python 3.12):
- `asset-graph run experiments/e1-small.yaml`이 실데이터 스냅샷으로 끝까지 돈다. 환경 200개, 제외 0개. 첫 실행 22.9초(최대 메모리 약 0.58 GB), 캐시 사용 재실행 7.0초.
- 두 번 실행한 `results.json`이 바이트 단위로 같다(sha256 `709229cb2581a4a0…`).
- **정정 (구현 검토 M-02)**: 위 확인 당시(커밋 `4f02934`) "누수 검사 테스트가 CI에서 돈다"고 적었으나 사실이 아니었다. 커밋 `060b24f`에 들어간 린트 오류 때문에 GitHub Actions의 세 job이 모두 테스트 전에 실패했다. 따라서 그 시점에 DoD의 CI 항목은 충족되지 않았다. `fb65b29`에서 고쳤고, CI의 린트 단계를 로컬에서 그대로 실행해 통과를 확인했다. 그 뒤 커밋 `2a89065`의 원격 CI는 Python 3.12/3.13/3.14 세 job 모두 성공했다(메인 세션 확인, 2026-11-30).
- 첫 구현에서는 이 실행이 3시간 넘게 끝나지 않았다. 원인은 cvelistV5 릴리스 안쪽 `cves.zip`이 deflate 압축이라 앞으로만 읽을 수 있는데, 레코드를 이름 순서로 읽어 레코드마다 압축 해제를 처음부터 다시 했기 때문이다(레코드 300건에 79초). 물리 순서로 읽고 결과를 ID로 정렬하도록 고쳤고 회귀 테스트를 추가했다. 이 수정 전에는 DoD를 충족하지 못했다.
- 기준선 결과(AURRC 평균, 커밋 `4f02934`): B-cvss 0.388, B-kev-cvss 0.383, B-combo 0.273, B-epss 0.165, B-random 0.062. 임시 계수 T-A와 프로파일 하나의 결과이며 판정 근거로 쓰지 않는다(통계 검정은 v0.2).

**구현 검토 반영 후 재실행** (2026-11-29, 커밋 `df07787`, 같은 기기): 분류표 `impact-v0.1`, `truth` 스트림 분리, 민감도 방법 2종 추가로 결과가 바뀌었다. 첫 실행 29.6초, 캐시 재실행 13.2초. 두 번 실행한 `results.json`이 같다(sha256 `80c9204a9d52ed9c…`).
- AURRC 평균, 전체 풀: B-cvss 0.410, B-kev-cvss 0.410, B-cvss-na-median 0.387, B-combo 0.282, B-cvss-na-random 0.218, B-epss 0.153, B-random 0.062.
- 같은 지표, CVSS 보유 풀(`e1-small-cvss-only`, sha256 `597ae164e81175ff…`): B-kev-cvss 0.155, B-cvss 0.154, B-combo 0.145, B-epss 0.090, B-random 0.028.
- 경로 위 비율: CVSS 있음 32.5%(4,440/13,665), CVSS 없음 0.7%(155/22,245). 경로 위 인스턴스의 96.6%가 CVSS를 가진다.
- 해석: 전체 풀에서 B-cvss가 B-epss를 크게 앞서는 것(0.257)의 대부분은 "CVSS 결측은 맨 뒤" 규칙이 경로 밖 인스턴스를 거르는 효과다. 결측을 무작위 위치에 넣으면 B-cvss는 0.218로 떨어지고, CVSS 보유 풀에서는 차이가 0.064로 줄어든다(검토 M-03). 이 두 조건을 같이 보고하지 않은 v0.1 비교는 기준선 우열의 근거가 아니다.

### v0.2: 그래프 방법, 계산 실측, 사전 등록
- `G-reach`, `G-exposure-hop`, `G-privesc`, `G-greedy`, `O-greedy`, `O-exact`.
- 진리 모델 T-A/B/C, 관측 노이즈와 규칙 불일치, f_on 제어.
- NG@k(합의 비율), Δ_filter/Δ_order, PCR@k, P@k, WPR@k.
- §9.6 계산 예산 실측과 갱신.
- 예비 실험(시드 2000~2029)으로 검정력을 확인한 뒤 **사전 등록 태그 `prereg-v1`**을 만든다.
- **DoD**: 사전 등록 문서와 태그가 있고, 실측 계산 예산표가 있다.

#### v0.2 구현 상태 (2026-11-30)

| 항목 | 상태 | 비고 |
|---|---|---|
| `G-reach`, `G-exposure-hop`, `G-privesc`, `G-greedy`, `O-greedy`, `O-exact` | ✔ 구현, 실데이터로 실행 | v0.3 항목 `G-centrality`, `G-mincut`, `G-factor` 8셀, `B-exposure`도 앞당겨 구현 |
| 진리 모델 T-A/B/C | ✔ 구현, 실행 | T-A-corr는 v0.3 |
| 관측 노이즈와 규칙 불일치 | ✔ ρ_miss, ρ_spur, η_hidden, η_false | ρ_stale 미구현(§6.6 메모) |
| f_on 제어 | · 미구현 | 측정만 |
| 프로파일 3종 | ✔ 구현 | v0.3 항목을 앞당김. `multi-account-large`는 시간 측정 표본 3개 환경만 |
| NG@k, Δ_filter/Δ_order, PCR@k, P@k, WPR@k | ✔ 구현 | NG의 CI, ΔEffort는 미구현 |
| 통계·판정 규칙 | ✔ 구현(§7.7 메모) | |
| §9.6 계산 예산 실측 | ✔ 아래 표 | |
| 예비 실험(시드 2000~2029)과 검정력 | ✔ `pilot-mid`, `pilot-mid-sweep` | 검정력 결과는 `docs/prereg/prereg-v1.md` §6 |
| 사전 등록 문서 | ✔ 초안 | **태그 `prereg-v1` 없음**: 소유자의 검토·서명 필요. 그래서 **v0.2 DoD는 충족되지 않았다** |
| τ_e·κ 보정 | · 미구현 | 모든 결과가 "조정 없음"(§9.2 메모) |
| 균등 추출 민감도 | ✔ 구현, 실행(`e1-small-uniform`, 커밋 `8119006`) | 환경당 L1 0.5%, L2 0.03%. Δ_filter 0.190, Δ_order 0.005(README) |
| 영향 유형 2인 라벨링 | · 도구만 구현 | 사람 작업, 미완(`docs/labeling-guide.md`) |
| 여러 t₀ | · 미구현 | |

**실측 계산 예산** (Apple Silicon 노트북 1대, Python 3.12, 단일 프로세스, 실데이터 풀, 기준 노이즈. small은 커밋 `d871e4b`, mid·large는 구현 검토 v0.2 수정 후 `52aeab7`·`ebb6302` 재실행 값. 실행마다 10~30% 달라진다):

| 프로파일 | VulnInstance / 간선(평균) | 후보 \|C\| Ĝ / G\* | M_sel, K_g | G-greedy 환경당 | O-greedy 환경당 | 환경당 전체 | 설계 추정(1방법 환경당) |
|---|---|---|---|---|---|---|---|
| small-startup | 180 / 161 | 19 / 25 | 512, 20 | < 0.02 s | < 0.02 s | 0.8 s (방법 23개 + 오라클 2종 + 평가) | ~2 s |
| mid-enterprise | 2,019 / 1,631 | 197 / 269 | 512, 20 | 2.1 s | 3.3 s | 11.5 s | ~100 s |
| multi-account-large | 19,161 / 31,428 | 1,777 / 2,673 | 128, 10 | 136 s | 213 s | 427 s | ~1,250 s |

- small·mid는 추정보다 1~2 자릿수 빠르다. 전파를 벡터화하고 후보 여러 개를 단어 축으로 쌓아 한 번에 전파했기 때문이다(§9.6 2항). 확증 실험 `confirm-mid`(N = 200)는 약 30분, `confirm-mid-sweep`은 약 45분으로 추정한다 📐(예비 실험 시간 × 200/30).
- `multi-account-large`: 3개 환경 1,282초, 최대 RSS 1.35 GB. 설계 추정(1방법 환경당 ~1,250 s)보다 작지만, 환경당 전체 427 s이므로 설계의 N = 30은 약 3.6시간 📐이다. 30분 실행 상한 때문에 v0.2에서는 3개 환경만 돌렸고, v0.3에서 N = 30을 돌렸다(실측 4.2시간, "v0.3 구현 상태"). 예산 K = 50은 인스턴스 약 19,000개의 0.3%라서 오라클도 AURRC 0.005에 그친다. 이 프로파일의 비교에는 K를 인스턴스 수에 비례해 늘리는 조건이 필요하다(v0.3 검토).
- Rust 확장은 필요하지 않다고 판단한다(실측이 추정보다 작다).

**v0.2 결과 요약** (모두 탐색 또는 예비 결과. 확증 판정 아님. 상세는 README "v0.2 실측 결과"):
- `small-startup`(평가 시드 0~199): 그래프 방법의 이득은 대부분 Δ_filter다(E0 0.240, 기준 노이즈 0.178; Δ_order 0.037, 0.011). §6.1이 예고한 구성 효과와 맞는다.
- `mid-enterprise` 예비(N = 30): H1 대비(G-greedy − B-combo, RR@10) HL 0.025, LB 0.012로 여유 0.10에 한참 못 미친다. ρ_miss 스윕의 D(ρ)는 0.072에서 0 근처로 내려가고 첫 교차 ρ\* = 0.79, CI [0.59, ∞)다.
- H3 형식(구현 검토 v0.2 M-01·M-02 수정 후): small 기준 노이즈에서 ME_reach 0.152 > ME_privesc 0.003이지만 ME_hop 0.161이 더 크고 IE_reach×privesc = −0.008이라 "지지 안 됨". mid 예비도 같은 방향(0.007 / 0.001 / 0.016 / −0.001). 수정 전 값(ME_reach 0.017)은 (0,0,0) 셀의 정의 오류 때문이었다.
- 생성기 건전성 점검 S1(T-C에서 B-combo > B-cvss)은 실패했다(B-cvss − B-combo 0.129 [0.113, 0.145]). §2.3에 따라 진리 모델은 바꾸지 않았다.
- p̂를 EPSS로 만든 `G-greedy`는 유형별 고정값을 쓴 `G-greedy-noepss`보다 모든 조건에서 낮다.

### v0.3: RQ1·RQ2 확증
- 프로파일 3종, 다계정·역할 위임, 비밀 노출.
- `G-centrality`, `G-mincut`, `G-factor` 8셀, `T-A-corr`.
- E0, E1, E1-fon, E1-eta, E2 실행. H1·H3 판정(§2.2).
- **DoD**: 판정표와 조건부 결론이 공개되고, 독립·상관 변형 결과가 함께 보고된다.

#### v0.3 구현 상태 (2026-12-02)

저장소 소유자가 v0.3의 목표를 "실제 사용 가능한 동작 수준"으로 바꿨다. 그래서 위 계획(RQ1·RQ2 확증)은 v0.3에서 하지 않았고, 대신 실사용 모드(§18)를 만들었다. 확증 실험은 여전히 사전 등록 태그 `prereg-v1`(소유자 서명) 뒤에만 한다.

| 항목 | 상태 | 비고 |
|---|---|---|
| 실사용 모드 `triage`(§18) | ✔ 구현, kind 실사용 검증 | 원격 클러스터·실제 AWS 계정 미검증 |
| CycloneDX SBOM 입력(v0.4 계획) | ✔ triage 입력으로 앞당김 | 연구 경로(합성 환경)에는 쓰지 않음 |
| 실행 이어 가기(`run --resume`) | ✔ | 환경별 체크포인트. 이어 간 실행과 끊김 없는 실행의 results.json이 같음(테스트) |
| `multi-account-large` N = 30 | ✔ 실행(탐색) | `experiments/large-n30.yaml`, 시드 2000~2029, 15,297초(약 4.2시간), 최대 RSS 1.35 GB. 아래 요약 |
| T-A-corr, f_on 제어, E1-fon/E1-eta/E2, H1·H3 확증 | · 미구현·미실행 | 사전 등록 태그 대기 |

**`multi-account-large` N = 30 결과** (탐색 전용, 확증 아님. 커밋 `846ba24`, 결과 해시 `11e727f9…`, 실데이터 풀 cve5@2025-04-01·epss@2025-03-31, 기준 노이즈, M_sel = 128, K_g = 10, K = 50):
- 규모(환경 평균): VulnInstance 19,316, 간선 32,951, 후보 \|C\| Ĝ 2,074 / G\* 2,762. 환경당 G-greedy 165 s, O-greedy 246 s, G-mincut 2.5 s, 나머지 방법 < 0.2 s.
- AURRC 평균: O-greedy 0.0091, G-greedy 0.0010, G-centrality 0.00087, G-mincut 0.00085, G-exposure-hop 0.00084, B-exposure 0.00055, G-privesc 0.00022, B-kev-cvss 0.00011, G-reach 0.00006, B-combo 0.00006, B-cvss 0.00006, B-epss 0.00005, B-random 0.00001.
- 쌍대 차(HL, BCa95): Δ_filter(G-reach − B-combo) 0.0000 [0.0000, 0.0000], Δ_order(G-greedy − G-reach) 0.0005 [0.0003, 0.0010]. 순서 효과는 일관되지만(Cliff δ 0.94) 절대 크기가 작다.
- 해석: v0.2 3개 환경에서 본 것과 같다. K = 50은 인스턴스의 0.3%라 오라클도 위험의 1% 미만만 줄인다. 이 프로파일에서 방법 간 차이를 의미 있게 보려면 K를 인스턴스 수에 비례해 키우는 조건이 필요하다(v0.4 후보).
- 재현성: 시드 2000~2002의 환경별 결과는 v0.2 `large-sample`(구현 검토 수정 후 `ebb6302`) 결과와 값이 같다. 실행은 중단 없이 끝나서 `--resume`은 이 실행에서 쓰이지 않았다(이어 가기는 테스트로만 확인).
- 결과 파일의 `asset_graph_version`은 0.2.0이다(버전 올리기 전 커밋 `846ba24`에서 실행).

### v0.4: RQ3와 입력 확장
- E3(ρ_miss 격자, ρ_spur, ρ_stale), H4 판정, ρ\* CI.
- CycloneDX SBOM 입력, Cartography 내보내기 가져오기(선택).
- 설정 조치를 포함한 확장 조치 공간, 비용 예산.
- **DoD**: D(ρ) 곡선과 ρ\* CI가 보고된다.

### v0.5: 준-외적 타당성
- 규칙 동결 태그 `rules-freeze-1`, 노출 기록 확정.
- 클라우드 제공자 정책 확인 → 랩 런북 → 평가 세트 랩에서 RQ5a·RQ5b.
- 생성기 파라미터 민감도(E5).
- **DoD**: 개발/평가 세트별 PathRecall, 랩 PCR@k 방향 비교, 결론의 모델 의존성 표.

### v0.6~v0.9: 확장성과 안정화
- rustworkx 경로, 10⁶ 노드 벤치마크(E4), 근사 방법(K_g, M_sel) 손실 측정.
- 보고서 HTML, 결과 비교 도구, 우선순위 방법 플러그인 제출 인터페이스.
- 공개 피드백을 반영해 지표 정의를 동결한다. 사전 등록 이후 변경은 모두 `CHANGES.md`에 남긴다.
- v5 EPSS 구간 반복(Δ = 90, t₀ ∈ [2026-06-15, 2026-08-31]). Δ = 180은 데이터가 쌓이면 진행한다.

### v1.0: 동결과 공개
- 벤치마크 사양 동결(데이터 스냅샷, 생성기 버전, 진리 모델, 규칙, 지표, 시드). 이름 `asset-graph-bench-1.0`.
- 기준 결과와 기술 보고서, CITATION.cff, 결과 아카이브(DOI 서비스 검토 ⚠️).
- **DoD**: 외부 사용자가 문서만으로 새 우선순위 방법을 추가하고 같은 조건의 점수를 얻을 수 있다.

## 16. 사실 확인 로그

확인일: 2026-11-29(v0 작성, 같은 날 v1 재확인, 같은 날 보강 재확인), v0.2 항목은 2026-11-30. 방법:
- GitHub REST API: `gh api repos/<repo>`의 `license.spdx_id`와 `pushed_at`, `/license` 원문, `/releases`, `/contents`, `/commits?until=`.
- 원본 데이터: KEV 현재판과 과거 커밋 JSON 비교, ATT&CK `enterprise-attack-20.1.json` 파싱.
- 공식 웹페이지 열람: first.org, api.first.org, ecma-international.org(1판 PDF 포함), cwe.mitre.org, cisa.gov, cncf.io, aws.amazon.com, cos.io. 원 페이지가 사라진 경우 Wayback Machine 보관본.
- 서지: Crossref API, arXiv 메타데이터.
- 원본 데이터 집계: cvelistV5 일일 스냅샷 2개(2025-03-31, 2025-09-27 자정판)를 내려받아 직접 집계.
- 웹 검색.

| 항목 | 결과 | 상태 |
|---|---|---|
| cisagov/kev-data 라이선스 | CC0 1.0 (로고·인장 사용 불가 문구 포함) | ✅ |
| KEV JSON 필드와 판 | 필드 12개, `catalogVersion` 2026.11.27, 1,808건 | ✅ |
| KEV 과거 스냅샷 | 커밋 `d6971759`(2025-06-01 직전) = catalogVersion 2025.05.22, 1,352건 | ✅ |
| KEV 삭제 사례 | CVE-2025-4664: 위 과거판에 있고 현재판에 없음(이 구간의 유일한 삭제) | ✅ |
| KEV git 이력 시작 | 첫 커밋 2025-01-27 "Initial commit" | ✅ |
| KEV 180일 신규 등재 수 | t₀ 2025-06-01/09-01/12-01 → 113/123/143건, 오래된 CVE(연도 ≤ t₀−2) 31/28/29건 | ✅ (현재판 `dateAdded`로 계산) |
| 같은 기간 공개 CVE 총수 | t₀ = 2025-04-01: 풀 272,405건, [t₀, 2025-09-28) 신규 공개 23,131건, 같은 구간 KEV 신규 105건 중 t₀ 관측 가능 38건(≈1.4 × 10⁻⁴) | ✅ (직접 집계) |
| EPSS 정의 | 공개된 CVE가 향후 30일 내 실제 악용될 확률 | ✅ |
| EPSS 모델 버전 | v1 2021-04-14, v2 2022-02-04, v3 2023-03-07, v4 2025-03-17, v5(v2026.06.15) 2026-06-15 | ✅ (first.org/epss/data) |
| EPSS 파일 주석 | 2022-02-04 이후 파일만 `#` 모델 버전 주석, v1 파일은 없음 | ✅ |
| epss_scores README의 버전 목록 | v4까지만 기재(v5 없음) | ✅ |
| EPSS 생성 주체와 일일 URL | Empirical Security 생성, `epss.empiricalsecurity.com/epss_scores-current.csv.gz` | ✅ |
| EPSS 귀속·저작권 | FAQ "Attribution is requested…", 구체 문구 없음, 사이트 "All Rights Reserved" | ✅ / ⚖️ 재배포 |
| empiricalsec/epss_scores 라이선스 | API상 없음 | ✅ (없음을 확인) / ⚖️ |
| EPSS API 날짜 파라미터 이름 | `date=YYYY-MM-DD`(2021-04-14부터). 문서 원문과 실제 호출로 확인 | ✅ (api.first.org/epss) |
| CVE Program ToU | "CVE Usage" 조항: 영구·무상·취소 불가 저작권 라이선스, MITRE 저작권 표시와 라이선스 재현 조건 | ✅ (CVEProject/cve-website `TermsOfUse.vue` 원문) |
| MITRE 저작권 표시의 정확한 문구(CVE) | "Copyright © 1999-YYYY, The MITRE Corporation. CVE is a trademark and the CVE logo is a registered trademark of The MITRE Corporation." | ✅ (`cve-website` `FooterModule.vue`) |
| cvelistV5 일일 스냅샷 | `YYYY-MM-DD_all_CVEs_at_midnight.zip` 릴리스 자산. 2025-06-01 태그 존재 확인 | ✅ |
| cvelistV5 ADP 컨테이너 | CVE Program 컨테이너, CISA-ADP(Vulnrichment)의 CVSS·CWE·CPE 보강, 2024-02까지 소급 | ✅ (README) |
| 과거 일일 릴리스의 가용성 | 설계에 필요한 날짜 11개 태그 모두 존재(2024-06-01~2026-06-29), 크기 0.30~0.54 GB. 보존 정책 문서는 없음 | ✅ 필요한 날짜 / ⚖️ 장래 보존 |
| NVD API 약관·속도 제한 | nvd.nist.gov/developers/terms-of-use가 자동 요청을 Cloudflare로 차단해 열람하지 못했다. 설계에서 NVD를 제외했으므로 영향 없음. NVD 사용을 다시 검토할 때만 브라우저로 확인한다 | ⚠️ (해당 없음, 확인 시점: NVD 재도입 검토 시) |
| CVSS 현재 버전·문서 버전 | 4.0, 1.2 | ✅ |
| CVSS v4.0 Version History | 2023-11-01 v1.0 "Initial Publication", 2023-11-09 v1.1, 2024-06-18 v1.2 "Corrected None metric in Section 2.2.3 Table 7" | ✅ (명세 HTML 원문) |
| CVSS v4.0 명명 규칙 | CVSS-B/BT/BE/BTE | ✅ |
| Exploit Maturity X = A | Table 12 원문 "equivalent to Attacked (A) for the purposes of the calculation of the score by assuming the worst case" | ✅ |
| CycloneDX 명세 | 최신 스키마 1.7, 최신 릴리스 1.7.2(2026-09-17), Apache-2.0 | ✅ |
| ECMA-424 2판 | 2025-12, "defines the CycloneDX v1.7" | ✅ (Ecma 페이지) |
| ECMA-424 1판의 CycloneDX 버전 | 1판 PDF §1: "defines the CycloneDX v1.6" | ✅ (Ecma 1판 PDF) |
| MITRE ATT&CK | STIX v20.1(2026-11-05), 라이선스와 저작권 표시 문구 | ✅ |
| ATT&CK 기법 13개(§8.3) | v20.1에서 모두 유효, 이름 일치 | ✅ |
| Cartography | Apache-2.0, cartography-cncf로 이전(lyft 리다이렉트), 0.145.0 | ✅ |
| Cartography의 CNCF 단계 | 2024-08-23 Sandbox 수준으로 채택 | ✅ (cncf.io 프로젝트 페이지) |
| BloodHound CE / Legacy / SharpHound | Apache-2.0 v9.10.1 / GPL-3.0(마지막 푸시 2026-03-02) / GPL-3.0 | ✅ |
| MulVAL 코드 | `risksense/mulval` LICENSE 원문 GPL-3.0 or later, Argus Cybersecurity Lab, KSU | ✅ (미러) |
| MulVAL 원 배포처 라이선스 | KSU 라이선스 페이지 보관본(2021-06-24): GPL v3 or later, Argus Cybersecurity Lab | ✅ (Wayback 보관본) |
| PMapper | AGPL-3.0, 마지막 푸시 2024-08-02 | ✅ |
| awspx | GPL-3.0, ReversecLabs로 이전, 마지막 푸시 2022-10-04 | ✅ |
| Cloudsplaining, CloudMapper, CloudGoat | BSD-3-Clause | ✅ |
| iam-vulnerable | MIT | ✅ |
| Stratus Red Team, Prowler, rustworkx, mitreattack-python, cyclonedx-python-lib | Apache-2.0 | ✅ |
| NetworkX | BSD-3-Clause, 3.7(2026-09-21) | ✅ |
| python-igraph / pydantic | GPL-2.0 / MIT | ✅ |
| FIRST cvss-v4-calculator / RedHat cvss | BSD-2-Clause / LGPL-3.0 | ✅ |
| uv | Apache-2.0 또는 MIT 중 선택(README "at your option") | ✅ |
| MulVAL 논문 서지 | USENIX Security 2005, Ou·Govindavajhala·Appel | ✅ |
| Sheyner 외 2002, EPSS 논문 서지 | DOI 10.1109/SECPRI.2002.1004377, 10.1145/3436242, 10.1093/cybsec/tyaa015, 10.1109/EuroSPW59978.2023.00027 | ✅ (Crossref) |
| CISA SSVC 버전, CWE 라이선스·버전 | SSVC: CISA Guide(PDF), SEI 백서 v2.0, `CERTCC/SSVC` 2026.10.0, 문서 CC BY-NC 4.0. CWE: List Version 5.0, ToU 비독점·무상 라이선스 | ✅ / ⚖️ SSVC 비상업 조건 |
| Neo4j Community 라이선스 | `neo4j/neo4j` GPL-3.0(필수 의존성 아님) | ✅ |
| NumPy·Python 고정 버전 | NumPy 2.5.5(requires-python ≥ 3.12), PyYAML 6.0.4, Python 3.12~3.14. `pyproject.toml`과 `uv.lock`에 고정 | ✅ (PyPI JSON, 2026-11-29) |
| EPSS 스냅샷 URL 고정 | `empiricalsec/epss_scores`에서 `2025/epss_scores-2025-03-31.csv.gz`를 건드린 커밋은 `ca26ecd7`(2026-02-03, 백필) 하나다. 그 커밋 URL로 받은 파일의 sha256이 매니페스트 값과 같다 | ✅ (GitHub API와 직접 내려받기, 2026-11-29) → 매니페스트 URL을 커밋으로 고정(검토 m-09) |
| 분류표 변경 전후 KEV(t₀) `other` 비율 | `impact-v0` 377/1,312(28.7%), `impact-v0.1` 201/1,312(15.3%) | ✅ (실데이터 직접 계산) |
| cvelistV5 일일 릴리스 안쪽 `cves.zip` 압축 방식 | deflate(compress_type 8), 압축 해제 크기 464,330,022바이트, 레코드 287,804개 (`2025-03-31_all_CVEs_at_midnight.zip.zip`) | ✅ (파일 직접 확인) → 읽기 순서 수정 |
| EPSS t₀ 날짜 파일의 채점 시각 | `epss_scores-2025-04-01.csv.gz`: `score_date:2025-04-01T12:55:00Z`, 전날 파일 `2025-03-31T12:55:00Z` | ✅ (파일 직접 확인) → §6.3 규칙 갱신 |
| CVE 풀의 CVSS 버전 비율 | t₀ = 2025-04-01: v4.0 2.0%, v3.1 28.7%, v3.0 5.0%, 결측 64.4%. 관측 가능 양성 38건 중 18건 결측 | ✅ (직접 집계) |
| 그래프 기반 vs 점수 기반 동일 예산 비교 선행 연구 | 예비 검색으로 2편 발견(Future Internet 2026, arXiv:2611.24983). 서지는 ✅, 내용은 원문 미열람 | ⚠️ 체계적 조사는 v0.2 |
| 클라우드 제공자 정책 | AWS: 허용 서비스 목록은 사전 승인 없이 보안 평가 가능, 금지 활동 목록 있음. 인벤토리 읽기만 하는 RQ5는 승인 대상 아님으로 판단 | ✅ 정책 원문 / ⚖️ 해석 |
| 랩·계산 비용 | AWS 공식 온디맨드 가격(us-east-1, 게시 2026-11-24): t3.micro 0.0104, t3.small 0.0208, t3.medium 0.0416, c7g.4xlarge 0.580, c7i.4xlarge 0.714 USD/h. 추정표는 §9.6, §13 | ✅ 단가 / 📐 사용량 가정 |
| OSF 사전 등록 | 서비스 존재 ✅(cos.io). 자유 형식 템플릿·무료 여부는 2차 출처 | ⚠️ (확인 시점: v0.2 사전 등록 직전) |
| SciPy 고정 버전과 라이선스 | 1.18.1(2026-08-21 업로드, Python 3.12~3.15 분류자). 배포 `LICENSE.txt` 본문 BSD-3-Clause, 휠에 GCC 런타임 "GPL-3.0-or-later WITH GCC-exception-3.1" 동봉 | ✅ (PyPI JSON, 설치된 dist-info, 2026-11-30) / ⚖️ 런타임 예외 |
| NetworkX 3.7의 Python 요구 | `requires_python` = `!=3.14.1,>=3.12` → v0.2에서 쓰지 않음 | ✅ (PyPI JSON, 2026-11-30) |
| v0.2 생성기 규모 | VulnInstance 193 / 1,966 / 19,277, 간선 168 / 1,624 / 29,274 (시드 2000, 실데이터 풀) | ✅ (직접 실행) |
| LGPL 라이브러리 import와 MIT 배포의 양립 | 일반적 해석상 가능 | ⚖️ |
| EPSS 데이터 재배포 | 정식 라이선스 없음 + "All Rights Reserved" | ⚖️ (재배포하지 않음) |

## 17. 열린 질문

1. 결과 구간 Δ: 주 조건 180일, 민감도 90일로 두었다. 90일은 양성이 더 적다. 이 균형이 적절한가?
2. KEV 스냅샷을 저장소에 포함할 것인가(CC0이므로 가능), fetch만 지원할 것인가?
3. 기본 조치를 CVE 인스턴스 패치로만 두면 RQ1의 결론 범위가 좁아진다. 설정 조치(v0.4)를 확증 가설에 넣을 것인가?
4. 기준 조건의 노이즈 수준(ρ_miss = 0.2, η = 0.1)을 더 나은 근거로 정할 수 있는가? 공개 실증 자료가 없으면 "참조 값 + 스윕"으로만 주장한다.
5. 규칙 작성자, 생성기 작성자, 영향 유형 라벨러를 분리할 인력(또는 외부 검토자)을 확보할 수 있는가?
6. k > 3의 정확 최적: AND/OR 순환을 다루는 SAA-ILP 정식화를 연구 과제로 진행할 것인가?
7. 층화 목표(L1 3%, L2 2%)를 어떤 근거로 정할 것인가? 균등 추출 결과와 크게 다르면 어느 쪽을 주 결과로 할 것인가?

## 18. 실사용 모드: triage (v0.3)

v0.3에서 저장소 소유자의 목표("테스트 목데이터 수준이 아닌 실제 사용 가능한 동작 수준")에 맞춰, 연구 라이브러리의 우선순위 방법을 **사용자 자신의 환경 데이터**에 적용하는 경로를 추가했다. 연구 결과(§2~§9)는 여전히 합성 진리 그래프 기준이고, triage 모드는 정답이 없는 실제 입력에 방법을 **적용**할 뿐 평가하지 않는다. 그래서 triage 출력은 "모델이 이 입력에서 계산한 순서"이지 위험 감소의 측정값이 아니다. §3.2의 "실제 조직 환경 스캐닝" 비범위는 이렇게 바뀐다: 도구는 사용자가 자기 환경에 돌릴 수 있지만, **저장소·예제·테스트·공개 결과에는 여전히 실제 조직 데이터를 넣지 않는다**(§13). 검증은 로컬 kind 클러스터와 공개 이미지로만 했다(§18.5).

### 18.1 입력

| 입력 | 형식 | 쓰는 정보 |
|---|---|---|
| 스캔 | Grype JSON, Trivy JSON, CycloneDX JSON(취약점 포함 가능), SPDX 2.x JSON | 이미지 식별(태그·digest), 패키지, CVE, 수정 버전, 스캐너가 쓴 CVSS·CWE(·EPSS·KEV) |
| Kubernetes | `kubectl get -o json` 또는 `asset-graph collect-k8s` | 워크로드, 이미지·실행 digest, Service/Ingress/HTTPRoute 노출, NetworkPolicy, ServiceAccount, RBAC, IRSA 주석, Secret 참조 |
| 맥락 YAML | `version: 1` (README "맥락 파일") | 중요 자산(가치, 호스트, Secret, AWS ARN, 읽는 신원), 노출 재정의, 구역과 흐름, 자격 증명 위치, 진입점 가중치 |
| AWS IAM(선택) | `aws iam get-account-authorization-details` 출력 | 사용자·역할, 정책(인라인·관리형·그룹), 신뢰 정책 |

- 이미지 대응: 스캔과 워크로드는 digest가 하나라도 같으면, 아니면 저장소+태그가 같으면 같은 이미지로 본다. 실행 중인 Pod의 `imageID`를 쓰므로 태그만 쓴 배포도 digest로 맞춘다.
- CVE가 아닌 ID(GHSA 등)는 관련 CVE가 정확히 하나면 그 CVE로 바꾸고, 아니면 "순위 없음"으로 따로 보고한다(EPSS·KEV·CVE 레코드가 CVE 키이므로).
- SBOM만 있고 취약점 데이터가 없으면 그 이미지는 "SBOM만 있음"으로 보고한다. 취약점 매칭은 스캐너의 일이다(§3.2 "취약점 스캐너 구현" 비범위 유지).
- Secret 객체의 `data`/`stringData`는 읽지 않고 버린다. 수집기는 Secret을 요청하지 않는다(§18.4).

### 18.2 그래프로 옮기는 규칙

연구 규칙(§8.3, `rules/attack-rules-v0.yaml`)과 같은 사실 이름·규칙·확률을 쓴다. 그래서 §9의 모든 방법이 그대로 돈다. 대응은 다음과 같다.

- **워크로드**: Kubernetes 컨트롤러(Deployment, StatefulSet, DaemonSet, Job, CronJob, 소유자 없는 Pod/ReplicaSet), 맥락 파일의 호스트, 그리고 어느 워크로드에도 맞지 않는 스캔(기본: 노출 없는 단독 호스트).
- **인터넷 노출**(EXPOSE): LoadBalancer·NodePort·externalIPs Service, Ingress·HTTPRoute 뒤의 Service가 고르는 Pod. 맥락 파일로 켜고 끈다. NodePort를 노출로 보는 것은 보수적 선택이다(노드가 공개되지 않은 환경이면 맥락 파일로 끈다).
- **네트워크 도달**(R8): Kubernetes 기본값은 모든 Pod 간 허용이다. Ingress 정책이 Pod를 고르면 그 정책들의 `from` 피어(podSelector, namespaceSelector)만 허용한다. 포트는 무시하고, ipBlock은 "클러스터 밖에서 오는 흐름"으로 본다. 네트워크 플러그인이 정책을 실제로 집행하는지는 확인하지 않는다. 클러스터 밖 호스트는 구역 흐름(`zones.flows`)을 따른다.
- **실행 신원**(R2): 토큰이 마운트되는 Pod(automountServiceAccountToken, Pod 설정이 ServiceAccount 설정보다 우선, 기본 true)는 자기 ServiceAccount 권한을 얻는다.
- **권한 상승**(R5 → `k8s:cluster-admin`): 클러스터 범위 바인딩이 Kubernetes 문서 "RBAC good practices"의 상승 경로(모든 동사·리소스, escalate/bind, 바인딩 생성, impersonate, nodes/proxy, CSR 승인, 승인 웹훅, 클러스터 전체 Secret 읽기, 클러스터 전체 워크로드 생성·수정, `pods/exec`·`pods/attach`, 토큰 생성)를 주면 상승으로 본다. `resourceNames`가 있는 Secret 읽기 규칙은 상승이 아니라 그 이름의 Secret 읽기로만 본다. 규칙의 `apiGroups`가 리소스의 API 그룹(또는 `*`)을 포함해야 한다(예: `metrics.k8s.io`의 `pods`는 Pod가 아니다). 주체는 ServiceAccount, `system:serviceaccounts[:<ns>]`·`system:authenticated` 그룹, `system:serviceaccount:<ns>:<name>` 사용자를 펼친다. 바인딩 생성은 어떤 역할을 묶을 수 있는지 따지지 않고 상승으로 본다(과대 근사).
- **네임스페이스 장악**: 네임스페이스 범위 바인딩이 같은 종류의 권한(워크로드 생성·수정, `pods/exec`·`pods/attach`, 토큰 생성, impersonate, 바인딩 생성, escalate/bind)을 주면 그 네임스페이스의 모든 ServiceAccount로 가는 R4 간선, 그 네임스페이스 워크로드의 코드 실행(EXEC), 그 네임스페이스 Secret 읽기가 된다.
- **코드 실행 권한**(EXEC, p = 1, triage 전용): `k8s:cluster-admin`과 네임스페이스를 장악한 신원은 해당 범위의 모든 워크로드에서 코드를 실행할 수 있다(`exec` 또는 같은 ServiceAccount·볼륨으로 Pod 생성). 그래서 `hosts`만 적은 중요 자산에도 권한 상승 경로가 닿는다(구현 리뷰 v0.3 M-04).
- **AWS**: 정책의 Allow 문만 본다. Deny, NotResource, 권한 경계, SCP, 조건은 무시한다. 따라서 실제로는 막히는 경로를 보여 줄 수 있다. 상승 판정은 `*` 또는 IAM 자기 권한 변경 동작 목록(`iam.PRIVESC_ACTIONS`: CreatePolicyVersion, Attach·Put*Policy, CreateAccessKey, AddUserToGroup, UpdateAssumeRolePolicy 등)과 PassRole + 연산 서비스(`iam.PASSROLE_COMPUTE`) 조합이며, **리소스와 무관하게** 동작이 허용되면 상승으로 본다(구현 리뷰 v0.3 M-03: 탐침 ARN 방식은 자기 ARN·그룹·관리자 역할로 좁힌 정책을 놓쳤다). 이 범위 안에서는 과대 근사지만, **목록에 없는 동작을 통한 상승은 모델에 없으므로 있는 경로를 숨길 수 있다**. 신뢰 정책이 주체를 직접 지정하면 R4, 계정 루트를 지정하면 sts:AssumeRole 권한이 있는 신원만 R4, OIDC `:sub` 조건이 `system:serviceaccount:<ns>:<name>`이면 그 ServiceAccount에서 R4(IRSA). ServiceAccount의 `eks.amazonaws.com/role-arn` 주석도 R4가 된다.
- **중요 자산**(목표): 맥락 파일의 `crown_jewels`. 도달 경로는 세 가지다. (1) `hosts` 워크로드에서 코드 실행 → 자산(새 규칙 HOST, p = 1), (2) `k8s_secrets`를 읽을 수 있는 ServiceAccount와 cluster-admin → R7, 그 Secret을 마운트한 워크로드는 호스트로 본다, (3) `aws_arns`에 대한 읽기 동작이 허용된 IAM 신원과 계정 관리자 → R7. `readers`로 임의 신원을 직접 줄 수도 있다.
- **자격 증명 위치**(R3, R1c): 맥락 파일 `credentials`가 Secret 또는 워크로드에 어떤 신원의 자격 증명이 있는지 적는다.
- **진입점**: 인터넷(노출 워크로드가 있을 때), 맥락 파일의 피싱·유출 키 신원. 가중치는 합이 1이 되도록 정규화한다.

### 18.3 그래프 구성과 방법

- **허브 사실**: 같은 출발지 집합을 가진 목적지들은 허브 사실 하나를 공유한다(`exec_low:src -R8-> net-hub:N -FLOW-> net:dst`). 평평한 네트워크에서 간선 수가 워크로드 수에 선형이다. 연구 생성기는 워크로드 쌍마다 간선을 둔다. 그래서 triage에서 측면 이동은 h(v)에서 2단계로 센다.
- **경로를 만들지 않는 인스턴스**(NOSTEP, triage 전용): 영향 유형이 그 워크로드에서 모델링된 다음 단계를 주지 않는 인스턴스(DoS, `other`, 저장된 자격 증명이 없는 워크로드의 자격 증명 노출)도 전제 사실(`net:w`, 벡터가 AV:L·AV:P면 `exec_low:w`)에서 막다른 사실 `effect:w`로 가는 간선을 받는다. 중요 자산 경로에는 절대 들지 않지만 h(v)가 정의되므로, `G-exposure-hop`은 인터넷 노출 KEV를 맨 뒤가 아니라 진입점 거리 순서에 놓는다(구현 리뷰 v0.3 M-01: 실제 랩에서 CVE-2021-41773이 2,896개 중 778위였다).
- **CVSS v2와 배포판 심각도**: CVSS v2 벡터만 있는 CVE는 영향 유형을 CWE로만 정한다(v2 `AV:N/Au:N/C:C/I:C/A:C`는 원격 코드 실행의 근거가 아니다). 배포판이 `negligible`·`unimportant`로 평가한 KEV 아닌 항목은 방법의 순서를 유지한 채 맨 뒤로 옮긴다(구현 리뷰 v0.3 M-02). "수정 버전 없음"은 순서를 바꾸지 않고 이유에만 적는다(고칠 수 없어도 노출된 KEV는 완화 조치가 필요하다).
- **기본 방법**: `G-exposure-hop`. 합성 벤치마크의 모든 조건에서 오라클을 뺀 방법 중 AURRC가 가장 높거나 같았다(README v0.2 표). 이것은 합성 진리 그래프 기준 근거이며 실제 환경에서의 우월성 근거가 아니다. `--method`로 다른 방법(점수 기준선 포함)을 고를 수 있다.
- **설명**: 항목마다 진입점에서 그 인스턴스의 간선을 거쳐 중요 자산까지 가는 최단(간선 수) 경로, KEV(추가일, 랜섬웨어 사용 표시), EPSS와 백분위, CVSS와 출처, 영향 유형, 진입점까지 단계 수, 수정 버전을 붙인다. 절단 집합(`G-mincut`의 쌍별 최소 절단 합집합)에 든 인스턴스를 표시한다.
- **신호 출처**: CVSS·CWE는 CVE JSON 5 레코드(§4.1과 같은 선택 규칙: 최신 CVSS 버전, 같은 버전이면 CNA)를 먼저 쓰고, 레코드가 없거나 CVSS가 없으면 스캐너 값(NVD 우선)을 쓴다. 항목마다 어느 출처를 썼는지 `signal_sources`에 남긴다. `--offline`이고 피드가 없으면 EPSS·KEV도 스캐너 값을 쓴다.

### 18.4 데이터 피드와 안전장치

- `feeds update`: KEV(cisagov/kev-data 기본 브랜치의 최신 커밋을 API로 고정해 그 커밋의 파일, API 실패 시 cisa.gov 피드), EPSS(`epss_scores-current.csv.gz`, 리디렉트된 날짜 파일 URL과 파일 머리의 `score_date`를 기록), CVE JSON 5(cvelistV5 기본 브랜치의 최신 커밋을 고정하고 스캔에 나온 CVE 레코드만 그 커밋에서 받음, 또는 `--cve-bulk`로 일일 아카이브). 파일마다 URL, 받은 시각, 데이터 시각, sha256, 크기를 `feeds.lock.json`에 남기고, triage는 쓰기 전에 sha256을 다시 확인한다. 데이터가 7일보다 오래되면 경고한다. cvelistV5 고정 커밋은 24시간 안의 갱신에서는 그대로 쓰고(레코드 캐시 재사용), 새로 고정하면 이전 커밋의 레코드 캐시를 지운다(구현 리뷰 v0.3 m-11). KEV·EPSS는 매번 새로 받는다. 형식이 맞지 않는 CVE ID(ASCII 전체 일치 검사)는 레코드를 요청하지 않는다.
- 연구 경로의 시점 고정(§6.3, 누수 검사)과 달리 triage는 "지금"의 데이터를 쓴다. 두 경로는 코드(파서)를 공유하지만 매니페스트와 저장소를 공유하지 않는다.
- `collect-k8s`: `kubectl get`과 `kubectl version`만 실행한다(셸 없이 고정 인자 목록, 실행할 명령줄 자체에서 동사를 꺼내 검사하고 `--raw`를 거부). 요청 리소스 목록에 Secret이 없다(테스트로 확인). 출력에서 쓰지 않는 평문 값(`env[].value`, `last-applied-configuration` 주석, `managedFields`)은 지운다. 그래도 출력 파일은 워크로드 목록이므로 민감 정보로 다룬다. 권한이 없는 리소스는 건너뛰고 경고한다. **로컬 kind 클러스터에서만 검증했다. 원격·운영 클러스터에서는 검증하지 않았다.**
- AWS는 수집기를 두지 않는다. 사용자가 읽기 전용 자격 증명으로 내보낸 파일만 읽는다. **실제 AWS 계정에서는 검증하지 않았다**(문서 예제 형식의 손으로 쓴 파일과 테스트 fixture로만 확인).
- 출력 안전: HTML은 모든 입력 문자열을 이스케이프하고 스크립트 없는 단일 파일이며 CSP로 외부 로드를 막는다. Markdown도 입력 문자열의 HTML 문자와 백틱을 이스케이프한다. CSV는 `= + - @`로 시작하는 값 앞에 `'`를 붙인다(수식 주입 방지). GraphML은 XML 이스케이프한다.
- 종료 코드: 0 성공, 1 `--fail-on` 조건 일치, 2 입력·사용법 오류(파일 읽기·쓰기 오류 포함), 3 피드 오류, 4 내부 오류. 1은 `--fail-on`에만 쓴다(구현 리뷰 v0.3 M-06). `--format`·`--out` 검사는 피드 갱신 전에 한다.

### 18.5 실사용 검증 방법

`scripts/kind-lab.sh`: 로컬 kind 클러스터(노드 이미지 digest 고정)에 오래된 공개 이미지 5개(digest 고정)를 배포하고, 고정 digest의 Syft·Grype·Trivy 컨테이너로 SBOM과 스캔을 만든 뒤 `collect-k8s`와 `triage`를 끝까지 돌리고 클러스터를 지운다. 실행 기록과 출력 일부는 [docs/validation/kind-lab.md](docs/validation/kind-lab.md)에 있다. 처리량은 `scripts/bench_triage.py`(생성 입력)로 쟀다.

### 18.6 한계

- 경로는 입력이 허용하는 것의 모델이다. 입력에 없는 노출(노드 공개 IP, 클라우드 보안 그룹, 서비스 메시 정책), 컨테이너 탈출(privileged, hostPath)은 모델에 없다(privileged는 표시만 한다).
- 규칙은 v0의 단일 전제 규칙이다. 취약점 악용에 필요한 추가 조건(인증, 사용자 상호 작용)은 영향 유형 분류(§6.3)로만 반영한다.
- 기본 방법 선택의 근거는 합성 벤치마크다. 실제 환경에서 어느 방법이 더 나은지는 측정하지 않았다(정답이 없다).
