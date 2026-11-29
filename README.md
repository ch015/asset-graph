# asset-graph

> **상태: 설계 단계 (코드 없음).** 아래 사용법은 계획이며 아직 동작하지 않습니다. 설계 전체는 [DESIGN.md](DESIGN.md)를 보세요. 독립 설계 검토를 반영했습니다(검토 기록은 저장소 밖에 별도 보관).

자산, 신원, 권한, 취약점을 **하나의 공격 그래프**로 모델링해 공격 경로를 찾고 위험 우선순위를 매기는 연구 라이브러리입니다. 합성 클라우드 환경 생성기가 포함되어 있어서, 정답을 아는 환경에서 우선순위 방법을 재현 가능하게 비교할 수 있습니다.

## 연구 질문

> 같은 패치 예산에서, 그래프 기반 우선순위(도달 가능성, 권한 상승 경로, 노출)는 CVSS 단독, EPSS 단독, CVSS+EPSS+KEV 조합보다 **합성 진리 그래프에서** 중요 자산으로 가는 공격 경로를 더 많이 끊는가? 그 이득은 경로 위 취약점 비율, 인벤토리 누락, 방어자 규칙과 실제 공격 가능성의 불일치에 따라 어떻게 달라지는가?

관측이 완전하면 그래프 방법이 이기는 것은 구성상 당연합니다. 그래서 이 프로젝트는 "이기는가"보다 **"어떤 조건까지 이득이 남는가"**를 측정합니다. 세부 질문(RQ1~RQ5)과 사전 등록 가설은 [DESIGN.md §2](DESIGN.md#2-연구-질문-research-questions)에 있습니다.

## 접근 방식

1. **합성 환경 생성**: 시드로 결정되는 생성기가 계정, 네트워크, 워크로드, 소프트웨어 구성 요소, 신원, 정책, 중요 자산을 만듭니다. 구성 요소에는 **실제 공개 CVE와 그 CVSS/EPSS/KEV 값**을 붙입니다. 값은 기준 시점 t₀에 실제로 존재했던 데이터 스냅샷에서 읽습니다.
2. **진리와 관측의 분리**: 생성기는 평가용 진리 그래프(G\*)와 방어자가 보는 관측 그래프(Ĝ)를 따로 만듭니다. Ĝ에는 누락, 오류, 노후화, 규칙 불일치가 들어갑니다. 우선순위 방법은 Ĝ만 봅니다.
3. **우선순위 비교**: 점수 기반 기준선(CVSS, EPSS, KEV 조합)과 그래프 기반 방법(도달 가능성 필터, 최소 절단, 탐욕 위험 감소 등)이 각각 상위 k개 패치를 고릅니다.
4. **평가**: 진리 그래프에서 몬테카를로 공격자 시뮬레이션으로 중요 자산 침해 위험이 얼마나 줄었는지 측정합니다.

## 핵심 지표

| 지표 | 의미 |
|---|---|
| RR@k | 상위 k개 패치 후 합성 진리 그래프에서 중요 자산 침해 위험이 줄어든 비율 |
| AURRC | 예산 1~K 구간의 위험 감소 곡선 아래 면적 |
| k₅₀, k₉₀ | 위험을 50%/90% 줄이는 데 필요한 패치 수 |
| NG@k | 무작위(0)와 오라클(1) 사이에서의 정규화 이득(환경 합의 비율) |
| Δ_filter / Δ_order | 이득 중 "경로 밖 취약점 걸러내기"와 "경로 위 순서 바꾸기"의 몫 |
| PCR@k | 끊긴 진입점→목표 경로 쌍의 비율 |
| WPR@k | 위험 감소가 몬테카를로 해상도 이하인 "낭비 패치" 비율 |
| ρ\* | 그래프 방법의 우위가 사라지는 인벤토리 누락률 |

정의와 수식은 [DESIGN.md §7](DESIGN.md#7-평가-지표-정의)에 있습니다.

## 계획된 사용법 (아직 동작하지 않음)

```bash
asset-graph fetch --manifest data/manifest.yaml     # t₀/t₀+Δ 시점 KEV·EPSS·CVE 스냅샷 내려받기·검증
asset-graph synth --profile mid-enterprise --seed 42 --out envs/
asset-graph run experiments/e1-small.yaml           # 기준선·그래프 방법 비교
asset-graph report runs/<run-id>/
```

## 로드맵 요약

| 버전 | 내용 |
|---|---|
| v0.1 | 스키마, 시점 스냅샷 fetch와 누수 검사, 소형 생성기, 점수 기반 기준선, 평가기 |
| v0.2 | 그래프 기반 방법, 오라클, 계산량 실측, 사전 등록 |
| v0.3 | 전체 생성기, RQ1·RQ2 확증 실험 |
| v0.4 | 관측 노이즈(RQ3), CycloneDX·Cartography 입력, 설정 조치 |
| v0.5 | 의도적 취약 랩으로 준-외적 타당성(RQ5) |
| v0.6~0.9 | 확장성(RQ4), 안정화 |
| v1.0 | 벤치마크 동결과 기술 보고서 |

## 윤리와 안전

- 실제 환경에 사용하는 것은 **그 환경의 소유자 또는 명시적 권한을 받은 사람만** 가능합니다.
- 저장소, 예제, 공개 결과에는 **합성 데이터와 본인 소유 랩 데이터만** 사용합니다. 실제 조직의 인벤토리, 계정 ID, 자격 증명을 커밋하지 마세요.
- 익스플로잇 코드나 실행 가능한 공격 절차를 포함하지 않습니다. 공격 간선은 방어 우선순위를 위한 추상 모델입니다.
- 합성 환경 결과를 특정 조직의 실제 위험 수치로 해석하지 마세요.

## 데이터와 표준 출처

이 프로젝트는 아래 공개 자료를 **내려받아** 사용하며, 원본 데이터는 기본적으로 저장소에 포함하지 않습니다. CC0인 KEV 스냅샷의 포함 여부는 검토 중입니다.

- **CISA Known Exploited Vulnerabilities Catalog**: CC0 1.0. CISA나 DHS의 보증을 뜻하지 않습니다.
- **EPSS**: FIRST EPSS SIG(first.org/epss) 제공, Empirical Security 생성. FIRST는 사용 시 출처 표기를 요청합니다. 정식 라이선스 문서가 없어서 EPSS 데이터는 재배포하지 않습니다.
- **CVE 레코드**(CVEProject/cvelistV5): CVE Program Terms of Use를 따릅니다. CVE 파생 데이터를 재배포할 때는 ToU의 "CVE Usage" 라이선스 문구와 다음 표시를 함께 제공합니다: "Copyright © 1999-YYYY, The MITRE Corporation. CVE is a trademark and the CVE logo is a registered trademark of The MITRE Corporation."
- **CWE**: CWE Terms of Use를 따릅니다. 재배포 시 MITRE 저작권 표시와 ToU 라이선스 문구를 함께 넣습니다.
- **CVSS**: FIRST CVSS 명세를 따릅니다. 각 CVE에서 t₀ 시점에 가용한 최신 버전(v4.0, 없으면 v3.1)의 Base 점수를 씁니다.
- **CycloneDX**(ECMA-424): 입력 SBOM 형식으로 사용합니다.
- **MITRE ATT&CK®**: 공격 간선 규칙의 기법 ID 주석에 사용합니다. ATT&CK 데이터를 재배포하는 경우 다음 표시를 포함합니다: "© 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation."

개념 참고: MulVAL(Ou 외, USENIX Security 2005), BloodHound, Cartography. GPL/AGPL 도구의 코드는 사용하지 않습니다. 여기에는 MulVAL(GPL-3.0), PMapper(AGPL-3.0), awspx(GPL-3.0), BloodHound Legacy(GPL-3.0)가 포함됩니다. 라이선스 확인 현황은 [DESIGN.md §16](DESIGN.md#16-사실-확인-로그)에 있습니다.

## 라이선스

[MIT](LICENSE) © 2026 CH015(소유자의 공개 GitHub 핸들 `ch015`). 외부 데이터와 표준은 각자의 라이선스를 따릅니다.
