# asset-graph

> **상태: v0.3.** 내 컨테이너 스캔과 Kubernetes·클라우드 인벤토리로 **"무엇을 먼저 패치할지"**를 계산하는 `asset-graph triage`가 동작합니다. 로컬 kind 클러스터에 실제 공개 이미지를 배포하고 Syft·Grype·Trivy로 스캔해 끝까지 돌려 확인했습니다([검증 기록](docs/validation/kind-lab.md)). 원격·운영 클러스터와 실제 AWS 계정에서는 검증하지 않았습니다. 아래 ["안 되는 것"](#안-되는-것)을 먼저 보세요. 연구 벤치마크(합성 환경에서 우선순위 방법 비교)는 [뒤쪽](#연구-벤치마크)에 있습니다.

스캐너는 취약점 목록을 줍니다. asset-graph는 그 목록에 **인터넷 노출, 네트워크 정책, ServiceAccount·RBAC, IAM 역할 위임, 중요 자산 위치**를 붙여 공격 그래프를 만들고, 진입점에서 중요 자산으로 가는 경로 위에 있는 취약점을 앞에 둡니다. 각 항목에는 이유(경로, CISA KEV, EPSS, CVSS, 진입점까지 단계 수)와 수정 버전이 붙습니다. 공격 코드는 없고, 모델링하는 시스템에 트래픽을 보내지 않습니다. **자기 환경이거나 명시적 권한을 받은 환경에만 쓰세요.**

## 내 데이터로 5분 안에 써 보기

필요한 것: [uv](https://docs.astral.sh/uv/)(또는 pipx), 이미지 스캔 결과 1개 이상. Kubernetes를 쓰면 `kubectl` 읽기 권한.

```bash
# 1. 설치 (CLI 하나: asset-graph)
uv tool install git+https://github.com/ch015/asset-graph      # 또는: pipx install git+https://github.com/ch015/asset-graph
asset-graph --version                                          # 0.3.0

# 2. 스캔 (이미 있으면 건너뜀). Grype·Trivy JSON, CycloneDX·SPDX SBOM을 받습니다
grype <이미지> -o json > web.grype.json                         # 이미지마다 1개
#    trivy image --format json -o web.trivy.json <이미지>       # Trivy도 됩니다

# 3. (Kubernetes) 클러스터 객체 수집: kubectl get만 실행, Secret은 요청하지 않음
asset-graph collect-k8s --context <kubeconfig 컨텍스트> --out cluster.json   # 출력은 민감 정보로 보관

# 4. 맥락 파일: 찾은 워크로드 목록이 든 초안을 만들고 중요 자산을 적습니다
asset-graph context-template --k8s cluster.json --scan web.grype.json > context.yaml
$EDITOR context.yaml

# 5. 우선순위 계산 (처음 한 번 KEV·EPSS를 내려받음, 약 5 MB + 스캔에 나온 CVE 레코드)
asset-graph triage --update-feeds --scan web.grype.json --k8s cluster.json \
    --context context.yaml --out report/
open report/report.html                                        # 또는 report/report.md
```

출력(`--out` 디렉터리):

| 파일 | 내용 |
|---|---|
| `report.html` | 단일 HTML(스크립트 없음). "먼저 고칠 패키지" 표, 상위 100개 항목과 경로, 커버리지(스캔이 없는 이미지), 데이터 출처·sha256 |
| `report.md` | 같은 내용의 Markdown(상위 30개) |
| `patch-list.json` | 모든 항목(순위, CVE, 패키지, 수정 버전, 워크로드, 이미지, KEV·EPSS·CVSS와 출처, 경로, 이유), 패키지 단위 묶음, 절단 집합, 입력·피드 sha256 |
| `patch-list.csv` | 항목 표(스프레드시트용, 수식 주입 방지 처리) |
| `graph.graphml` | 공격 그래프(사실 = 노드, 간선 = 규칙·인스턴스·p̂). Gephi·yEd·NetworkX에서 열림 |
| `feeds.lock.json` | 이번 결과에 쓴 KEV·EPSS·CVE 데이터의 URL, 날짜, sha256 |

CI에서 쓰기: `--fail-on kev-on-path`(또는 `any`, `on-path`, `kev`, `cut-set`)이면 조건에 맞는 항목이 있을 때 종료 코드 1. **종료 코드: 0 성공, 1 `--fail-on` 일치, 2 입력·사용법 오류(읽을 수 없는 입력, 쓸 수 없는 `--out` 포함), 3 데이터 피드 오류, 4 내부 오류(버그; 출력된 traceback과 함께 알려 주세요).** 1은 `--fail-on` 일치에만 쓰므로 CI에서 "취약점 조건 일치"와 "도구 고장"을 구분할 수 있습니다. 모든 명령에 `--help`가 있습니다.

스캔만 있어도 돕니다(`asset-graph triage --scan *.json`). 다만 노출·중요 자산 정보가 없으면 경로를 계산할 수 없어서 점수 순서(KEV → EPSS ≥ 90백분위 → CVSS → EPSS)로 정렬하고, 그렇다고 경고합니다. 네트워크 없이 돌리려면 `--offline`(받아 둔 피드가 있으면 그것을, 없으면 스캐너가 적은 CVSS·EPSS·KEV를 씀).

### 맥락 파일

스캐너와 Kubernetes가 알려 주지 않는 것만 적습니다. 모든 키는 선택이고, 모르는 키는 오류입니다(오타가 그래프를 조용히 바꾸지 않도록).

```yaml
version: 1
crown_jewels:                       # 공격자가 닿으면 안 되는 것
  - id: customer-db
    value: 10                       # 상대 중요도 (> 0)
    hosts: ["data/StatefulSet/db"]  # 이 워크로드에서 코드 실행 = 침해 (글롭 가능)
    k8s_secrets: ["data/db-credentials"]          # 이 Secret을 읽을 수 있는 신원 = 침해
    aws_arns: ["arn:aws:s3:::example-reports"]    # 이 리소스를 읽을 수 있는 IAM 신원 (--aws-iam 필요)
credentials:                        # 자격 증명이 어디 있는지
  - k8s_secret: app/db-credentials
    identity: db:app-user           # 임의 신원 이름; crown_jewels[].readers로 연결
exposure:
  internet_facing: ["vm/billing"]   # 자동 탐지(Service LoadBalancer/NodePort, Ingress, HTTPRoute)에 더함
  not_internet_facing: ["web/Deployment/admin"]
workloads:                          # Kubernetes 밖 호스트
  - {id: vm/billing, zone: dmz, internet_facing: true, images: ["registry.example/billing:1.4"]}
zones:
  flows: [[dmz, k8s]]               # 구역 간 도달 (같은 구역 안은 기본 허용)
entry_points: {internet: 1.0, phish: {"aws:user/alice": 0.2}}
```

워크로드 ID는 `<네임스페이스>/<종류>/<이름>`입니다. AWS IAM은 `aws iam get-account-authorization-details --output json > iam.json`(읽기 전용 권한으로 직접 실행)의 출력을 `--aws-iam`으로 넘깁니다. asset-graph는 AWS를 호출하지 않습니다.

### 무엇을 어떻게 모델링하나

- **노출**: LoadBalancer·NodePort·externalIPs Service, Ingress·HTTPRoute 뒤 Service가 고르는 Pod.
- **네트워크**: NetworkPolicy가 없으면 모든 Pod 간 허용(Kubernetes 기본값), 있으면 `from` 피어만. 포트는 무시합니다.
- **신원**: 토큰이 마운트된 Pod는 ServiceAccount 권한을 얻습니다. 클러스터 범위 RBAC의 알려진 권한 상승 경로(워크로드 생성, Secret 읽기, 바인딩 생성, impersonate, escalate/bind 등)는 cluster-admin으로 가는 간선이 됩니다. IRSA 주석·OIDC 신뢰는 AWS 역할로 가는 간선이 됩니다.
- **AWS 권한**: Allow만 보고 Deny·경계·SCP·조건은 무시하므로 실제로는 막힌 경로를 보여 줄 수 있습니다. 권한 상승은 알려진 IAM 자기 권한 변경 동작 목록과 PassRole + 연산 서비스 조합이 **어떤 리소스에든** 허용되면 상승으로 봅니다. 이 목록에 없는 동작을 통한 상승은 모델에 없으므로 **있는 경로를 숨길 수도 있습니다**.
- **신호**: CVSS·CWE는 CVE JSON 5 레코드(없으면 스캐너 값), EPSS·KEV는 현재 피드. 항목마다 어느 출처를 썼는지 `signal_sources`에 남습니다.
- **Kubernetes 권한**: `resourceNames`가 있는 Secret 읽기는 그 Secret만, `apiGroups`가 맞는 규칙만 셉니다. cluster-admin(클러스터 범위 상승)과 네임스페이스 장악(워크로드 생성·수정, `pods/exec`, 토큰, impersonate, 바인딩 생성, escalate/bind)은 해당 범위 워크로드의 코드 실행으로 이어지므로, `hosts`만 적은 중요 자산에도 닿습니다. 바인딩 생성은 묶을 수 있는 역할을 따지지 않고 상승으로 봅니다(과대 근사).
- **경로를 만들지 않는 취약점**: DoS, 저장된 자격 증명이 없는 곳의 정보 노출 등은 중요 자산 경로를 만들지 않지만, 진입점에서의 거리(hops)는 받습니다. 그래서 인터넷에 노출된 KEV는 경로가 없어도 위쪽에 옵니다.
- **오래된 잡음**: CVSS v2 벡터만 있는 CVE는 CWE로만 영향 유형을 정하고(v2 "C:C/I:C/A:C"를 원격 실행으로 보지 않음), 배포판이 `negligible`로 평가한 KEV 아닌 항목은 맨 뒤로 보냅니다. 수정 버전이 없으면 이유에 적습니다.
- **기본 순서 방법**: `G-exposure-hop`(진입점에서 가까운 순, 같으면 KEV·EPSS·CVSS). 합성 벤치마크에서 오라클을 뺀 방법 중 가장 높았던 방법이라 기본값으로 골랐습니다. 실제 환경에서 더 낫다는 측정은 없습니다. `--method G-reach`(중요 자산 경로 위 먼저), `G-mincut`, `B-combo`(점수만) 등을 고를 수 있습니다.

규칙의 전체 정의와 한계는 [DESIGN.md §18](DESIGN.md#18-실사용-모드-triage-v03)에 있습니다.

### 처리량

`scripts/bench_triage.py`가 만든 입력(Kubernetes 객체 + 이미지별 Grype 형식 JSON, `--offline`)으로 잰 값입니다. Apple Silicon 노트북 1대, Python 3.12, 단일 프로세스, 2026-12-03(구현 리뷰 v0.3 수정 뒤). 최대 메모리는 `/usr/bin/time -l`의 최대 RSS입니다. 실행마다 10~30% 달라지며, 독립 검토자는 같은 600,000 인스턴스에서 5.3 GB를 쟀습니다. 메모리는 6 GB 이상을 권합니다.

| 규모 | 입력 크기 | 그래프(사실 / 간선) | triage(읽기·그래프·순위·설명) | 출력 5종 쓰기 | 전체 | 최대 메모리 |
|---|---|---|---|---|---|---|
| 워크로드 200, 이미지 40, 인스턴스 20,000 | 1.7 MB | 1,070 / 22,197 | 0.4 s | 0.9 s | 1.4 s | 0.25 GB |
| 워크로드 2,000, 이미지 400, 인스턴스 600,000 | 48.9 MB | 10,670 / 621,993 | 22.1 s | 25.6 s | 48.9 s (초당 약 12,300 인스턴스) | 4.4 GB |

- 경로 설명은 상위 500개 항목에만 씁니다(`--paths`, `-1`이면 전부). 그 이상은 시간과 메모리가 늘어납니다.
- 실제 피드를 쓰면 처음 한 번 스캔에 나온 CVE 레코드를 받습니다. kind 랩(CVE 863개)에서 약 18초였고, 그 뒤에는 캐시를 씁니다.
- 큰 입력의 메모리는 대부분 JSON 결과(인스턴스마다 한 항목)입니다. 입력 파일 하나는 2 GiB까지 받습니다.
- **출력 크기**: 20,000 인스턴스는 35 MB, 600,000 인스턴스는 **1.1 GB**(`patch-list.json` 717 MB, `patch-list.csv` 225 MB, `graph.graphml` 135 MB, 보고서 두 개는 0.2 MB)입니다. 큰 입력에서 보고서만 필요하면 `--format md,html`을 쓰세요.

### 실사용 검증

**"실사용 검증됨"이라고 쓰는 범위**: 로컬 kind 클러스터(Kubernetes v1.37.0)에 실제 공개 이미지 5개(httpd 2.4.49, tomcat 9.0.30, redis 6.0.5, nginx 1.18.0, postgres 12.2, 모두 digest 고정)를 배포하고, 고정 digest의 Syft 1.57.2·Grype 0.122.1·Trivy 0.77.0 컨테이너로 SBOM·스캔을 만든 뒤 `collect-k8s` → `triage --update-feeds`(실제 KEV·EPSS·CVE 레코드 다운로드)를 끝까지 돌렸습니다. 명령, 버전, 출력 일부는 [docs/validation/kind-lab.md](docs/validation/kind-lab.md)에 있습니다. 같은 절차는 `scripts/kind-lab.sh <출력 디렉터리>` 하나로 다시 돌릴 수 있습니다(docker, kind, kubectl 필요). 클러스터의 kubeconfig는 `KUBECONFIG`를 따로 주지 않으면 `<출력 디렉터리>/kubeconfig`에 쓰므로 `~/.kube/config`를 건드리지 않습니다.

| 기능 | 확인한 대상 | 상태 |
|---|---|---|
| Grype JSON, Trivy JSON, CycloneDX(Grype가 SBOM에서 만든 취약점 포함), SPDX(Syft) 읽기 | 위 실제 도구의 실제 출력 | ✅ 실사용 검증 |
| `collect-k8s`, Kubernetes 노출·NetworkPolicy·RBAC·IRSA 주석 해석 | 로컬 kind 클러스터 | ✅ 실사용 검증(로컬). 원격·운영 클러스터 ⚠️ 미검증 |
| `feeds update`(KEV·EPSS·CVE 레코드 다운로드와 sha256 기록) | 실제 공개 피드 | ✅ 실사용 검증 |
| AWS IAM 내보내기 해석 | 손으로 쓴 예제 파일과 테스트 fixture | ⚠️ 합성 입력으로만 확인. 실제 계정 내보내기로는 검증 안 함 |
| `--cve-bulk`(cvelistV5 일일 아카이브 약 0.7 GB) | 코드 경로는 연구용 리더와 같음 | ⚠️ triage 경로로는 실행해 보지 않음 |

### 안 되는 것

- **실제 AWS 계정, 원격·운영 Kubernetes 클러스터에서 검증하지 않았습니다.** AWS는 수집기가 없고 사용자가 내보낸 파일만 읽습니다.
- AWS 권한은 Allow 문만 봅니다(Deny, 권한 경계, SCP, 조건 무시). 권한 상승은 정해진 동작 목록만 보므로 목록 밖의 상승 경로는 놓칩니다. 리소스 정책(S3 버킷 정책 등), 보안 그룹, VPC 경로는 읽지 않습니다. GCP·Azure IAM은 지원하지 않습니다.
- Kubernetes: 포트 단위 NetworkPolicy, 네트워크 플러그인의 실제 집행 여부, 서비스 메시 정책, 노드 공개 여부는 모릅니다. 컨테이너 탈출(privileged, hostPath)과 노드 권한은 모델에 없습니다. Gateway API는 HTTPRoute만 읽습니다.
- Kubernetes 권한은 과대 근사가 섞여 있습니다. 바인딩 생성은 묶을 수 있는 역할을 따지지 않고 상승으로, 네임스페이스 장악은 그 네임스페이스의 모든 Secret 읽기로 봅니다. 그래서 실제로는 없는 단계가 경로 설명에 나올 수 있습니다.
- 기본 순서(`G-exposure-hop`)는 진입점 거리가 같으면 KEV를 먼저 둡니다. 그래서 인터넷에 노출된 DoS 전용 KEV(예: CVE-2023-44487)가 같은 거리의 경로 위 비KEV 취약점보다 앞에 옵니다. 중요 자산 경로 위 항목을 먼저 보려면 `--method G-reach`를 쓰세요.
- 두 스캐너의 같은 패키지는 패키지 URL(purl)이 있을 때만 하나로 합칩니다. purl이 없으면 이름이 다를 때 두 번 나올 수 있습니다.
- `collect-k8s` 출력은 쓰지 않는 평문 값(`env` 값, last-applied 주석)을 지우지만, 워크로드·권한 목록이므로 민감 정보로 보관하세요.
- 클러스터 1개만 다룹니다(여러 `--k8s` 파일을 주면 한 클러스터로 합쳐 봅니다).
- SBOM만으로 취약점을 매칭하지 않습니다(스캐너가 할 일). CVE ID가 없는 항목(DSA/DLA 등)은 순위 없이 따로 보고합니다.
- 기본 방법이 실제 환경에서 더 낫다는 측정은 없습니다. 정답이 없는 실제 환경의 순서는 평가하지 않았습니다(합성 벤치마크 근거만 있음).
- 패키지 버전 비교를 하지 않아서 "먼저 고칠 패키지" 표의 수정 버전은 스캐너가 준 목록을 그대로 보여 줍니다.
- SARIF 출력, 컨테이너 이미지 배포, PyPI 배포는 없습니다.
- 연구 쪽의 안 되는 것은 아래 ["연구: 되는 것과 안 되는 것"](#연구-되는-것과-안-되는-것)에 있습니다.

## 연구 벤치마크

아래는 v0.1~v0.2의 연구 라이브러리 부분입니다. 합성 클라우드 환경 생성기로 정답을 아는 환경을 만들고, 같은 평가기에서 우선순위 방법을 재현 가능하게 비교합니다. **이 절의 모든 수치는 합성 진리 그래프 기준이며 실제 조직의 위험이 아닙니다.** 설계 전체는 [DESIGN.md](DESIGN.md)에 있습니다.

### 빠른 시작 (연구 벤치마크)

필요한 것: [uv](https://docs.astral.sh/uv/)(검증한 버전 0.12.19), git. Python은 uv가 `.python-version`(3.12)에 맞춰 준비합니다. 지원 런타임은 **CPython 3.12, 3.13, 3.14**입니다. 비밀값이나 API 키는 필요 없습니다(`.env_template` 참고).

```bash
git clone https://github.com/ch015/asset-graph.git      # 현재 비공개 저장소: 권한이 없으면 받은 사본의 경로로 clone
cd asset-graph
uv sync --locked                                        # 잠금 파일 그대로 설치
uv run pytest                                           # 전체 테스트 (네트워크 없음)
uv run asset-graph run experiments/sample-fixture.yaml  # 샘플 실행 (합성 fixture, 네트워크 없음, 약 20초)
uv run asset-graph report runs/sample-fixture           # 저장된 결과 다시 보기
```

샘플 실행은 `examples/fixture/`의 **합성 데이터**(ID가 `SYN-`로 시작)만 씁니다. `small-startup` 환경 20개에 기준 노이즈(ρ_miss = 0.2, η = 0.1)를 넣고, 모든 방법과 오라클 2종을 돌립니다. 출력은 방법별 AURRC·RR@k 표, 경로 지표 표(P@k, WPR@k, PCR@k, NG@k), O-exact 요약, 통계(Δ_filter/Δ_order, H1·H3 형식 규칙 적용, 쌍대 비교) 순서입니다.

```
Synthetic truth graph results (합성 진리 그래프 기준). These numbers describe synthetic
environments only and are not risk estimates for any real organization.

run: sample-fixture  profile=small-startup  truth=T-A  t0=2025-04-01  delta=180d
environments: 20 used / 20 generated (excluded: 0)  K=50  M_eval=1000
...
method            aurrc_mean  aurrc_sd  rr@5_mean  rr@10_mean  rr@20_mean  ...
B-random          ...
```

같은 커밋에서 다시 실행하면 `results.json`의 sha256(`results_sha256`)이 같습니다. CI가 이 검사를 합니다. `results.json`에는 `asset_graph_version`이 들어가므로, 아래에 적은 해시는 **적힌 커밋에서만** 재현됩니다. 버전이 다른 커밋(예: 0.3.0)에서 같은 실험을 돌리면 다른 필드가 모두 같아도 해시가 달라집니다(구현 리뷰 v0.3 m-10에서 `e1-small-ref`로 확인: 차이는 그 필드 하나). 결과 내용을 비교하려면 두 파일에서 `asset_graph_version`을 빼고 비교하세요.

### 실데이터로 실행 (네트워크 필요)

실험 파일은 t₀ = 2025-04-01, Δ = 180일의 **실제 시점 스냅샷**(KEV git 커밋, EPSS 일자 파일, cvelistV5 일일 릴리스)을 씁니다. 환경은 합성이고, 구성 요소에 붙는 CVE와 그 CVSS·EPSS·KEV 값만 실데이터입니다.

```bash
uv run asset-graph fetch --manifest data/manifest.yaml        # 약 0.42 GB, sha256 검증
uv run asset-graph run experiments/e1-small.yaml               # small, 노이즈 없음(E0 상한 참조), 약 2분
uv run asset-graph run experiments/e1-small-ref.yaml           # small, 기준 노이즈, T-A, 약 3분
uv run asset-graph run experiments/e1-small-tb.yaml            # 같은 조건, 진리 모델 T-B
uv run asset-graph run experiments/e1-small-tc.yaml            # 같은 조건, 진리 모델 T-C
uv run asset-graph run experiments/e1-small-uniform.yaml       # 균등 추출 민감도, 약 2분
uv run asset-graph run experiments/pilot-mid.yaml              # mid-enterprise 예비 실험(시드 2000~2029), 약 5분
uv run asset-graph sweep experiments/pilot-mid-sweep.yaml      # ρ_miss 0~0.9 스윕(예비), 약 7분
uv run asset-graph run experiments/large-sample.yaml           # multi-account-large 3개 환경(시간 측정), 약 20분
uv run asset-graph run experiments/large-n30.yaml --resume       # multi-account-large N = 30(탐색), 약 4.2시간, 중단 후 같은 명령으로 이어 감
```

- `fetch`는 [data/manifest.yaml](data/manifest.yaml)의 4개 파일을 `data/raw/`에 내려받고 sha256을 확인합니다. 체크섬이 다르면 실패합니다. 내려받은 데이터는 커밋하지 않습니다. 네트워크가 필요한 단계는 `fetch` 하나뿐이고, 테스트는 `fetch`를 호출하지 않습니다.
- 시간은 Apple Silicon 노트북 1대(Python 3.12, 단일 프로세스)에서 잰 값입니다.
- `experiments/confirm-mid.yaml`과 `confirm-mid-sweep.yaml`은 **확증 실험**입니다. 사전 등록 태그 `prereg-v1`이 없으면 실행기가 거부합니다. v0.2에서는 돌리지 않았습니다.

### v0.2 실측 결과와 읽는 법

모든 수치는 독립 구현 검토(v0.2)의 수정을 반영한 코드를 새로 clone한 작업 트리(수정 없음, 매니페스트 `dirty: false`)에서 낸 값입니다. `small-startup`·스윕·`multi-account-large`는 커밋 `ebb6302`, `mid-enterprise` 예비는 `52aeab7`입니다(둘 사이의 변경은 BCa가 정의되지 않을 때의 CI 대체뿐이며, `e1-small-ref`를 두 커밋에서 돌려 같은 해시 `e700e8d5…`를 확인했습니다). 검토 수정(M-01·M-02)은 요인 설계의 점수 정의를 DESIGN.md §9.4대로 고쳤고, 그래서 `G-factor-*`와 `G-privesc`의 값이 이전 판 README와 다릅니다. 다른 방법의 값은 그대로입니다. 진리 모델 계수는 v0.1 임시값이고, τ_e·κ 보정은 하지 않았습니다("조정 없음" 조건). **모든 결과는 합성 진리 그래프 기준이며 실제 조직의 위험이나 실제 방법 우열이 아닙니다.** 어느 결과도 확증 검정이 아닙니다. `small-startup` 결과는 탐색 셀이고, `mid-enterprise` 결과는 사전 등록 전의 예비 실험입니다.

#### AURRC / RR@10 (환경 평균)

| 방법 | small, 노이즈 없음 (E0) | small, 기준 노이즈 T-A | small, T-B | small, T-C | mid 예비 (N = 30), T-A |
|---|---|---|---|---|---|
| B-random | 0.062 / 0.021 | 0.065 / 0.022 | 0.078 / 0.026 | 0.076 / 0.025 | 0.001 / 0.000 |
| B-cvss | 0.410 / 0.243 | 0.413 / 0.244 | 0.396 / 0.248 | 0.368 / 0.215 | 0.013 / 0.002 |
| B-epss | 0.153 / 0.089 | 0.156 / 0.095 | 0.137 / 0.079 | 0.124 / 0.070 | 0.008 / 0.003 |
| B-kev-cvss | 0.410 / 0.227 | 0.413 / 0.224 | 0.381 / 0.201 | 0.354 / 0.175 | 0.016 / 0.006 |
| B-combo | 0.282 / 0.140 | 0.286 / 0.142 | 0.256 / 0.118 | 0.235 / 0.108 | 0.018 / 0.005 |
| B-exposure | 0.575 / 0.476 | 0.479 / 0.390 | 0.444 / 0.371 | 0.420 / 0.349 | 0.081 / 0.033 |
| G-reach | 0.523 / 0.318 | 0.468 / 0.287 | 0.430 / 0.266 | 0.405 / 0.242 | 0.032 / 0.008 |
| G-exposure-hop | 0.648 / 0.673 | 0.553 / 0.524 | 0.510 / 0.494 | 0.485 / 0.471 | 0.284 / 0.109 |
| G-privesc | 0.184 / 0.116 | 0.180 / 0.112 | 0.156 / 0.089 | 0.143 / 0.081 | 0.019 / 0.007 |
| G-centrality | 0.342 / 0.236 | 0.334 / 0.223 | 0.303 / 0.196 | 0.281 / 0.183 | 0.039 / 0.031 |
| G-mincut | 0.649 / 0.674 | 0.535 / 0.481 | 0.495 / 0.454 | 0.471 / 0.433 | 0.202 / 0.083 |
| G-greedy | 0.570 / 0.442 | 0.491 / 0.350 | 0.454 / 0.329 | 0.429 / 0.307 | 0.056 / 0.039 |
| G-greedy-noepss | 0.647 / 0.662 | 0.530 / 0.455 | 0.492 / 0.432 | 0.467 / 0.410 | 0.159 / 0.099 |
| G-factor-000 (p̂만) | 0.163 / 0.102 | 0.166 / 0.105 | 0.142 / 0.083 | 0.129 / 0.071 | 0.018 / 0.005 |
| G-factor-111 | 0.554 / 0.371 | 0.486 / 0.328 | 0.446 / 0.306 | 0.423 / 0.289 | 0.042 / 0.026 |
| O-greedy (오라클) | 0.654 / 0.668 | 0.650 / 0.668 | 0.600 / 0.615 | 0.581 / 0.590 | 0.417 / 0.225 |

- `small-startup`: 환경 200개(평가 시드 0~199), M_eval = 2,000, 제외 0개. 결과 해시는 E0 `8dd83881…`, 기준 노이즈 `e700e8d5…`, T-B `06e4990f…`, T-C `bb069bc7…`입니다. 실행 시간은 160~181초입니다. O-exact는 200개 환경 모두에서 돌았습니다(경로 위 후보 ≤ 60).
- `mid-enterprise` 예비: 환경 30개(시드 2000~2029), 환경당 VulnInstance 평균 2,019개, 해시 `080b9985…`, 361초, 최대 메모리 0.79 GB.
- 전체 표(방법 23개, k₅₀·P@k·WPR@k·PCR@k·NG@k 포함)는 `uv run asset-graph report runs/<실험>`으로 봅니다.

#### 통계 요약 (HL 추정치와 BCa 95% CI, AURRC)

| 항목 | small E0 | small 기준 노이즈 T-A | mid 예비 |
|---|---|---|---|
| Δ_filter = G-reach − B-combo | 0.240 [0.221, 0.259] | 0.178 [0.158, 0.200] | 0.006 [0.002, 0.018] |
| Δ_order = G-greedy − G-reach | 0.037 [0.028, 0.044] | 0.011 [0.006, 0.019] | 0.019 [0.012, 0.033] |
| H1 형식(G-greedy − B-combo, RR@10, 여유 0.10): HL / 단측 LB95 → 규칙 결과 | 0.299 / 0.268 → 지지 | 0.192 / 0.160 → 지지 | 0.025 / 0.012 → 부분 지지 |
| H3 형식(요인 설계): ME_reach / ME_privesc / ME_hop / IE_reach×privesc → 규칙 결과 | 0.183 / 0.007 / 0.197 / −0.011 → 지지 안 됨 | 0.152 / 0.003 / 0.161 / −0.008 → 지지 안 됨 | 0.007 / 0.001 / 0.016 / −0.001 → 지지 안 됨 |

읽는 법:

- **H3 형식이 지지 안 됨인 이유**: reach 주효과는 privesc보다 크지만(차이의 CI 하한 > 0), hop(노출 거리) 주효과가 reach보다 조금 크고 reach × privesc 상호작용이 음수입니다. 검토 수정 전에는 (0,0,0) 셀에 그래프 필터가 숨어 있어 ME_reach가 0.017로 작게 나왔습니다(지금 0.152). 판정 결과는 수정 전후 모두 "지지 안 됨"이지만, 수정 전 값은 정의가 틀린 값이었습니다.
- **H1·H3 "규칙 결과"는 확증 판정이 아닙니다.** DESIGN.md §2.2의 규칙을 이 실행의 데이터에 적용해 본 값입니다. H1의 확증 셀은 `mid-enterprise` 평가 시드이고 아직 돌리지 않았습니다.
- **mid 예비에서 H1 형식 효과는 여유 0.10보다 훨씬 작습니다**(HL 0.025). 검정력 근사로는 N을 늘려도 "지지"에 닿지 않습니다. 사전 등록 초안([docs/prereg/prereg-v1.md](docs/prereg/prereg-v1.md) §6)에 이 결과를 남겼고, 여유는 바꾸지 않았습니다. 이 셀에서는 오라클의 RR@10도 0.225에 그칩니다. 피싱 사용자와 유출 키처럼 취약점 없이 목표에 닿는 진입점이 위험의 큰 몫이어서, 인스턴스 패치만으로 줄일 수 있는 위험이 작기 때문입니다.
- **small에서 그래프 방법의 이득은 대부분 Δ_filter(경로 밖 걸러내기)입니다.** 노이즈가 없을 때 0.240, 기준 노이즈에서 0.178이고, 경로 위 순서를 바꾼 몫(Δ_order)은 0.01~0.04입니다. DESIGN.md §6.1이 예고한 구성 효과입니다. f_on(경로 위 인스턴스 비율)은 small 평균 0.128입니다.
- **p̂를 EPSS로 만든 `G-greedy`가 유형별 고정값을 쓴 `G-greedy-noepss`보다 낮습니다**(모든 조건). EPSS가 대부분 매우 작아 p̂ ≈ 0인 간선이 많기 때문입니다(DESIGN.md §9.3 v0.2 메모). 조정 없음 조건의 결과이며, κ·τ_e 보정은 하지 않았습니다.
- **생성기 건전성 점검 S1(T-C에서 B-combo > B-cvss)은 실패했습니다**: T-C에서 B-cvss − B-combo = 0.129 [0.113, 0.145]. v0.1에서 본 "CVSS 결측은 맨 뒤" 규칙의 필터 효과가 T-C에서도 남기 때문으로 보입니다. DESIGN.md §2.3에 따라 진리 모델은 바꾸지 않았습니다.
- 진리 모델 T-B/T-C에서도 방법 간 순위는 T-A와 대체로 같고 값만 조금 낮았습니다. small 환경에서는 진리 확률보다 그래프 구조가 결과를 더 크게 좌우한다는 뜻입니다.
- WPR@k는 대부분의 방법에서 0.7~1.0입니다. ε_MC(R(G\*) 표준오차의 2배)가 단일 패치 효과보다 큰 경우가 많아서이며, 오라클도 0.3~0.7입니다(정의 재검토는 사전 등록 결정 항목 C8).

#### 균등 추출 민감도 (small, 기준 노이즈, T-A)

`e1-small-uniform`: 층화 대신 풀 전체에서 균등 추출(환경당 L1 비율 0.5%, L2 0.03%; 층화 조건은 3.2%, 1.8%). 커밋 `ebb6302`, 139초, 해시 `5e687a04…`. AURRC / RR@10: B-cvss 0.416 / 0.279, B-epss 0.108 / 0.045, B-combo 0.274 / 0.088, G-reach 0.468 / 0.350, G-mincut 0.521 / 0.481, G-greedy 0.483 / 0.379, G-greedy-noepss 0.517 / 0.465, O-greedy 0.618 / 0.633. Δ_filter 0.190 [0.167, 0.212], Δ_order 0.005 [0.002, 0.011]. KEV·이후 등재 CVE가 거의 없으면 EPSS·KEV 신호가 가진 정보가 줄어 B-epss와 B-combo가 떨어지고, 그래프 방법의 이득은 여전히 대부분 경로 필터에서 나옵니다.

#### ρ_miss 스윕 (H4 형식, mid 예비)

`pilot-mid-sweep`: mid-enterprise, T-A, η = 0.1, 시드 2000~2029(N = 30, 제외 0), 397초, 해시 `02636efa…`(검토 수정 전후 같음: G-greedy와 B-combo만 쓴다). 같은 환경 시드에서 ρ_miss만 바꿨고, G\*는 ρ에 따라 바뀌지 않습니다(그래서 B-combo AURRC는 모든 ρ에서 0.0178로 같습니다).

| ρ_miss | 0 | 0.1 | 0.2 | 0.3 | 0.4 | 0.5 | 0.6 | 0.7 | 0.8 | 0.9 |
|---|---|---|---|---|---|---|---|---|---|---|
| AURRC G-greedy | 0.089 | 0.070 | 0.056 | 0.046 | 0.044 | 0.038 | 0.025 | 0.022 | 0.018 | 0.018 |
| D(ρ) = G-greedy − B-combo | 0.072 | 0.053 | 0.038 | 0.028 | 0.026 | 0.021 | 0.008 | 0.004 | −0.000 | 0.000 |

첫 교차 ρ\* = 0.79(교차 2회), 부트스트랩 95% 구간 [0.59, ∞) → H4 규칙 결과 "부분 지지"(점추정만 (0, 0.9] 안). ρ = 0.8~0.9에서 D가 0 근처를 오가므로 교차 시점은 불안정합니다. 예비 실험이며 확증 판정이 아닙니다.

#### 계산 예산 실측 (DESIGN.md §9.6)

| 프로파일 | 환경당 VulnInstance / 간선 | 경로 위 후보 \|C\| (Ĝ / G\*) | M_sel, K_g | G-greedy 환경당 | O-greedy 환경당 | 환경당 전체(모든 방법 + 평가) |
|---|---|---|---|---|---|---|
| small-startup | 180 / 161 | 19 / 25 | 512, 20 | < 0.02 s | < 0.02 s | 0.8 s (O-exact 포함) |

시간은 같은 기기의 단일 프로세스 측정값이며 실행마다 10~30% 달라집니다(mid·large 행은 검토 수정 후 재실행 값).
| mid-enterprise | 2,019 / 1,631 | 197 / 269 | 512, 20 | 2.1 s | 3.3 s | 11.5 s |
| multi-account-large | 19,161 / 31,428 | 1,777 / 2,673 | 128, 10 | 136 s | 213 s | 427 s |

설계 추정(§9.6)은 mid의 1방법 환경당 약 100초였습니다. 벡터화 전파와 후보 일괄 평가로 실측은 이보다 훨씬 작습니다. `multi-account-large` 3개 환경은 1,282초(최대 메모리 1.35 GB)였습니다. 이 프로파일에서는 K = 50개 패치로 줄일 수 있는 위험 자체가 작습니다(3개 환경: O-greedy AURRC 0.005, 다른 방법 ≤ 0.001, 해시 `89d5e4f2…`). 인스턴스가 약 19,000개라 예산 50은 0.3%에 불과하기 때문입니다.

**v0.3: `multi-account-large` N = 30** (`experiments/large-n30.yaml`, 시드 2000~2029, 탐색 전용). 15,297초(약 4.2시간, 환경당 510초), 최대 메모리 1.35 GB, 결과 해시 `11e727f9…`. 시드 2000~2002의 환경별 값은 위 3개 환경 실행과 같습니다.

| 방법 | AURRC 평균 | RR@10 평균 |
|---|---|---|
| O-greedy(오라클) | 0.0091 | 0.0079 |
| G-greedy | 0.0010 | 0.00056 |
| G-centrality | 0.00087 | 0.00045 |
| G-mincut | 0.00085 | 0.00030 |
| G-exposure-hop | 0.00084 | 0.00027 |
| B-exposure | 0.00055 | 0.00022 |
| G-privesc | 0.00022 | 0.00009 |
| B-combo | 0.00006 | 0.00003 |
| B-random | 0.00001 | 0.000003 |

그래프 방법이 점수 기준선보다 일관되게 높지만(G-greedy − B-combo: HL 0.0005, BCa95 [0.0003, 0.0010], Cliff δ 0.94) 절대 크기는 작습니다. 오라클조차 위험의 1% 미만만 줄이므로, 이 규모에서 방법 차이를 보려면 K를 인스턴스 수에 비례해 키운 조건이 필요합니다(v0.4 후보). 이 실행은 중단 없이 끝나 `--resume`을 쓰지 않았습니다.

### 연구: 되는 것과 안 되는 것

| 구분 | 되는 것 (v0.3) | 아직 안 되는 것 |
|---|---|---|
| 데이터 | KEV git 커밋·EPSS 일자 파일·cvelistV5 일일 zip을 매니페스트와 sha256으로 내려받고 검증 | 여러 t₀ 반복(현재 t₀ 1개), KEV 중간 커밋을 이용한 "추가 후 삭제" 개수 보고 |
| CVE 풀 | 층화 추출, 1회 추출 확률과 근사 포함 확률, yᵥ, 삭제 규칙 (a), 민감도 "CVSS 보유 CVE만", **균등 추출 민감도**(`e1-small-uniform`) | 삭제 (a) 항목을 뺀 풀, 정확한 포함 확률 |
| 생성기 | 프로파일 3종(`small-startup`, `mid-enterprise`, `multi-account-large`), 규칙 R1~R8, 진리 모델 **T-A·T-B·T-C**, **관측 노이즈 ρ_miss·ρ_spur**, **규칙 불일치 η_hidden·η_false**(`rules/variants/`) | T-A-corr, ρ_stale(이전 에폭), f_on 제어(측정만 함), 다른 클라우드 의미론 |
| 우선순위 방법 | 점수 기준선 5종 + 민감도 2종, **`B-exposure`, `G-reach`, `G-exposure-hop`, `G-privesc`, `G-centrality`, `G-mincut`, `G-greedy`, `G-greedy-noepss`, `G-factor` 8셀** | `B-ssvc`, τ_e·κ 보정(모든 결과가 "조정 없음") |
| 오라클 | **`O-greedy`, `O-exact`**(k ≤ 3, 후보 ≤ 60) | k > 3 정확 최적 |
| 평가 | RR@k, AURRC와 몬테카를로 표준오차, k₅₀·k₉₀, **NG@k(O-greedy·O-exact 기준), Δ_filter/Δ_order, PCR@k, P@k, WPR@k** | ΔEffort@k, NG@k의 부트스트랩 CI, RBO 순위 안정성 |
| 통계 | **단측 Wilcoxon(여유 포함), HL과 하한, BCa CI, Cliff's δ, Holm, 요인 효과, ρ\*와 CI, §2.2 판정 규칙, 예비 검정력 N, ρ 스윕** | 시뮬레이션 기반 검정력 |
| 사전 등록 | 초안([docs/prereg/](docs/prereg/)), 변경 기록, 확증 실험 파일, 태그 없이는 확증 실행 거부 | **서명 태그 `prereg-v1`**(소유자의 키와 검토가 필요), OSF 등록, **확증 실험 H1·H3·H4 실행** |
| 사람 판정 | 영향 유형 라벨링 표본·양식·점수 도구(`label-sample`, `label-score`), [라벨링 안내](docs/labeling-guide.md), [노출 기록](docs/exposure-log.md) | **2인 독립 라벨링과 κ**(사람 작업, 미완). 그래서 분류표 오분류율은 미측정 |
| 규모 | `multi-account-large` **N = 30**(탐색, 약 4.2시간) | K를 규모에 비례해 키운 조건, 10⁶ 노드(RQ4) |
| 입력·랩 | 합성 환경. 실제 입력(SBOM·스캔·Kubernetes·IAM)은 triage 모드가 받음(위) | 실제 입력을 정답 있는 평가에 쓰는 경로(정답이 없음), Cartography 가져오기, 의도적 취약 랩(RQ5) |
| LLM | 해당 없음. 이 프로젝트에는 LLM 방법이 없습니다. **실제 모델 결과 없음** | — |
| 기타 | CLI `fetch`·`synth`·`run`(`--resume`: 중단 후 이어 가기, 결과 동일)·`sweep`·`report`·`label-sample`·`label-score`, 실행 매니페스트, 비밀 패턴 검사와 린트 | 선행 연구 체계적 조사(§5) |

### 연구 질문

> 같은 패치 예산에서, 그래프 기반 우선순위(도달 가능성, 권한 상승 경로, 노출)는 CVSS 단독, EPSS 단독, CVSS+EPSS+KEV 조합보다 **합성 진리 그래프에서** 중요 자산으로 가는 공격 경로를 더 많이 끊는가? 그 이득은 경로 위 취약점 비율, 인벤토리 누락, 방어자 규칙과 실제 공격 가능성의 불일치에 따라 어떻게 달라지는가?

관측이 완전하면 그래프 방법이 이기는 것은 구성상 당연합니다. 그래서 이 프로젝트는 "이기는가"보다 **"어떤 조건까지 이득이 남는가"**를 측정합니다. 세부 질문(RQ1~RQ5)과 사전 등록 가설은 [DESIGN.md §2](DESIGN.md#2-연구-질문-research-questions)에 있습니다.

### 접근 방식

1. **합성 환경 생성**: 시드로 결정되는 생성기가 네트워크, 워크로드, 소프트웨어 구성 요소, 신원, 권한, 중요 자산을 만듭니다. 구성 요소에는 **실제 공개 CVE와 그 CVSS/EPSS/KEV 값**을 붙입니다. 값은 기준 시점 t₀에 실제로 존재했던 데이터 스냅샷에서 읽습니다.
2. **진리와 관측의 분리**: 진리 그래프 G\* = R\*(W\*)와 방어자 관측 그래프 Ĝ = R̂(Ŵ)를 따로 만듭니다. Ŵ는 구조 관계를 ρ_miss로 지우고 ρ_spur로 더한 인벤토리이고, R\*는 방어자 규칙 R̂에서 일부 간선을 막고(R_false) 숨은 규칙(R_hidden)을 더한 것입니다. 우선순위 방법은 Ĝ만 받습니다. 이 규칙은 정적 import 검사 테스트로 강제합니다.
3. **우선순위 비교**: 각 방법이 패치할 CVE 인스턴스 순서를 정합니다.
4. **평가**: 진리 그래프에서 몬테카를로 공격자 시뮬레이션(공통 난수)으로 중요 자산 침해 위험이 얼마나 줄었는지 측정합니다. 선택용(`select`)과 채점용(`eval`) 난수 세계는 분리합니다.

### 핵심 지표

| 지표 | 의미 | v0.2 |
|---|---|---|
| RR@k | 상위 k개 패치 후 합성 진리 그래프에서 중요 자산 침해 위험이 줄어든 비율 | ✔ |
| AURRC | 예산 1~K 구간의 위험 감소 곡선 아래 면적 | ✔ |
| k₅₀, k₉₀ | 위험을 50%/90% 줄이는 데 필요한 패치 수(K에서 우측 중도절단) | ✔ |
| f_on | 경로 위 취약점 인스턴스 비율 | ✔ (측정) |
| NG@k | 무작위(0)와 오라클(1) 사이의 정규화 이득 | ✔ |
| Δ_filter / Δ_order | 이득 중 "경로 밖 걸러내기"와 "경로 위 순서 바꾸기"의 몫 | ✔ |
| PCR@k, P@k, WPR@k | 끊긴 경로 쌍 비율, 경로 위 정밀도, 낭비 패치 비율 | ✔ |
| ρ\* | 그래프 방법의 우위가 사라지는 인벤토리 누락률 | ✔ (예비 스윕만) |

정의와 수식은 [DESIGN.md §7](DESIGN.md#7-평가-지표-정의)에 있습니다.

## 저장소 구조

```
src/asset_graph/
  model/       그래프 스키마, ObservedGraph / TrueGraph 분리
  ingest/      KEV·EPSS·CVE JSON 5 리더, 매니페스트·sha256 검증 다운로드
  signals/     as_of 스냅샷 접근자, 관측 신호, 누수 검사
  attack/      CVE 영향 유형 분류표, 규칙 엔진(R1~R8)
  synth/       CVE 풀, 결과 변수, 생성기(단일·다계정), 진리 모델, 관측 노이즈·규칙 불일치
  propagate.py 범용 비트셋 전파 엔진(벡터화), 탐욕 선택
  sim/         평가 측 몬테카를로 (propagate 재수출)
  prioritize/  점수 기준선과 그래프 방법 (Ĝ만 사용)
  oracle/      O-greedy, O-exact (G*만 사용)
  eval/        지표, 실행기, ρ 스윕, 통계·판정 규칙, 보고서
  labeling.py  영향 유형 라벨링 도구
  triage/      실사용 모드: 스캔·SBOM·Kubernetes·IAM·맥락 파일 읽기, 피드, 그래프, 순위, 보고서, 수집기
  cli.py
rules/ profiles/ experiments/   규칙과 변형, 생성기 프로파일 3종, 실험 정의
docs/                           사전 등록 초안, 노출 기록, 라벨링 안내, 실사용 검증 기록(validation/)
examples/kind-lab/              kind 검증 랩(매니페스트, 맥락 파일, 손으로 쓴 IAM 예제)
scripts/                        kind-lab.sh(실사용 검증), bench_triage.py(처리량), make_fixture.py, check_secrets.py
data/manifest.yaml              실데이터 스냅샷 목록(파일은 커밋하지 않음)
examples/fixture/               합성 fixture (scripts/make_fixture.py로 재생성)
tests/                          누수·정보 흐름·결정론·전수 탐색 대조 테스트 포함
```

## 개발

```bash
uv run ruff check .                          # 린트
uv run python scripts/make_fixture.py        # fixture 재생성 (결정론적)
uvx pre-commit install                       # 선택: 계정 ID·키 형식 문자열 차단 훅
```

CI(`.github/workflows/ci.yml`)는 Python 3.12/3.13/3.14에서 잠금 설치, 린트, 비밀 패턴 검사, 테스트, 샘플 2회 실행 해시 비교를 합니다. 비밀값을 쓰는 job이나 실데이터·무거운 job은 없습니다. `uv run pytest`도 CI와 같은 `ruff check .`를 실행합니다(`tests/test_lint.py`).

무거운 실도구 검증(`.github/workflows/kind-lab.yml`: kind 클러스터, 이미지, Syft·Grype·Trivy, 실제 피드)은 **수동 실행(workflow_dispatch)** job입니다. 비밀값은 쓰지 않습니다.

CI 상태: 커밋 `2a89065`의 GitHub Actions CI는 세 job 모두 성공했습니다. v0.3 커밋의 원격 CI와 수동 kind-lab job은 push 뒤에 확인합니다(미확인). Linux의 샘플 결과 해시가 macOS arm64 값과 같은지는 확인하지 못했습니다. CI는 같은 플랫폼 안에서 두 번 실행한 결과가 같은지만 검사합니다.

## 로드맵 요약

| 버전 | 내용 |
|---|---|
| v0.1 | 스키마, 시점 스냅샷 fetch와 누수 검사, 소형 생성기, 점수 기반 기준선, 평가기 |
| v0.2 | 그래프 방법, 오라클, T-B/T-C, 관측 노이즈·규칙 불일치, 프로파일 3종, 통계·판정 규칙, 계산량 실측, 예비 실험, 사전 등록 초안 |
| 사전 등록 | 소유자 검토와 서명 태그 `prereg-v1`, 그 뒤 확증 실험 |
| **v0.3 (현재)** | 실사용 모드 `triage`(스캔·SBOM·Kubernetes·IAM 입력, 현재 KEV·EPSS·CVE 피드, 보고서·JSON·CSV·GraphML, CI 종료 코드), kind 실사용 검증, 실행 이어 가기, `multi-account-large` N = 30 |
| 다음 | T-A-corr, f_on 제어, RQ1·RQ2 확증(사전 등록 태그 뒤), 실제 클러스터·계정 사용자 피드백 |
| v0.4 | ρ_stale, RQ3, Cartography 입력, 설정 조치 |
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
