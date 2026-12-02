# 실사용 검증 기록: kind 랩 (v0.3)

`asset-graph triage`를 실제 도구의 실제 출력으로 끝까지 돌린 기록입니다. 대상은 **로컬 kind 클러스터 하나**뿐이고, 원격·운영 클러스터와 실제 AWS 계정에서는 돌리지 않았습니다. IAM 입력(`examples/kind-lab/iam.json`)은 손으로 쓴 파일입니다.

## 재실행: 구현 리뷰 v0.3 수정 뒤 (2026-12-03)

독립 구현 검토(v0.3)가 이 랩 결과에서 순위 결함을 찾았습니다. 인터넷에 노출된 KEV CVE-2021-41773은 778위, CVSS v2만 있고 배포판이 "negligible"로 평가한 CVE-2005-2541은 4·5위였습니다. 고친 코드로 같은 절차를 다시 돌린 결과입니다.

- 일시: 2026-12-03 04:22~04:37 KST (868초, Grype·Trivy DB 다운로드 포함)
- 코드: 커밋 `36d28cf`(코드는 모두 커밋된 상태, 문서만 수정 중인 작업 트리), 같은 도구·이미지 digest(아래 표)
- `scripts/kind-lab.sh`는 이제 kubeconfig를 출력 디렉터리에 씁니다. 실행 뒤 `~/.kube/config`에 이 클러스터 항목이 없음을 확인했습니다.
- `collect-k8s` 수집 수는 처음 실행과 같습니다. 출력 `cluster.json`에는 `last-applied-configuration` 주석과 `managedFields`가 없습니다.

```
ranked 2896 vulnerability instances (863 CVEs) on 13 workloads; 761 on a path to a crown jewel; cut set 395; 18.1s
   1  CVE-2021-42013   httpd                        KEV PATH hops=1   web/Deployment/frontend
   2  CVE-2020-15999   libfreetype6                 KEV PATH hops=1   app/Deployment/api
   3  CVE-2024-38475   httpd                        KEV PATH hops=1   web/Deployment/frontend
   4  CVE-2023-44487   libnghttp2-14                KEV      hops=1   app/Deployment/api
   5  CVE-2023-44487   libnghttp2-14                KEV      hops=1   web/Deployment/frontend
   6  CVE-2023-44487   tomcat-coyote                KEV      hops=1   app/Deployment/api
   7  CVE-2021-41773   httpd                        KEV      hops=1   web/Deployment/frontend
   8  CVE-2021-44790   httpd                            PATH hops=1   web/Deployment/frontend
   ...
[kind-lab 04:37:18] triage exit code 1 (1 = --fail-on kev-on-path matched)
```

| 항목 | 처음 실행(`7c72b5b`) | 수정 뒤(`36d28cf`) |
|---|---|---|
| CVE-2021-41773(KEV, 랜섬웨어 사용, 노출된 frontend) | 778위, hops 없음 | **7위**, hops 1 |
| CVE-2005-2541(tar, CVSS v2만, negligible, 수정 없음) | 4·5위 | 1,225위(cache, 심각도 표시 없음), 2,382위 이후(negligible) |
| 인터넷 노출 인스턴스 1,490개 중 hops 없음 | 1,041개 | 0개 |
| 경로 위 / 절단 집합 | 772 / 397 | 761 / 395 |
| 상위 50개 중 "수정 없음" | 10개 | 2개 |

- 경로 위 항목이 11개 줄어든 것은 CVSS v2만 있는 CVE를 더는 원격 코드 실행으로 보지 않기 때문입니다.
- CVE-2023-44487(HTTP/2 Rapid Reset, DoS 전용 KEV)이 4~6위에 온 것은 기본 방법이 진입점 거리가 같으면 KEV를 먼저 두기 때문입니다(README "안 되는 것").
- KEV 10개 중 4개가 경로 위에 있어 종료 코드 1은 그대로입니다. 경로 위 761개 중 648개는 두 중요 자산에, 113개는 customer-db에만 닿습니다.
- 데이터: KEV `c376a07b…`(catalogVersion 2026.11.30, cisagov/kev-data 커밋 `cba9bd5e`로 고정), EPSS 2026-12-02T12:00:21Z `97ed7c54…`, cvelistV5 커밋 `4f373e4565b2`(레코드 863개 모두 `ok`).

아래는 처음 실행(커밋 `7c72b5b`)의 기록입니다.

## 실행

- 일시: 2026-12-02 22:57~23:05 KST (8분 41초, 스캐너 DB 다운로드 제외. Grype·Trivy DB는 30분 전 같은 절차의 첫 실행에서 받은 캐시를 썼습니다)
- 코드: 커밋 `7c72b5b`를 새로 clone한 디렉터리, README대로 `uv tool install git+file://<clone>`로 설치한 `asset-graph 0.3.0`
- 기기: Apple Silicon 노트북(arm64), Rancher Desktop(Docker 29.9.2), 이미지 플랫폼 `linux/arm64`
- 명령: `scripts/kind-lab.sh <출력 디렉터리>` (docker 잠금 아래에서 실행)

| 도구·이미지 | 버전 / digest |
|---|---|
| kind | v0.33.0 (바이너리 sha256 `0c8c7dbe…` 확인) |
| kind 노드 | `kindest/node:v1.37.0@sha256:a1ed56cf…` (Kubernetes v1.37.0) |
| kubectl | 클라이언트 v1.37.3 |
| Syft | `anchore/syft:v1.57.2@sha256:e97e20b6…` |
| Grype | `anchore/grype:v0.122.1@sha256:66158370…` |
| Trivy | `aquasec/trivy:0.77.0@sha256:6c905f47…` |
| 배포한 이미지 | httpd 2.4.49 `@sha256:dcba0d12…`, tomcat 9.0.30 `@sha256:cba009c0…`, redis 6.0.5 `@sha256:800f2587…`, nginx 1.18.0 `@sha256:e90ac533…`, postgres 12.2 `@sha256:d96835c9…` |

전체 digest는 [scripts/kind-lab.sh](../../scripts/kind-lab.sh)와 [examples/kind-lab/lab.yaml](../../examples/kind-lab/lab.yaml)에 있습니다.

## 단계별 결과

1. **클러스터와 워크로드**: 5개 워크로드(web/frontend, app/api, app/cache, app/worker, data/db)가 모두 `Running`. kind 기본 구성 요소(coredns, kindnet, kube-proxy, etcd, apiserver 등)도 함께 돌았습니다.
2. **`asset-graph collect-k8s --context kind-asset-graph-lab`**: 서버 v1.37.0. 수집 수: ClusterRole 78, ClusterRoleBinding 65, Role 13, RoleBinding 13, ServiceAccount 55, Pod 14, Deployment 6, ReplicaSet 6, DaemonSet 2, StatefulSet 1, Service 5, Ingress 1, NetworkPolicy 2, Namespace 8. HTTPRoute는 "not installed"로 건너뜀. Secret은 요청하지 않았습니다.
3. **스캔**: Grype JSON 5개(매칭 httpd 440, tomcat 1,056, redis 303, nginx 550, postgres 553), Syft CycloneDX·SPDX 각 5개, Grype가 Syft CycloneDX SBOM에서 만든 CycloneDX 취약점 문서 1개(redis, 303), Trivy JSON 1개(httpd).
4. **`asset-graph triage --update-feeds ...`** (입력: Grype 4개 + Trivy 1개 + Grype CycloneDX 1개 + SPDX 1개, cluster.json, context.yaml, iam.json; `--fail-on kev-on-path`):

```
ranked 2896 vulnerability instances (863 CVEs) on 13 workloads; 772 on a path to a crown jewel; cut set 397; 23.7s
   1  CVE-2021-42013   httpd                        KEV PATH hops=1   web/Deployment/frontend
   2  CVE-2020-15999   libfreetype6                 KEV PATH hops=1   app/Deployment/api
   3  CVE-2024-38475   httpd                        KEV PATH hops=1   web/Deployment/frontend
   4  CVE-2005-2541    tar                              PATH hops=1   app/Deployment/api
   5  CVE-2005-2541    tar                              PATH hops=1   web/Deployment/frontend
   6  CVE-2021-44790   httpd                            PATH hops=1   web/Deployment/frontend
   ...
[kind-lab 23:05:43] triage exit code 1 (1 = --fail-on kev-on-path matched)
```

   - 23.7초 중 22.8초는 CVE 레코드 863개를 처음 받는 시간이었습니다(그 뒤 같은 입력은 약 1.2초).
   - 종료 코드 1: KEV 항목 10개 중 4개가 중요 자산 경로 위에 있어 `--fail-on kev-on-path` 조건에 걸렸습니다(의도한 동작).
5. **정리**: `kind delete cluster`로 클러스터와 kubeconfig 항목을 지웠습니다.

## 출력 일부 (report.md)

1위 항목:

```
### 1. CVE-2021-42013 in httpd 2.4.49 on web/Deployment/frontend
- KEV yes, EPSS 1.000 (percentile 1.000), CVSS 9.8 v3.1 (CISA-ADP), impact remote_code_exec, hops 1
- why: on a path from an entry point to crown jewel(s) customer-db, report-archive; 1 step(s) from an
  entry point; on an internet-facing workload; in CISA KEV (known exploited) since 2021-11-03;
  known ransomware use; EPSS 1.000; CVSS 9.8; impact type remote_code_exec
- path: start: internet → network access to web/Deployment/frontend → code execution on
  web/Deployment/frontend  [CVE-2021-42013 in httpd@2.4.49] → allowed network flow → network access
  to app/Deployment/api → privileges of db:app-user  [via CVE-2020-17527 in tomcat-coyote@9.0.30]
  → crown jewel customer-db
```

app/worker의 항목은 클러스터 전체 Pod 생성 권한(ClusterRole `pod-launcher`)을 통한 경로를 보여 줍니다:

```
... → code execution on app/Deployment/worker  [CVE-2023-4863 in libwebp6@0.6.1-2]
    → privileges of k8s:sa:app/worker → privileges of k8s:cluster-admin → crown jewel customer-db
```

- 경로 위 항목 772개 중 659개는 두 중요 자산(customer-db, report-archive)에, 113개는 customer-db에만 닿습니다. report-archive(S3)는 cluster-admin이 app/api로 Pod를 띄우고 그 ServiceAccount의 IRSA 역할(`report-exporter`, 손으로 쓴 IAM 파일)이 읽는 경로입니다.
- cache(redis)는 NetworkPolicy가 app/api만 허용하므로 frontend에서 바로 닿지 않고, db(postgres)는 `app` 네임스페이스의 api만 허용합니다. 둘 다 api를 거치는 경로로만 경로 위에 놓였습니다.
- 커버리지: kind 시스템 이미지 8개는 스캔이 없어 "스캔 없는 실행 중 이미지"로 보고됐습니다. CVE ID가 없는 Debian 권고(DLA/DSA) 9건은 순위 없이 따로 보고됐습니다.
- 신호 출처: 1,763개 인스턴스는 CVE 레코드의 CVSS, 1,111개는 레코드에 CVSS가 없어 스캐너(NVD) CVSS, 22개는 CVSS 없음.

## 데이터

| 피드 | 데이터 시각 | sha256 | 비고 |
|---|---|---|---|
| KEV | 2026-11-30T19:44:39Z (catalogVersion 2026.11.30, 1,810건) | `c376a07bbfb5b1b9…` | 이 실행에서는 GitHub 커밋 고정에 실패해 cisa.gov 피드를 썼습니다(아래) |
| EPSS | 2026-12-02T12:00:21Z (model v2026.06.15, 416,792 CVE) | `97ed7c54b16e8d6b…` | `epss_scores-current.csv.gz` → 날짜 파일로 리디렉트 |
| CVE JSON 5 | cvelistV5 커밋 `e45ac3f98d03` (2026-12-02T13:59:51Z) | 레코드별(863개 모두 `ok`) | |

**이 실행에서 찾은 결함**: cisagov/kev-data의 기본 브랜치는 `develop`이라 `commits/main` 조회가 HTTP 422로 실패했고, 코드는 설계대로 고정되지 않은 cisa.gov 피드로 대체했습니다. 커밋 `a0ca7f6`에서 `commits/HEAD`(기본 브랜치)로 고쳤고, 새 clone 검증에서 KEV가 커밋으로 고정되는 것을 확인했습니다(README "실사용 검증").

## 다시 돌리기

```bash
uv tool install git+https://github.com/ch015/asset-graph
git clone https://github.com/ch015/asset-graph && cd asset-graph
scripts/kind-lab.sh /tmp/asset-graph-lab        # docker, kind, kubectl 필요. 디스크 약 6 GB(스캐너 DB)
```

결과는 그날의 KEV·EPSS·CVE 데이터와 스캐너 DB에 따라 달라집니다. 순위 1~3위의 구조(인터넷에 노출된 frontend·api의 KEV 원격 실행 취약점이 먼저)는 같은 날 두 번의 실행에서 같았습니다.
