# OmniEsol 보안 표준 아키텍처 — P1 초안 (2026-12-09)

**상태:** 기술 검토용 초안. 고객사 적용 또는 제품 공식 기준으로 승인되지 않음.

## 목표
하나의 공통 통제 ID와 버전별 정책 파일을 통해 설치 유형별 네트워크, OS, Kubernetes, 접근통제, 감사 및 복구 가능성을 평가한다. 제품 호환성, 고객 정책, 법적 요구사항은 별도 승인 절차를 거친다.

## 구축 프로파일
| 프로파일 | 범위 | 핵심 경계 |
|---|---|---|
| standalone | 단일/전통적 WEB-WAS-DB | 서비스/관리/DB 접근 차단 |
| integrated_k8s | 통합형 Kubernetes | 네임스페이스, RBAC, CNI 실효성 |
| separated_erp_uc | ERP/UC 분리형 | ERP 내부망과 UC DMZ 간 허용 흐름 |
| erp_only | ERP 전용 | DB 및 관리망 분리 |
| uc_only | UC 전용 | 외부 접점과 내부 API 분리 |

각 프로파일에서 `security-architecture/policies/omniesol-baseline.v0.1.json`의 `required` 목록이 해당 통제의 범위를 정의한다. 통제 누락과 증거 미확보를 PASS로 해석해서는 안 된다.

## 논리 영역
- **External:** 사용자·인터넷·모바일 접근. 서버의 직접적인 관리 포트 노출 금지.
- **DMZ / Access:** WAF/L7/Reverse proxy 및 승인된 UC/ESS 외부 접점. 실제 적용 여부는 제품 토폴로지별 검토.
- **Application:** ERP/UC WEB·WAS·K8s. 백엔드 호출은 목적지, 포트, 서비스 계정별로 승인.
- **Data:** Oracle/MariaDB/Redis/검색엔진 등. 애플리케이션 및 백업 서비스 이외 접근을 원칙적으로 제한.
- **Management:** Bastion/PAM/배포·모니터링 관리. 인증과 감사 증적을 남긴다.
- **Backup/Audit:** 원본 시스템의 침해와 장애를 고려한 권한 분리 및 복구 시험.

## 허용 흐름 정책의 원칙
1. 모든 구간은 기본 차단. `source_zone, source_identity, destination, protocol, port, purpose, owner, expiration`으로 예외를 등록한다.
2. 외부 사용자의 DB·Kubernetes API·SSH/RDP 직결은 허용하지 않는다.
3. ERP/UC 분리형은 **PC 메신저 윙메뉴 등 ERP 포털 의존 기능**을 기능 시험하고, 불가한 경로는 예외로 열지 말고 제품 정책을 확인한다.
4. 내부/외부 DNS를 분리하면 Proxy 및 인증서, 도메인, 역방향 호출 경로를 별도 검토한다.
5. 제품 기본 통신 포트는 공식 설치 자료 및 실제 패킷·구성 검증을 거친 뒤 승인한다. 포트 번호를 추정하여 정책에 넣지 않는다.

## 수집 및 판정 절차
- **Discover:** 자산, 배포유형, 구성/버전, 네트워크 영역 식별.
- **Collect:** 최소 권한, 읽기 전용으로 설정값과 메타데이터 수집. 비밀·개인정보 원문 제외.
- **Evaluate:** 정책 버전/통제 ID별 PASS, FAIL, NOT_APPLICABLE, NOT_VERIFIED 출력.
- **Review:** 실패 항목은 영향 서비스, 호환성, 예외 승인자, 대체통제 및 기한 검토.
- **Remediate:** 변경 심사와 원복 계획 승인 후에만 별도 실행기로 전달. 이 표준 자체는 변경을 수행하지 않음.

## 보안 진단/조치 API 계약(초안)
```json
{
  "assessment_id": "uuid",
  "asset_id": "opaque-id",
  "deployment_profile": "integrated_k8s",
  "baseline_version": "0.1.0-draft",
  "control_id": "K8S-001",
  "status": "NOT_VERIFIED",
  "evidence_refs": [],
  "collected_at": null,
  "collector_version": null,
  "exception_approval_id": null
}
```

## 책임 및 승인 체계
- **제품 개발/SA:** 실제 필수 통신, 설치 적합성, 성능·기능 영향 검증.
- **보안/CISO:** 통제 위험도, 예외 승인 체계, 감사 요건 승인.
- **인프라 운영:** 서버·클러스터 현황, 수집권한, 운영 변경창구.
- **고객사 담당:** 망 정책·개인정보·승인자 및 서비스 영향 최종 결정.

## 릴리스 게이트
- **P1 → P2:** 통제 ID/스키마 확정, 구축유형별 R&R와 예외 프로세스 검토.
- **P2 → P3:** 오탐률과 증적 신뢰성 측정, 읽기 전용 진단 실환경 승인.
- **P3 → P4:** 자동 조치 허용목록, 승인 토큰, 원복/타임아웃 검증.
- **P4 → P5:** 설치 전/후 검사 결과와 운영 자산 ID 연동 및 감사 추적.

## 초기 미해결 과제
- 실제 OmniEsol 구성·포트·인증 구조 매핑 및 벤더 호환성 점검.
- 단독/통합/분리 구성별 필수/권고/조건부 통제 확정.
- 고객사 IDC·더존 IDC·폐쇄망별 정책 오버레이.
- ISMS-P/개인정보보호 요구사항과 통제의 공식 매핑 및 승인.
- 성능 저하나 기능 차단을 일으키는 강화 설정에 대한 회귀 시험.

**보안 참고:** 기준 파일은 실행 정책 초안이며 컴플라이언스 인증, 취약점 진단 완료 또는 고객사 적합성 증빙으로 사용 불가.
