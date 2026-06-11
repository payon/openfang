# OpenFang 실행 및 배포 안내서

이 문서는 현재 작업 기준으로 OpenFang을 빌드, 실행, 검증하는 방법과
새로 추가된 회원가입/승인 흐름을 정리한 산출물입니다.

## 1. 빌드

프로젝트 루트에서 실행합니다.

```bash
cargo build --workspace --lib
```

전체 경고까지 엄격하게 확인하려면:

```bash
cargo clippy --workspace --all-targets -- -D warnings
```

전체 테스트를 돌리려면:

```bash
cargo test --workspace
```

추가로 셸 스크립트 검사:

```bash
shellcheck scripts/install.sh
```

참고:
- 현재 환경에서는 `shellcheck`가 설치되어 있지 않으면 위 명령이 실패할 수 있습니다.
- `cargo test --workspace`는 워크스페이스 전체를 검증합니다. 시간이 꽤 걸릴 수 있습니다.

## 2. 실행

설치형 바이너리를 쓸 때:

```bash
openfang start
```

소스에서 바로 실행할 때:

```bash
cargo run -p openfang-cli -- start
```

로컬 접속 주소는 기본적으로 다음과 같습니다.

```text
http://127.0.0.1:4200/
```

LAN 또는 다른 컴퓨터에서 접속하려면:
- `~/.openfang/config.toml`의 `api_listen`을 `0.0.0.0:4200` 같은 외부 바인딩으로 변경합니다.
- 접속은 서버 IP를 사용합니다. 예: `http://192.168.0.156:4200/`

## 3. 최초 관리자 계정 만들기

대시보드의 첫 관리자 계정은 CLI로 만드는 것이 가장 확실합니다.

```bash
openfang auth add-user --name owner --role owner
```

비밀번호 해시를 직접 만들고 싶으면:

```bash
openfang auth hash-password
```

생성된 해시는 대시보드 계정의 `password_hash`로 사용합니다.

## 4. 회원가입과 승인 흐름

현재 대시보드 인증은 다음 흐름으로 동작합니다.

- 회원가입은 로그인 창의 `회원가입` 탭에서 요청합니다.
- 신규 계정은 `pending` 상태로 저장됩니다.
- 관리자는 대시보드의 `설정 > 계정` 화면에서 승인 또는 거절할 수 있습니다.
- 승인된 계정만 로그인할 수 있습니다.
- 거절된 계정은 로그인 시 거절 사유가 표시됩니다.

## 5. 계정 저장 위치

대시보드 계정은 더 이상 `config.toml`에 직접 넣는 방식이 아닙니다.

- 계정 저장소: `~/.openfang/data/openfang.db`
- 런타임 설정: `~/.openfang/config.toml`

즉:
- `config.toml`은 서버 바인딩, 모델, 공급자 키, 시스템 설정용입니다.
- 계정/승인/세션 흐름은 SQLite DB가 담당합니다.

## 6. 관리자 화면

관리자에게 보이는 계정 탭에서는 다음을 할 수 있습니다.

- 계정 목록 확인
- 승인 대기 계정 승인
- 승인 대기 계정 거절
- 승인된 계정 비밀번호 재설정
- 계정 삭제
- 역할 변경

## 7. 빠른 확인 순서

1. `openfang auth add-user --name owner --role owner`
2. `openfang start`
3. 브라우저에서 `http://127.0.0.1:4200/` 접속
4. 계정 탭에서 다른 사용자를 추가하거나, 로그인 화면에서 회원가입 신청
5. 관리자 계정으로 승인
6. 승인된 계정으로 다시 로그인

## 8. 문제 해결

- 로그인 창이 안 나오면:
  - 브라우저 캐시를 비우고 새로고침합니다.
  - 서버가 최신 빌드로 실행 중인지 확인합니다.

- 다른 PC에서 접근이 안 되면:
  - `api_listen`이 `0.0.0.0:4200`인지 확인합니다.
  - 방화벽이 4200 포트를 막지 않는지 확인합니다.

- 계정이 계속 `pending`이면:
  - 관리자 계정으로 로그인한 뒤 `설정 > 계정`에서 승인합니다.

- `shellcheck`가 없으면:
  - 패키지를 설치한 뒤 다시 실행합니다.

## 9. 검증 기록

이번 작업에서 확인한 명령은 다음과 같습니다.

- `cargo build --workspace --lib`
- `cargo clippy --workspace --all-targets -- -D warnings`
- `cargo test --workspace`
- `cargo test -p openfang-api --test api_integration_test`

모두 통과했습니다.
