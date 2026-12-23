# WireGuard Forwarder for Android

[한국어](README.md) | [English](README.en.md)

Android의 VPN 슬롯을 쓰지 않고 WireGuard 서버 안쪽의 서비스에 접속하는 TCP 포트 포워더입니다.

## 프로젝트 목적

Android는 VPN 앱을 한 번에 하나만 켤 수 있습니다. 이 앱은 WireGuard를 앱 안의 사용자 공간에서 실행하고 로컬 포트나 프록시로 연결해, 다른 VPN을 켠 상태에서도 내부 서비스를 쓸 수 있게 하려고 만들었습니다.

## 주요 기능

- `.conf` 파일, QR 코드, 직접 입력으로 프로필 등록
- 여러 WireGuard 프로필 동시 연결과 규칙별 프로필 지정
- TCP 포워딩, HTTP → HTTPS 변환, SNI·Host 기반 도메인 제한
- 대상 주소에 따라 경로를 나누는 SOCKS5·HTTP 프록시
- 암호화된 설정 백업·복원, 부팅 후 연결, 네트워크 변경 시 재연결

## 구조

```text
앱·브라우저 ─▶ 127.0.0.1 포트 / 프록시 ─▶ Go 엔진 (사용자 공간 WireGuard) ─▶ 원격 서비스
                       Java 앱 (화면·프로필·포그라운드 서비스)
```

## 기술적으로 다룬 문제

- **Go와 Android 연결:** 네트워크 엔진은 Go로 만들고 gomobile로 Java 앱에 포함했습니다.
- **설정 보호:** 개인키가 든 프로필은 Android Keystore 기반 AES-256-GCM으로 저장합니다.
- **인증서 검증:** HTTPS 변환 모드에서도 Android가 신뢰하는 인증기관과 도메인을 확인합니다.

## 기술 스택

Java, Android SDK, Go, gomobile, WireGuard, Wireproxy, Docker, GitHub Actions

## 빌드

```bash
docker compose run --rm --build apk
```

설정과 사용 방법은 [사용 설명서](docs/USER_GUIDE.md)를 참고하세요. 예시 주소는 모두 가상의 값입니다.

## 진행도

- [x] 프로필, 포워딩, 프록시, 백업 기능 구현
- [x] Docker와 GitHub Actions 빌드 구성

## TODO

- [ ] 기기별 장시간 백그라운드 안정성 측정
- [ ] 다른 VPN과 함께 쓸 때의 호환성 정리
- [ ] Go 엔진 단위 테스트 보강
- [ ] UDP 포워딩 검토

개발 과정에서 AI 코딩 도구를 활용했습니다.
