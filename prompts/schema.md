# 이벤트 스키마

한 줄이 SBI 요청 하나다. 값이 없으면 `null`.

| 필드 | 무엇 |
|---|---|
| `ts` | 밀리초 단위 시각 |
| `iface` | 인터페이스 (N10·N35 …) |
| `method` | HTTP 메서드 |
| `path` | 요청 경로. 가입자 식별자가 들어 있을 수 있다 |
| `src_nf` · `dst_nf` | 와이어에서 본 발신·수신 네트워크 기능 |
| `user_agent` | 발신자가 **스스로 적은** 이름. 아무도 검증하지 않는다 |
| `src_addr` · `src_port` · `dst_addr` · `dst_port` | 주소·포트 |
| `raw_body` | 본문 (대개 null) |
| `event_id` | 이벤트 고유 id |
| `session` | 수집 회차 |

공격 파일에는 `label` 이 붙어 있다 — `attack_root` 는 공격자가 직접 보낸 요청,
`attack_derived` 는 그 요청 때문에 프록시가 되물은 것이다. **채점은 `attack_root`
기준**이므로 규칙도 그것을 겨냥하면 된다.
