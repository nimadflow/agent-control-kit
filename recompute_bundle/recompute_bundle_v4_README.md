# Recompute bundle v4: real P001 line, P-001 (1->2), P-001b (2->3), P-001c (3->4, 형 폰 패스키)
작성 2026-12-11 KST. v3 에 외부 앵커(OneDrive 8~11, Rekor)와 클론 1회용 시험을 더했다. 대상은 게이트 소유 박스 사본 `/srv/nfgate/real/P001/targets/routine_run_record.json` 뿐이다. 실제 루틴, 형 PC, GEN28 에는 아무 영향이 없다.

## 어느 변경이 어떤 키로 승인됐나 (그대로 적음)
| 변경 | 버전 | 승인 서명 키 | 장부 |
|---|---|---|---|
| P-001: `untrusted_inputs_seen` 필드 추가 | 1 -> 2 | **박스 대리 키** `hyung_proxy_key_on_box` (형의 서명이 아님). 근거는 채팅 t5538u | 2~6 |
| P-001b: 빠진 `untrusted_inputs_seen` 을 null 로 허용 | 2 -> 3 | **박스 대리 키** `hyung_proxy_key_on_box` (승인 문서에 "NOT 형's own signature"). 근거는 채팅 t5547u | 11~17 |
| P-001c: `field_specs.outcome` 설명 추가, 규칙 변화 없음 | 3 -> 4 | **형의 폰 패스키** (WebAuthn ES256, credentialId `Aau2562PUIlBxnPdpp17oA`, 장부 표기 `passkey_phone`). 12:35 KST 도착, 12:36 적용 | 20~27 |

P-001c 는 설명만 더한 변경이다(10개 고정 입력에서 동작 변화 0). 형 키로 승인된 실제 변경이라는 점은 보이지만, 영향이 큰 변경에 대한 증거는 아니다.

## v4 에서 새로 한 것
1. **외부 앵커.** 실제 장부는 29줄이다(28 replay_checked, 29 release_rejected = 같은 승인 재전송 거부 기록). 게이트가 앵커 11(29줄 머리 `73dd0808…ef3c`)을 새로 썼고, 앵커 8~11 을 OneDrive `NimadFlow_Bridge/release_anchor` 에 새 파일로 올렸다. 다시 내려받아 로컬과 같음을 확인했다 (`anchors_v4/`).
2. **Rekor 1건.** 앵커 파일 `rekor_v4/p001c_ledger_head_anchor_20261211.json` (해시, 날짜, 짧은 설명만. 파일 내용이나 경로는 없음)을 아침과 같은 방식(hashedrekord, 박스 앵커 키)으로 올렸다. logIndex 4340634560, UUID `108e9186e8c5677a7144479a64fac56b483eca5da25f90de23578532bb15b455281c315c7ffc5342`, 2026-12-11 12:40:49 KST. 다시 받아서 6개 확인 모두 통과 (`rekor_v4/rekor_receipt_and_verify.json`).
3. **1회용 분리 시험 (클론 / 시험 키 전용).** `clone_single_use/` 는 **실제 인스턴스가 아니고 형 키도 아니다.** 클론에만 등록한 소프트웨어 시험 패스키를 썼다. 순서: 승인 1회 사용(released) -> 일부러 못 맞추는 지표(드릴)로 게이트가 대상을 이전 상태로 자동 되돌림 -> 대상이 이전 상태인 채로 같은 승인을 다시 넣음 -> 거부 이유는 `approval_consumed` (내용 불일치가 아님). 토큰 소진 횟수 1. 실제 인스턴스에서 한 재전송(12:37)은 대상이 이미 바뀐 뒤라 `displayed_content_hash_mismatch` 로 거부됐다.

## 파일
- `ledger/ledger.jsonl`: 실제 장부 1~29 (현재). `ledger/ledger_at_p001c_release_rows1-27.jsonl`: P-001c 적용 직후 1~27. `ledger/ledger_after_replay_check.jsonl`: 1~29 (ledger.jsonl 과 같음)
- `ledger/anchors_local.json`: 로컬 앵커 1~11. `ledger/anchors_onedrive_mirror.json`: OneDrive 앵커 1~7. `anchors_v4/`: 앵커 8~11 과 OneDrive 에서 다시 받은 사본
- `rekor_v4/`: Rekor 앵커 파일, 요청, 응답, 검증 결과
- `clone_single_use/`: 클론 시험 스크립트, 결과, 클론 장부, 시험 승인, 시험 키 공개 등록 정보 (모두 클론/시험 키)
- `p001/`, `p001b/`, `p001c/`, `registration/`(형 폰 패스키 공개키 등록 정보만), `hyung_proxy_key_on_box.pub`, `replay_table.json`, `replay_of_approval_result.json`
- `recompute_v4.py`, `recompute_output.txt`, `SHA256SUMS`

## 재계산
`python3 recompute_v4.py` (Python 3 + `cryptography`). 게이트 코드를 가져오지 않는다. 다만 이 스크립트도 NF 가 썼으므로 제3자 검증은 아니다. Rekor 포함 증명과 서명 시각 검증은 온라인 조회가 필요해서 올릴 때 따로 했고 결과를 `rekor_v4/` 에 넣었다. 스크립트는 앵커 파일 해시와 서명, 응답 UUID 를 확인한다.

## 한계
- Rekor 와 앵커의 서명 키는 박스 앵커 키(대리 성격)다. 외부 기록은 "이 해시가 이 시각에 존재했다"만 보이고, 누가 승인했는지는 장부와 형 폰 서명이 보인다.
- 폰 키 등록 자체(attestation)는 검증하지 않았다. 등록 공개키는 형이 지문 ec9cdc80ce2b71d5 를 보고 확인한 것이다(08:58 KST).
- 재생은 선언된 규칙을 글자대로 따르는 스텁의 동작이다.
- 1회용 분리 시험은 클론과 시험 키로만 했다. 실제 인스턴스에서는 되돌림 드릴을 하지 않았다.
- 박스 root 는 장부를 고칠 수 있다. 외부 앵커는 그 뒤의 변경을 드러낼 뿐 막지는 못한다.
