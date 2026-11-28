# examples/ — clone 즉시 돌아가는 데모

`jelly/`(실제 지갑 콜그래프, 488MB)와 `out/`·`정답지/`는 용량·비공개 이유로 레포에
들어가지 않습니다. 그래서 **갓 clone 한 상태에서 외부 데이터 없이** 파이프라인이 도는지
확인하려면 이 폴더의 합성 데모를 쓰세요.

## demo_wallet/ — 합성 데모 확장

실제 지갑이 아니라, browser-passworder 스킴(PBKDF2 → AES-GCM, 자기기술 vault
레코드 `{data, iv, salt, iterations}`)을 그대로 흉내 낸 작은 JS 확장입니다. 제3자
코드가 아니라서 공개 배포에 문제없습니다.

- `vault.js` — `loadVault`(storage) · `deriveAesKey`(PBKDF2 KDF 시드) ·
  `decryptVault`(AES-GCM 복호화, **func id 3**) · `unlock`(진입)
- `extension.callgraph.json` — 위 소스에 대응하는 Jelly 형식 콜그래프
  (`files` / `functions`(fid→`fidx:sr:sc:er:ec`) / `fun2fun`(caller,callee))

## 돌려보기 (clone 직후, 설치만 하면 됨)

```bash
pip install -r requirements.txt && pip install mcp
# ① 후보 추출 + 선택 지시문 파일(out/llm_input/demo.selection_prompt.txt)
python run_pipeline.py --callgraph examples/demo_wallet/extension.callgraph.json \
                       --src examples/demo_wallet --tag demo
# ② 지시문을 LLM 에 주고 받은 답 전체(select=3 포함)를 answer.txt 로 저장해 코드화
python run_pipeline.py --callgraph examples/demo_wallet/extension.callgraph.json \
                       --src examples/demo_wallet --tag demo --selection-file answer.txt
```

기대 출력(요지): ① 서브그래프 생성 뒤 도구는 후보를 **대신 고르지 않고**, 선택 지시문(v12)을
`out/llm_input/demo.selection_prompt.txt` 로 써 준 뒤 멈춥니다(설계상 선택은 LLM 몫). ② 답 원문을
원장에 남기고 코드 작성 지시문(c3)을 `out/llm_input/demo.code_prompt.txt` 로 써 줍니다. 그 지시문으로
LLM 이 짠 복호화기를 `--decryptor-file` 로 주면 계약·안전 검증 뒤 등록합니다. MCP 로 쓰면 이 단계가
자동입니다: 호스트 LLM 이 `extract_subgraph` 가 돌려준 `selection_prompt` 대로 func id 를 고릅니다.

## 내 확장에 쓰려면

`jelly/`(저자의 5종 입력)는 배포에 없습니다. 본인 확장을 분석하려면 그 확장에 대해
[Jelly](https://github.com/cs-au-dk/jelly) 를 직접 돌려 콜그래프 JSON 을 만든 뒤, 위
명령의 `--callgraph`/`--src` 를 본인 경로로 바꾸면 됩니다. (루트 README 의 "쓰기" 참고)
