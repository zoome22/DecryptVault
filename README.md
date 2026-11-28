# DecryptVault

브라우저 확장 지갑의 코드를 정적 분석(Jelly)으로 훑어 **vault 복호화 함수를 찾아내는 MCP 도구**입니다. LLM 호스트(Claude Code 등)에 붙이면 후보 추출부터 함수 선택·코드화·복호화 흐름 그래프까지 알아서 진행합니다. 특정 지갑에 묶이지 않고 임의의 확장에 동작합니다.

이 레포는 **배포·재현용**으로, 도구 본체만 담았습니다(논문·실험 일체 제외). 번들 데모는 clone 즉시 돌아가고, 논문에서 쓴 지갑 5종(MetaMask·Trust·Phantom·Coinbase·Rabby)은 **별도 전송되는 `jelly.7z`** 를 풀면 그대로 재현됩니다.

![MetaMask 복호화 흐름](docs/metamask_flow.png)

> ⚠️ **포렌식·연구용** — 본인 소유 지갑을, 본인이 비밀번호를 아는 경우에만 분석하세요. 평문(니모닉·키)은 출력·로그·반환값에 담지 않고 성공 여부와 지문만 돌려줍니다.

## 구성

| 파일 | 역할 |
|---|---|
| `jelly_mcp.py` | MCP 서버 — 도구 본체 (루트 진입점) |
| `run_pipeline.py` | 명령행 진입점 (루트) |
| `src/` | 나머지 구현 전부 — 추출 엔진(`jelly_subgraph_v2.py`)·복호화 실행부(`pipeline_decrypt.py`)·선택/코드 작성/재구성 지시문·codify·생성 복호화기 하네스·암호 프리미티브(`decryptors/cryptolib.py`)·vault 리더·알고리즘·렌더러 |
| `examples/` | clone 즉시 돌아가는 합성 데모(`demo_wallet`) |
| `secrets/` | 비밀번호 입력·복호화 평문 폴더 (git 제외, 양식 `pw.txt.example` 만 추적) |

호스트에 붙으면 에이전트가 이 다섯 도구를 차례로 호출합니다: `extract_subgraph`(증거 패키지 + 선택 지시문) → `codify`(코드 작성 지시문 → 복호화기 등록) → `export_verified_flow`(html) — 여기까지 "분석해줘" 한 번에 끝나 최종 html 이 나오고, "복호화해 볼까요?"에 "돌려"라고 하면 `run_decrypt` 가 설치 vault 를 복호화해 결과를 알려 줍니다(html 은 다시 만들지 않음). `get_function_source` 는 어느 단계에서든 소스 확인에 씁니다. 입력 경로(jelly·src_dir)는 `extract_subgraph` 에서 한 번만 받고, 뒤 도구는 패키지 경로(llm_json)만 받습니다.

산출물은 `out/` 아래 용도별로 쌓입니다(전부 재생성 가능해 git 에는 올리지 않습니다):

| 경로 | 담기는 것 |
|---|---|
| `out/llm_input/` | codify 입력 패키지(`*.llm.json`) · 선택 지시문 |
| `out/subgraph/` | Jelly 서브그래프 (패키지 · HTML) |
| `out/llm_output/decrypt_flow/` | 복호화 흐름 그래프 HTML · PNG |
| `out/llm_output/decrypt_code/` | LLM 이 작성한 복호화기 (지갑별 `<패키지>__func<id>.py`) |
| `out/log/` | 함수 열람 · 복호화 실행 기록 (JSONL), 선택 지시문 전문 · LLM 선택 응답 원문 |

## 설치

```bash
git clone https://github.com/zoome22/DecryptVault && cd DecryptVault
pip install -r requirements.txt
```

쓰는 방법은 두 가지입니다 — **에이전트에게 맡기는 [MCP 도구](#mcp-도구로-쓰기)** 와 **직접 돌리는 [CLI](#cli-로-쓰기)**. 어느 쪽이든 분석할 확장의 **Jelly 콜그래프 JSON 을 먼저 준비**합니다. 번들 데모 `examples/demo_wallet` 은 콜그래프가 이미 들어 있어 이 단계를 건너뛰고 바로 써 볼 수 있습니다.

## jelly.7z 로 재현하기

논문에서 분석한 지갑 5종의 Jelly 콜그래프와 통합 소스(~488MB)는 GitHub 용량 한계를 넘어 레포에 넣지 않고 **`jelly.7z` 로 따로 전송**합니다. 받은 파일을 레포 **루트에 풀면** `jelly/` 가 생기고, 아래 경로로 바로 재현됩니다:

```bash
# 레포 루트에서 (7-Zip 설치 필요)
7z x jelly.7z          # → jelly/ 생성
```

```
jelly/
  <지갑>-<버전>/
    callgraph/<컨텍스트>.callgraph.json   Jelly -j 출력
    src/<번들>.js                          Jelly 에 넣은 통합 소스
  tools/                                   통합본 생성 스크립트
```

지갑별 입력 경로:

| 지갑 | `--callgraph` | `--src` |
|---|---|---|
| MetaMask | `jelly/metamask-13.55.0.0/callgraph/background.callgraph.json` | `jelly/metamask-13.55.0.0/src` |
| Rabby | `jelly/rabby-0.94.15/callgraph/background.callgraph.json` | `jelly/rabby-0.94.15/src` |
| Coinbase | `jelly/coinbase-3.151.0/callgraph/extension.callgraph.json` | `jelly/coinbase-3.151.0/src` |
| Phantom | `jelly/phantom-26.38.1/callgraph/background.callgraph.json` | `jelly/phantom-26.38.1/src` |
| Trust | `jelly/trust/jelly_result.json` | `jelly/trust` |

예: MetaMask 를 분석·재현하려면

```bash
python run_pipeline.py \
  --callgraph jelly/metamask-13.55.0.0/callgraph/background.callgraph.json \
  --src jelly/metamask-13.55.0.0/src \
  --tag metamask
```

> 직접 다른 확장의 콜그래프를 만들려면 그 확장의 소스에 [Jelly](https://github.com/cs-au-dk/jelly) 를 돌려 콜그래프 JSON 을 얻습니다. 각 그래프의 생성 옵션·통합본 제작 방식은 `jelly.7z` 안의 `jelly/README.md` 에 정리돼 있습니다.

## vault_transfer 로 복호화하기 (확장 미설치 PC)

확장이 설치되지 않은 PC 에서도 복호화를 재현하려면, 원래 PC 에서 뽑은 **vault 번들**(`vault_transfer/`, 실제 암호화 LevelDB)을 압축해 받아 레포 **루트에 풀면** 됩니다. `run_decrypt`(및 CLI `--decrypt`)는 설치된 확장을 찾지 못하면 자동으로 `<repo>/vault_transfer`(없으면 `<repo>/vault`, 또는 환경변수 `JELLY_VAULT_DIR` 로 지정한 경로)의 Chrome `User Data` 트리를 vault 로 읽습니다. 이 폴백은 레포 상대경로 기준이라 `.mcp.json` 에 별도 환경변수 설정이 필요 없습니다.

```
vault_transfer/
  Google/Chrome/User Data/Default/
    Local Extension Settings/<확장ID>/   # 지갑별 LevelDB (storage.local)
    IndexedDB/chrome-extension_<확장ID>_0.indexeddb.leveldb/
```

- 이 번들은 **실제 암호화 자산을 포함**하므로 `.gitignore` 로 커밋에서 제외됩니다(jelly.7z 와 함께 별도 전송).
- 비밀번호 후보는 `secrets/pw.txt` 에 적습니다(`secrets/pw.txt.example` 복사, 역시 커밋 제외).
- 복호화기(`out/llm_output/decrypt_code/`)는 번들에 들어 있지 않습니다 — 지갑마다 분석(`extract_subgraph`→`codify`, 또는 CLI `--selection-file`)을 한 번 돌리면 새로 등록되고, 그 뒤에 `run_decrypt`/`--decrypt` 가 동작합니다.

## MCP 도구로 쓰기

호스트에 붙이면 에이전트가 도구를 대신 호출합니다. 명령행(`run_pipeline.py`)은 필요 없습니다.

**1. 붙이기** — 레포 폴더에서 에이전트에게 이렇게 부탁하면, 절대경로까지 알아서 넣어 `.mcp.json` 을 만들어 줍니다:

> 이 레포의 `jelly_mcp.py` 를 MCP 서버로 붙여 줘.

<details><summary>수동으로 붙이려면</summary>

`.mcp.example.json` 을 `.mcp.json` 으로 복사하고 `jelly_mcp.py` 의 **절대경로**를 채웁니다(`.mcp.json` 은 PC 마다 달라 커밋하지 않습니다).

```json
{ "mcpServers": { "jelly": {
  "command": "python",
  "args": ["/ABSOLUTE/PATH/TO/DecryptVault/jelly_mcp.py"]
}}}
```
</details>

**2. 분석 맡기기** — 준비한 콜그래프와 소스 경로를 주며 맡깁니다(데모로 바로 확인):

> `examples/demo_wallet/extension.callgraph.json`(소스 `examples/demo_wallet`)을 분석해서 vault 복호화 함수를 찾아 줘.

에이전트가 아래 도구를 차례로 호출해 복호화 함수를 고르고, 맨 위 그림 같은 흐름 그래프를 냅니다. 어느 함수가 진짜 vault 복호화인지는 **LLM 이 판단**하고(도구는 증거와 기준만 제공), 검증이 선택에 묶여 있어 틀린 선택은 실제 복호화 실패로 드러납니다.

| 단계 | 도구 | 하는 일 |
|---|---|---|
| ①② 추출·선택 | `extract_subgraph` | 콜그래프에서 증거 패키지를 만들고 선택 지시문을 돌려줌 → LLM 이 함수 하나를 고르고 흐름 분석 |
| ③ 코드화 | `codify` | 선택 응답을 기록하고 선택된 흐름의 소스·연산 목록으로 코드 작성 지시문을 줌 → LLM 이 짠 복호화기를 계약·안전 검증 뒤 등록 |
| ④ 산출 | `export_verified_flow` | 복호화 흐름을 HTML·PNG 로 저장 |
| ⑤ 검증 | `run_decrypt` | (선택, "돌려" 뒤) 등록된 복호화기로 설치 vault 복호화(비밀번호 후보 `secrets/pw.txt`) — 결과는 채팅으로, html 은 그대로 |

**3. 실제 복호화 (선택)** — 분석이 끝나면(복호화 코드와 html 까지 나온 뒤) 에이전트가 "설치된 vault 로 복호화해 볼까요?"라고 묻습니다. 본인 PC 에 지갑이 설치돼 있거나 `vault_transfer/` 번들을 레포 루트에 풀어 뒀으면 `secrets/pw.txt` 에 비밀번호 후보를 적고(**채팅에 적지 마세요** — 값이 아니라 파일만 도구가 읽습니다) "돌려"라고 하면 됩니다. `run_decrypt` 가 등록된 복호화기를 실제로 돌려 성공 여부와 지문만 돌려줍니다. html 은 분석 결과만으로 이미 완성된 최종본이라 다시 만들지 않습니다. 평문은 `secrets/output.<지갑>.txt` 에만 저장됩니다(반환·로그엔 안 담김).

## CLI 로 쓰기

에이전트 없이 같은 파이프라인을 명령행에서 직접 돌립니다. 함수 **선택만 사람이** 하고, 나머지는 `run_pipeline.py` 가 합니다.

전체 옵션은 `python run_pipeline.py --help`.

| 옵션 | 뜻 |
|---|---|
| `--callgraph --src --tag` | 분석할 확장의 콜그래프·소스·산출물 이름 |
| `--selection-file` | LLM 선택 답 전체를 저장한 파일 — 원문을 기록하고 `select=N` 으로 코드화 |
| `--func-id` | LLM 이 고른 함수 번호(`select=N`). 이미 기록된 응답이 있을 때만 단독 사용 가능 |
| `--scheme` | 스킴 직접 지정(`gcm`\|`keystore`\|`secretbox`) — 보통 생략, codify 가 증거로 분류 |
| `--decryptor-file` | 내장 스킴 밖일 때 쓸 복호화기(`def decrypt(record, password)`) |
| `--decrypt --password-file` | 실제 복호화 · 비밀번호 파일. 평문은 기본으로 `secrets/output.<지갑>.txt` 에 저장(`--reveal` 로 경로 변경, `--no-reveal` 로 끔) |
| `--wallet` / `--ext-id --extractor-file` | 확장 ID 를 아는 지갑 / 임의 확장 ID (+ 선택: 레코드 추출기) |
| `--skip-subgraph` / `--html` | 기존 패키지 재사용 / 분석 HTML 생성 |

**1. 후보 추출 + 선택 지시문** — 준비한 콜그래프로 돌립니다:

```bash
python run_pipeline.py --callgraph <콜그래프.json> --src <소스디렉터리> --tag <이름>
```

`out/llm_input/<이름>.selection_prompt.txt` 에 선택 지시문이 생깁니다. 이걸 LLM 에 주고 받은 답 전체를 파일(예: `answer.txt`)로 저장하세요.

**2. 코드화** — 답 파일을 `--selection-file` 로 넣습니다. 답 원문은 `out/log/selection_responses.jsonl` 에 그대로 남고, 답의 `select=N` 이 코드화됩니다:

```bash
python run_pipeline.py --callgraph <콜그래프.json> --src <소스디렉터리> --tag <이름> --selection-file answer.txt
```

**3. 실제 복호화 (선택)** — 본인 PC 에 그 지갑이 **설치돼 있거나 `vault_transfer/` 번들을 레포 루트에 푼 경우**. 2번 실행에 `--wallet <지갑>`(설치 vault 추출용 확장 ID)·`--decrypt`·`--password-file` 을 더합니다. `secrets/pw.txt.example` 을 `secrets/pw.txt` 로 복사해 비밀번호 후보를 채운 뒤:

```bash
cp secrets/pw.txt.example secrets/pw.txt     # 비밀번호 후보를 채운다
python run_pipeline.py \
  --callgraph jelly/metamask-13.55.0.0/callgraph/background.callgraph.json \
  --src jelly/metamask-13.55.0.0/src --tag metamask \
  --selection-file answer.txt \
  --wallet metamask --decrypt --password-file secrets/pw.txt
```

확장 ID 를 아는 5종(metamask·rabby·coinbase·phantom·trust)은 `--wallet` 이름으로, 그 밖의 확장은 `--ext-id <확장ID>` 로 지정합니다. 평문(니모닉·키)은 `secrets/output.<지갑>.txt` 에 저장됩니다(`secrets/` 는 git 에서 제외). 화면·로그에는 저장 경로와 지문만 나오며, 저장하지 않으려면 `--no-reveal` 을 붙입니다.

> 위치 인자로 이름만 주는 예시/재현 모드(`python run_pipeline.py metamask`)는 연구 폴더(`research/wallets.py`)에 의존해 이 배포 레포에는 없습니다. 배포에서는 위처럼 `--callgraph`·`--wallet` 형태를 쓰세요.
