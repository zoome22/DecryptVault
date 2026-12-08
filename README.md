# DecryptVault

브라우저 확장 지갑의 코드를 정적 분석(Jelly 콜그래프)으로 훑어 **vault 복호화 함수를 찾고, 복호화 코드와 흐름 그래프를 만드는 MCP 도구**입니다. 함수 선택과 코드 작성은 호스트 LLM(Claude Code 등)이 하고, 도구는 증거·지시문·검증을 맡습니다. 특정 지갑에 묶이지 않습니다.

> ⚠️ **포렌식·연구용.** 본인 소유 지갑을, 본인이 아는 비밀번호로만 분석하세요. 평문(니모닉·키)은 반환값·로그에 담지 않고 성공 여부와 지문만 돌려줍니다.

## 설치

Python 3.10 이상이 필요합니다. PNG 를 만들려면 Chrome 이나 Edge 도 있어야 합니다.

```bash
git clone https://github.com/zoome22/DecryptVault && cd DecryptVault
pip install -r requirements.txt
```

분석할 확장의 **Jelly 콜그래프 JSON** 과 그 소스를 준비합니다.
- 논문의 지갑 5종은 별도로 전달되는 `jelly.7z` 를 레포 루트에 풀면 됩니다(`7z x jelly.7z` → `jelly/`). 경로는 [아래 표](#지갑-5종-입력-경로)에 있습니다.
- 다른 확장은 그 소스에 [Jelly](https://github.com/cs-au-dk/jelly) 를 돌려 콜그래프를 만듭니다.

## MCP 로 쓰기 (권장)

1. **서버 등록.** 레포 폴더에서 에이전트에게 *"이 레포의 `jelly_mcp.py` 를 MCP 서버로 붙여 줘"* 라고 하면 됩니다. 직접 하려면 `.mcp.example.json` 을 `.mcp.json` 으로 복사하고 `jelly_mcp.py` 의 절대경로를 채웁니다.
2. **분석.** 콜그래프와 소스 경로를 주고 맡깁니다.
   > `jelly/metamask-13.55.0.0/callgraph/background.callgraph.json` (소스 `jelly/metamask-13.55.0.0/src`) 을 분석해 줘.

   에이전트가 `extract_subgraph` → `codify` → `export_verified_flow` 를 차례로 불러 복호화 코드와 흐름 그래프(HTML·PNG)를 냅니다.
3. **복호화 (선택).** 끝에 *"설치된 vault 로 복호화해 볼까요?"* 라고 물으면, `secrets/pw.txt` 에 비밀번호 후보를 적고 *"돌려"* 라고 답합니다. 비밀번호는 채팅에 적지 마세요. `run_decrypt` 가 등록된 복호화기를 실행합니다.

## CLI 로 쓰기

LLM 없이 단계별로 돌립니다. 각 단계는 LLM 에 줄 지시문을 `out/llm_input/` 에 쓰고 멈추며, 받은 답을 다음 실행에 넘기면 이어집니다. 같은 명령에 옵션을 하나씩 더하면 됩니다.

```bash
CG="--callgraph jelly/metamask-13.55.0.0/callgraph/background.callgraph.json --src jelly/metamask-13.55.0.0/src --tag metamask"

python run_pipeline.py $CG                                             # 1. 선택 지시문
python run_pipeline.py $CG --skip-subgraph --selection-file answer.txt # 2. 코드 작성 지시문
python run_pipeline.py $CG --skip-subgraph --selection-file answer.txt \
    --decryptor-file decrypt.py                                        # 3. 복호화기 등록 + 재구성 지시문
    # 3 에 이어서:  --flow-file flow.json                               # 4. 결과 HTML·PNG
    #               --wallet metamask --decrypt --password-file secrets/pw.txt   # 5. 설치 vault 복호화
```

| 파일 | 내용 |
|---|---|
| `answer.txt` | 선택 지시문에 대한 LLM 답 전체 (`select=N` 포함) |
| `decrypt.py` | 코드 작성 지시문대로 LLM 이 짠 `def decrypt(record, password)` |
| `flow.json` | 재구성 지시문대로 LLM 이 채운 결과 JSON |

`--wallet` 은 metamask·rabby·coinbase·phantom·trust 중 하나이고, 그 밖의 확장은 `--ext-id <확장ID>` 를 씁니다. 전체 옵션은 `python run_pipeline.py --help` 로 볼 수 있습니다.

## 복호화와 비밀번호

- 비밀번호 후보는 `secrets/pw.txt` 에 한 줄에 하나씩 적습니다(`secrets/pw.txt.example` 참고). `secrets/` 는 git 에서 제외됩니다.
- 평문은 `secrets/output.<지갑>.txt` 에만 저장됩니다. 저장하지 않으려면 CLI 에 `--no-reveal` 을 붙입니다.
- 확장이 설치되지 않은 PC 에서는 원래 PC 의 Chrome `User Data` 를 담은 `vault_transfer/` 를 레포 루트에 풀어 두면 자동으로 읽습니다. `JELLY_VAULT_DIR` 환경변수로 다른 위치를 지정할 수도 있습니다.

## 지갑 5종 입력 경로

| 지갑 | 콜그래프 | 소스 |
|---|---|---|
| MetaMask | `jelly/metamask-13.55.0.0/callgraph/background.callgraph.json` | `jelly/metamask-13.55.0.0/src` |
| Rabby | `jelly/rabby-0.94.15/callgraph/background.callgraph.json` | `jelly/rabby-0.94.15/src` |
| Coinbase | `jelly/coinbase-3.151.0/callgraph/extension.callgraph.json` | `jelly/coinbase-3.151.0/src` |
| Phantom | `jelly/phantom-26.38.1/callgraph/background.callgraph.json` | `jelly/phantom-26.38.1/src` |
| Trust | `jelly/trust/jelly_result.json` | `jelly/trust` |

## 산출물

모두 `out/` 아래에 쌓이며, 다시 만들 수 있어 git 에는 올리지 않습니다.

| 경로 | 내용 |
|---|---|
| `out/subgraph/` | 콜그래프 분석 결과와 증거 패키지 (MCP) |
| `out/llm_input/` | 증거 패키지와 단계별 지시문 (CLI) |
| `out/llm_output/decrypt_code/` | 등록된 복호화기 |
| `out/llm_output/decrypt_flow/` | 결과 JSON·HTML·PNG |
| `out/log/` | 선택 응답 원문, 함수 열람·복호화 실행 기록 |

## 구성

| 경로 | 역할 |
|---|---|
| `jelly_mcp.py` | MCP 서버 |
| `run_pipeline.py` | CLI |
| `src/subgraph/` | 콜그래프 분석 엔진 (`src/` 에서 `python -m subgraph`) |
| `src/decryptors/` | 암호 프리미티브, 생성 복호화기 검증·실행 |
| `src/wallet_access/` | Chrome 확장 저장소(LevelDB) 리더 |
| `src/visualize/` | 결과 HTML·PNG 렌더러 |
| `src/*_protocol.py` | LLM 에 주는 선택·코드 작성·재구성 지시문 |
| `tests/` | 회귀 테스트 |

## 테스트

지시문·알고리즘 식·MCP 도구 설명·결과 HTML·엔진 산출물을 `tests/golden/` 의 기준 해시와 비교합니다. HTML·엔진 테스트는 `jelly/` 가 있어야 돌고, 없으면 건너뜁니다.

```bash
pip install pytest
python -m pytest                    # 엔진은 trust 만 (~40초)
DV_FULL_ENGINE=1 python -m pytest   # 콜그래프 13개 전부 (~2.5분)
```
