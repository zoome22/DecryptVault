# DecryptVault

An MCP server that statically analyzes a browser-extension wallet through a [Jelly](https://github.com/cs-au-dk/jelly) call graph, finds the function that decrypts its vault, and produces a decryptor and a flow graph. The host LLM (Claude Code or similar) picks the function and writes the code; the tools supply evidence, prompts and checks.

For forensics and research. Only analyze wallets you own, with passwords you know. Plaintext (mnemonics, keys) is never returned or logged; you get a success flag and a fingerprint.

## Install

Python 3.10+. Chrome or Edge is needed for the PNG output.

```bash
git clone https://github.com/zoome22/DecryptVault && cd DecryptVault
pip install -r requirements.txt
```

You need the extension's Jelly call-graph JSON and its source.
- For the five wallets in the paper, unpack the separately distributed `jelly.7z` at the repo root (`7z x jelly.7z` gives `jelly/`). Paths are listed [below](#inputs-for-the-five-wallets).
- For any other extension, run Jelly on its source.

## Use with MCP

1. Register the server. Ask your agent to add this repo's `jelly_mcp.py` as an MCP server, or copy `.mcp.example.json` to `.mcp.json` and fill in the absolute path of `jelly_mcp.py`.
2. Ask for an analysis, giving the call graph and source:
   > Analyze `jelly/metamask-13.55.0.0/callgraph/background.callgraph.json` (source `jelly/metamask-13.55.0.0/src`).

   The agent calls `extract_subgraph`, `codify` and `export_verified_flow`, and ends with a decryptor and a flow graph (HTML and PNG).
3. Optionally decrypt. When the agent asks "Shall we decrypt the installed vault?", put password candidates in `secrets/pw.txt` (not in chat) and say yes. `run_decrypt` runs the registered decryptor.

Tool text is English. Set `DV_LANG=ko` for Korean.

## Use from the command line

`run_pipeline.py` runs the same steps without an LLM. Each step writes a prompt to `out/llm_input/` and stops; pass the LLM's answer on the next run. Add one option per step:

```bash
CG="--callgraph jelly/metamask-13.55.0.0/callgraph/background.callgraph.json --src jelly/metamask-13.55.0.0/src --tag metamask"

python run_pipeline.py $CG                                             # 1. selection prompt
python run_pipeline.py $CG --skip-subgraph --selection-file answer.txt # 2. code prompt
python run_pipeline.py $CG --skip-subgraph --selection-file answer.txt \
    --decryptor-file decrypt.py                                        # 3. register decryptor, reconstruction prompt
    # then add:  --flow-file flow.json                                  # 4. result HTML and PNG
    #            --wallet metamask --decrypt --password-file secrets/pw.txt   # 5. decrypt the installed vault
```

| File | Contents |
|---|---|
| `answer.txt` | the LLM's full answer to the selection prompt (with `select=N`) |
| `decrypt.py` | the `def decrypt(record, password)` the LLM wrote from the code prompt |
| `flow.json` | the result JSON the LLM filled in from the reconstruction prompt |

`--wallet` is one of metamask, rabby, coinbase, phantom, trust; for other extensions use `--ext-id <id>`. See `python run_pipeline.py --help`.

## Passwords and plaintext

- Put password candidates in `secrets/pw.txt`, one per line (see `secrets/pw.txt.example`). `secrets/` is git-ignored.
- Plaintext is written only to `secrets/output.<wallet>.txt`. On the CLI, `--no-reveal` skips that.
- On a machine without the extension, unpack the original machine's Chrome `User Data` as `vault_transfer/` at the repo root, or point `JELLY_VAULT_DIR` at it.

## Inputs for the five wallets

| Wallet | Call graph | Source |
|---|---|---|
| MetaMask | `jelly/metamask-13.55.0.0/callgraph/background.callgraph.json` | `jelly/metamask-13.55.0.0/src` |
| Rabby | `jelly/rabby-0.94.15/callgraph/background.callgraph.json` | `jelly/rabby-0.94.15/src` |
| Coinbase | `jelly/coinbase-3.151.0/callgraph/extension.callgraph.json` | `jelly/coinbase-3.151.0/src` |
| Phantom | `jelly/phantom-26.38.1/callgraph/background.callgraph.json` | `jelly/phantom-26.38.1/src` |
| Trust | `jelly/trust/jelly_result.json` | `jelly/trust` |

## Outputs

Everything goes under `out/`, which is not tracked.

| Path | Contents |
|---|---|
| `out/subgraph/` | call-graph analysis and evidence packages (MCP) |
| `out/llm_input/` | evidence packages and per-step prompts (CLI) |
| `out/llm_output/decrypt_code/` | registered decryptors |
| `out/llm_output/decrypt_flow/` | result JSON, HTML and PNG |
| `out/log/` | raw selection answers, source lookups, decryption runs |

## Layout

| Path | Role |
|---|---|
| `jelly_mcp.py` | MCP server |
| `run_pipeline.py` | CLI |
| `src/subgraph/` | call-graph analysis engine (`python -m subgraph` from `src/`) |
| `src/decryptors/` | crypto primitives; checks and runs generated decryptors |
| `src/wallet_access/` | Chrome extension storage (LevelDB) reader |
| `src/visualize/` | result HTML and PNG renderer |
| `src/*_protocol.py` | selection, code and reconstruction prompts |
| `tests/` | regression tests |

## Tests

Prompts, algorithm expressions, MCP tool descriptions, result HTML and engine output are compared against the hashes in `tests/golden/`. The HTML and engine tests need `jelly/` and are skipped without it.

```bash
pip install pytest
python -m pytest                    # engine: trust only (~40 s)
DV_FULL_ENGINE=1 python -m pytest   # all 13 call graphs (~2.5 min)
```
