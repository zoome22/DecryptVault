# DecryptVault

An MCP server that finds a browser-extension wallet's vault decryption code in a [Jelly](https://github.com/cs-au-dk/jelly) call graph, writes a decryptor and renders the flow. The host LLM picks the function and writes the code. The tools supply evidence, prompts and checks.

For forensics and research. Only analyze wallets you own, with passwords you know. Plaintext is never returned or logged.

## Install

Python 3.10+. PNG output needs Chrome or Edge.

```bash
git clone https://github.com/zoome22/DecryptVault && cd DecryptVault
pip install -r requirements.txt
```

You need the extension's Jelly call graph and source. For the five wallets in the paper, unpack `jelly.7z` at the repo root. For other extensions, run Jelly on the source.

## MCP

1. Copy `.mcp.example.json` to `.mcp.json` and set the path to `jelly_mcp.py`, or ask your agent to add it.
2. Ask for an analysis:
   > Analyze `jelly/metamask-13.55.0.0/callgraph/background.callgraph.json`, source `jelly/metamask-13.55.0.0/src`.

   The agent ends with a decryptor and a flow graph in HTML and PNG.
3. To decrypt, put password candidates in `secrets/pw.txt` and say yes when asked.

Set `DV_LANG=ko` for Korean tool text.

## CLI

`run_pipeline.py` runs the same steps without an LLM. Each step writes a prompt to `out/llm_input/` and stops. Pass the LLM's answer on the next run.

```bash
CG="--callgraph jelly/metamask-13.55.0.0/callgraph/background.callgraph.json --src jelly/metamask-13.55.0.0/src --tag metamask"

python run_pipeline.py $CG                                             # 1. selection prompt
python run_pipeline.py $CG --skip-subgraph --selection-file answer.txt # 2. code prompt
python run_pipeline.py $CG --skip-subgraph --selection-file answer.txt \
    --decryptor-file decrypt.py                                        # 3. reconstruction prompt
    # then add:  --flow-file flow.json                                  # 4. HTML and PNG
    #            --wallet metamask --decrypt --password-file secrets/pw.txt   # 5. decrypt
```

`answer.txt`, `decrypt.py` and `flow.json` are the LLM's answers to the three prompts. Run `python run_pipeline.py --help` for all options.

## Passwords

- One candidate per line in `secrets/pw.txt`. `secrets/` is git-ignored.
- Plaintext goes only to `secrets/output.<wallet>.txt`. `--no-reveal` turns that off.
- Without the extension installed, put the original Chrome `User Data` in `vault_transfer/` or set `JELLY_VAULT_DIR`.

## Inputs

| Wallet | Call graph | Source |
|---|---|---|
| MetaMask | `jelly/metamask-13.55.0.0/callgraph/background.callgraph.json` | `jelly/metamask-13.55.0.0/src` |
| Rabby | `jelly/rabby-0.94.15/callgraph/background.callgraph.json` | `jelly/rabby-0.94.15/src` |
| Coinbase | `jelly/coinbase-3.151.0/callgraph/extension.callgraph.json` | `jelly/coinbase-3.151.0/src` |
| Phantom | `jelly/phantom-26.38.1/callgraph/background.callgraph.json` | `jelly/phantom-26.38.1/src` |
| Trust | `jelly/trust/jelly_result.json` | `jelly/trust` |

## Outputs

| Path | Contents |
|---|---|
| `out/subgraph/` | evidence packages from MCP |
| `out/llm_input/` | evidence packages and prompts from the CLI |
| `out/llm_output/decrypt_code/` | registered decryptors |
| `out/llm_output/decrypt_flow/` | result JSON, HTML, PNG |
| `out/log/` | selection answers, source lookups, decryption runs |

## Layout

| Path | Role |
|---|---|
| `jelly_mcp.py` | MCP server |
| `run_pipeline.py` | CLI |
| `src/subgraph/` | call-graph analysis, `python -m subgraph` from `src/` |
| `src/decryptors/` | crypto primitives, generated-code checks |
| `src/wallet_access/` | Chrome extension storage reader |
| `src/visualize/` | HTML and PNG renderer |
| `src/*_protocol.py` | prompts |
| `repro/` | reproduces the paper's final run |

## Reproduce the paper

```bash
python repro/reproduce.py --jelly jelly_inputs.tar.xz                  # package and selection prompt
python repro/reproduce.py --jelly jelly_inputs.tar.xz --llm            # + selection, codify, export
python repro/reproduce.py --jelly jelly_inputs.tar.xz --llm --decrypt  # + decrypt the installed vaults
```

The Jelly inputs are not in the repo because they contain extension code; `jelly_inputs.tar.xz` is
shared separately, or extract it to `jelly/` and drop `--jelly`. Results are checked against the
final run of 2026-12-07. `--llm` drives `claude -p` with the MCP server the way that run did, so the
model writes every decryptor itself; it needs a signed-in Claude Code CLI and uses its usage. `--decrypt`
compares mnemonic fingerprints only. Each run goes to `out/repro/<run id>/`.
