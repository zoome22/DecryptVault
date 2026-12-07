#!/usr/bin/env python3
"""
jelly_mcp.py — Jelly 지갑 복호화 분석 파이프라인을 MCP 도구로 노출한다.

도구는 증거와 판단 기준을 주고, 판정은 호스트 LLM 이 한다.
  - 전처리·선택: 콜그래프 → 증거 패키지(jelly_subgraph_v2.py) → 선택 지시문 v12
                (src/selection_protocol.py) — extract_subgraph 한 번
  - 코드 작성  : 코드 작성 지시문 c3(src/code_protocol.py) — codify 반환값
  - 재구성     : 흐름 재구성 지시문 r4(src/reconstruction_protocol.py) — codify 반환값
  - 검증       : 등록된 복호화기로 설치 vault 복호화 — run_decrypt(설치 확인·범용 추출기 포함)
  - 판정       : 호스트 LLM 이 함수를 고르고 분석한다. 그 뒤 단계는 새 증거 없이 그 분석만 쓴다.
입력 경로(jelly·src_dir)는 extract_subgraph 에서 한 번만 받아 패키지(inputs)에 남기고, 뒤 도구는
패키지 경로(llm_json)만 받는다.

전제: Jelly 콜그래프 JSON 이 이미 있다.
실행: pip install mcp && python jelly_mcp.py   (stdio 서버, 호스트가 자동 실행)
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any, Optional

BASE = Path(__file__).resolve().parent
for _p in (BASE, BASE / "src", BASE / "src" / "decryptors"):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

from mcp.server.mcpserver import MCPServer  # noqa: E402

import generated_runner as GR  # noqa: E402
import pipeline_decrypt as PD  # noqa: E402
import code_protocol as C1  # noqa: E402
import reconstruction_protocol as RP  # noqa: E402
import selection_log as SL  # noqa: E402
import selection_protocol as SP  # noqa: E402
from algorithm import for_flow  # noqa: E402
import codify_from_package as CF  # noqa: E402
from jelly_subgraph_v2 import get_source, load_inputs  # noqa: E402
from visualize import render_verified_graph as RV  # noqa: E402

PYTHON = sys.executable
SOURCE_LEDGER = BASE / "out" / "log" / "mcp_source_evidence.jsonl"    # get_function_source 열람 기록
DEFAULT_PASSWORD_FILE = "secrets/pw.txt"
# 선택 지시문 전문·LLM 선택 응답 원문: SL.PROMPT_DIR, SL.LEDGER (out/log/selection_responses.jsonl)

# 언어 스위치: DV_LANG=en 이면 LLM 에게 보이는 지시(INSTRUCTIONS)·도구 설명(description)·
# next_step·reason·tell_user·질문을 영어로 낸다. 기본은 한국어(과거 실행 재현). SP 가 한 번 읽는다.
EN = SP.EN


def _L(ko: str, en: str) -> str:
    """DV_LANG 에 따라 한/영 문구를 고른다(LLM·사용자에게 보이는 문구 전용)."""
    return en if EN else ko


_INSTRUCTIONS_KO = """브라우저 확장 지갑의 vault 복호화 로직을 Jelly 호출 그래프에서 찾아 코드화하고 결과물로 내는 도구.
사용자 흐름은 둘뿐이다. ① "~ 분석해줘" → 아래 1~3 을 사용자에게 묻지 않고 이어서 끝내 복호화 코드와 최종 html 을 낸다.
② 끝에 "설치된 vault 로 복호화해 볼까요?"라고 묻고, 사용자가 동의("돌려")하면 4 를 한다.
1) extract_subgraph(jelly, src_dir) → 증거 패키지(llm_json)와 selection_prompt(v12). 지시문대로 함수 하나를 고르고
   흐름을 단계별 함수와 함께 분석한다. 분석은 여기서 끝낸다.
2) codify(llm_json, func_id, selection_response=<1)의 응답 원문 전체>, wallet=<지갑 이름 또는 확장 ID>) → code_prompt(c3).
   code_prompt 대로 decrypt 를 짜 codify(llm_json, func_id, decryptor_code=...) 로 등록한다(계약·안전 검증) → reconstruction_prompt.
3) reconstruction_prompt 대로 result_skeleton 을 채워 export_verified_flow(result_json) → JSON·HTML·PNG(최종 결과물).
   입력 경로·복호화기 경로는 export 가 패키지에서 채운다. 기본은 모두 만들고, 사용자가 빼 달라고 한 부분만 exclude 로 뺀다.
4) run_decrypt(wallet, llm_json, func_id) → 등록된 복호화기로 설치 vault 를 복호화한다(비밀번호 후보는 secrets/pw.txt).
   결과는 사용자에게 알리고 결과물은 다시 만들지 않는다. 모르는 확장은 ext_id(필요하면 extractor_code).
get_function_source(func_id, llm_json) 는 어느 단계에서든 소스 확인에 쓴다. 비밀번호는 로컬 파일로만 받고, 평문은 반환하지 않는다."""

_INSTRUCTIONS_EN = """A tool that finds a browser-extension wallet's vault-decryption logic in a Jelly call graph, turns it into code, and produces the final artifacts.
There are only two user flows. ① "analyze ~" → carry out 1–3 below without asking the user, ending with the decryption code and the final html.
② At the end, ask "Shall we decrypt the installed vault?"; if the user agrees ("go ahead"), do 4.
1) extract_subgraph(jelly, src_dir) → the evidence package (llm_json) and selection_prompt (v12). Choose one function as instructed and analyze its flow together with the per-stage functions. The analysis ends here.
2) codify(llm_json, func_id, selection_response=<the full raw response from 1)>, wallet=<wallet name or extension ID>) → code_prompt (c3). Write decrypt as code_prompt says and register it via codify(llm_json, func_id, decryptor_code=...) (contract/safety checks) → reconstruction_prompt.
3) Fill result_skeleton as reconstruction_prompt says and call export_verified_flow(result_json) → JSON, HTML, PNG (the final artifacts). export fills the input paths and the decryptor path from the package. By default everything is produced; drop only the parts the user asked to drop, via exclude.
4) run_decrypt(wallet, llm_json, func_id) → decrypt the installed vault with the registered decryptor (password candidates in secrets/pw.txt). Tell the user the result and do not rebuild the artifacts. For an unknown extension use ext_id (and extractor_code if needed).
get_function_source(func_id, llm_json) is used at any step to check sources. Passwords are taken only from a local file, and plaintext is never returned."""

INSTRUCTIONS = _INSTRUCTIONS_EN if EN else _INSTRUCTIONS_KO

mcp = MCPServer("jelly-wallet-analyzer", instructions=INSTRUCTIONS)

# 도구 설명(description) 영어판. DV_LANG=en 이면 각 @mcp.tool(description=...) 로 넘긴다.
# 미설정(한국어)이면 description=None → 프레임워크가 함수 docstring(한국어)으로 되돌린다
# (mcp/server/mcpserver/tools/base.py: description or fn.__doc__). 한국어 docstring 은 그대로 둔다.
_EN_DESC = {
    "extract_subgraph": """
    From a Jelly call-graph JSON, build the crypto-related (KDF/decryption/vault) subgraph and evidence
    package, and return the selection/analysis instruction (selection_prompt, v12) built from that package.
    The instruction carries all the evidence needed to judge (candidate cards, flow functions, call
    relations, sources), so the raw package is not returned. The host LLM chooses one function on the basis
    of this instruction alone, answers with a per-stage analysis (①–④, each line ending in {func id}) and
    select=/kdf=/cipher=, then passes that whole answer to codify as selection_response.

    Args:
        jelly: Path to the Jelly call-graph JSON.
        src_dir: The extension's source directory.
        max_neighbors: Max neighbors to expand per node.
        max_depth: BFS expansion depth.
        out_prefix: Output file prefix. Creates "{prefix}.json/_llm.json/.html".
        reuse: If True and "{prefix}_llm.json" already exists, do not rebuild it; just emit the instruction.

    Returns:
        graph_meta (node/edge/seed counts), outputs (created file paths), selection_prompt, next_step.
    """,
    "get_function_source": """
    Return the actual source snippet (up to 6000 chars) of a function id. Use it to confirm from the source
    whether a candidate really decrypts. The inputs (jelly, src_dir) are those recorded in the package. The
    lookup (function id and location) is logged to out/log/mcp_source_evidence.jsonl, and
    export_verified_flow accepts it as a grounded function.
    """,
    "stage2_select": """
    When the stage-1 run_decrypt result is vault indirection (the plaintext is a pointer), emit the stage-2
    selection instruction to choose **anew** from the candidates the function that decrypts the 'inner record'
    the pointer refers to, and to analyze its ⑤–⑧ flow. Unlike stage 1, the task is narrowed to the inner
    record, the criterion is 'inner-record crypto-scheme match', and candidates excluded in stage 1 by a
    library flag (JSON_wallet = external keystore import) are included among the stage-2 candidates.

    Call it twice (the same two-call pattern as stage-1 extract_subgraph→codify).
    1) stage2_select(llm_json, referenced_records=<vault_indirection.referenced_records from the run_decrypt
       result>) → stage2_selection_prompt. Answer with the ⑤–⑧ analysis and select=/kdf=/cipher= as instructed.
    2) stage2_select(llm_json, selection_response=<the full answer from 1)>) → records that selection in the
       ledger and guides you to extend the decryptor through the pointer-following step and on to
       codify/run_decrypt. Rejected if the response's select= is not among the candidates.
    """,
    "codify": """
    Write decryption code based on the selected function's flow. Call it twice.

    1) codify(llm_json, func_id, selection_response[, wallet]) → code_prompt (c3).
       Put the LLM's full answer to the selection instruction into selection_response unchanged (it is kept
       verbatim in the ledger out/log/selection_responses.jsonl and included in the export artifact). Rejected
       if the response's select= differs from func_id. code_prompt contains that response, the sources of the
       selected flow (the functions chosen by the same flow rule as the selection instruction, plus the
       functions the analysis pointed to), the call forms of the primitive operations, and the record
       structure (if you pass wallet — wallet name or extension ID — the installed-storage structure of that
       extension).
    2) Pass the `def decrypt(record, password)` written as code_prompt says to codify(llm_json, func_id,
       decryptor_code=...). If it passes the contract/safety checks it is registered under
       out/llm_output/decrypt_code/ and reconstruction_prompt (the artifact-reconstruction instruction) is
       returned.
    Actual verification is done by run_decrypt running the registered decryptor against the installed vault.
    If func_id is empty or not among the candidates, no candidate is chosen for you; only available_funcs is
    returned.

    Returns:
        1) {status: "code_required", selected_func, stage_issues, code_prompt, next_step}
        2) {status: "ok", selected_func, generated_path, reconstruction_prompt, next_step}
           or {status: "generated_invalid", generated_issues}
    """,
    "run_decrypt": """
    Run the decryptor registered by codify (the code written from the selected flow) against the wallet vault
    installed on this PC. Call it **only after the user has agreed to "Shall we decrypt the installed vault?"
    following export**.

    Behavior: check installation → read the extension storage → decrypt with the registered decryptor →
    return only success and the plaintext fingerprint (SHA-256, first 12 chars), etc. It does not rebuild the
    artifact (html). If the selection is wrong, the code written from that flow is wrong too, so decryption
    fails.

    Password (one or both — password_file recommended):
      - password_file: default secrets/pw.txt. One candidate per line (# comments and blank lines ignored).
        With the 'N. password' numbered form, a matching candidate comes back as that N (matched_label="#3"),
        otherwise as the physical line number. If the file is missing or empty, only installation status is
        returned.
      - password / passwords: a single value / a candidate list.
    The matching password value itself is not returned. Plaintext is saved to secrets/output.<wallet>.txt and
    only that path (revealed_to) is returned (reveal_file="" means no saving).

    record is by default the whole extension storage {storage key: value}. If a different shape is needed,
    provide an extractor:
      extractor_code: `def extract(records, ext_id):` — records is the list of (key, value) bytes from the
        generic LevelDB reader. Use only the primitives (src/wallet_access/extractorlib.py: records_blob,
        iter_records, find_by_key, unescape_json, loads, to_int_array) and re, json, base64, binascii, struct.
        After contract/safety checks it is registered under out/llm_output/extract_code/ and its path
        (extractor_path) is returned.
      extractor_path: the path of an already-registered extractor (to reuse).

    Args:
        wallet: a wallet name whose extension ID is known (metamask | rabby | coinbase | phantom | trust), or
            a reporting label when using ext_id.
        llm_json: the evidence-package path given to codify.
        func_id: the function id passed to codify.
        password / passwords / password_file: see above.
        reveal_file: the plaintext save path.
        ext_id: the Chrome extension ID of an arbitrary extension (one whose name is unknown).
        extractor_code / extractor_path: see above (optional).
    """,
    "export_verified_flow": """Save the LLM-reconstructed final decryption flow as JSON and an interactive HTML/PNG (English/Korean) — the final artifact.

    It does not embed any wallet's function IDs or paths; it consumes the structured result the host LLM
    produced as-is. The artifact shows ① the decryption algorithm (expression form), ② the LLM's
    interpretation grounds, ③ the actual function sources (XAI). result_json is codify's result_skeleton
    filled in as reconstruction_prompt says. The artifact is determined only by the analysis
    (selection/analysis response) and the decryptor written from it; it does not contain decryption-run results.

    Required fields of result_json:
      title, context, selected_function, scheme (chain of primitive names), inputs{llm_json}, stages,
      llm_analysis
    Values the tool fills in (do not copy them over): inputs.jelly/src_dir (the inputs recorded in the
      package), decryptor_path (the decryptor registered by codify), wallet_key (the first word of title).
    Optional field: evidence_functions
    Selection response text: the most recent response for the same (inputs.llm_json, selected_function) that
      codify recorded in the ledger is included as selection_record. If there is no record, export is refused.

    stages item: {kind, title, subtitle, functions:[func_id...], evidence}
      kind ∈ storage/orchestrate/kdf/decrypt/verify (the last verify is the plaintext stage).
      symbols (optional) are source symbols without a Jelly function id, title_ko (optional) is the Korean
      title, store (optional) is the storage location. The primitive names in subtitle (PBKDF2, scrypt,
      AES-GCM, keccak256, etc.) are read first by the expression-form algorithm.

    llm_analysis: {summary, why_selected, reconstruction, uncertainty} required,
      algorithm_summary (optional, 3–6 short steps), rejected_candidates (optional, [{function, reason}]).
      Explanatory text is stored as-is.

    selected_function must be grounded (its package source matches the real local source, or it was looked up
    via get_function_source).

    exclude (optional): parts to drop from the artifact. The default (empty) produces everything. Put in only
      what the user asked to drop.
      algorithm (summary, algorithm tab, the algorithm in the PNG), reasoning (LLM reasoning tab),
      selection_response (only the raw selection response), code (code tab, node raw sources, decryptor),
      decryptor (only the decryptor), png/png_en/png_ko (PNG).
      Dropped parts are not put in the html. The JSON (.verified.json) keeps everything.
    """,
}


def _desc(name: str):
    """DV_LANG=en 이면 영어 description, 아니면 None(한국어 docstring 으로 폴백)."""
    return _EN_DESC[name] if EN else None


# ── 공통 ──────────────────────────────────────────────────────────────────────
def _resolve(path: str) -> Path:
    """상대경로는 BASE 기준으로, 절대경로는 그대로."""
    p = Path(path)
    return p if p.is_absolute() else BASE / p


def _abs(path: str) -> str:
    return str(_resolve(path).resolve())


def _run(cmd: list[str]) -> str:
    """스크립트를 실행하고 stdout+stderr 를 돌려준다. 실패하면 RuntimeError.
    자식의 표준출력을 UTF-8 로 고정해 한글 로그가 깨지지 않게 한다."""
    proc = subprocess.run(cmd, cwd=BASE, capture_output=True, text=True, encoding="utf-8", errors="replace",
                          env={**os.environ, "PYTHONIOENCODING": "utf-8"})
    out = (proc.stdout or "") + (proc.stderr or "")
    if proc.returncode != 0:
        raise RuntimeError(_L(f"명령 실패 (exit {proc.returncode}):\n{out[-4000:]}",
                              f"command failed (exit {proc.returncode}):\n{out[-4000:]}"))
    return out


def _load_pkg(path: Path) -> dict[str, Any]:
    if not path.exists():
        raise FileNotFoundError(_L(f"{path} 없음. 먼저 extract_subgraph 로 생성하세요.",
                                   f"{path} not found. Create it first with extract_subgraph."))
    return json.loads(path.read_text(encoding="utf-8"))


def _pkg_inputs(pkg: dict[str, Any]) -> tuple[str, str]:
    """패키지에 기록된 입력(엔진이 절대경로로 남김)."""
    inputs = pkg.get("inputs") or {}
    if not inputs.get("jelly"):
        raise ValueError(_L("패키지에 입력 경로(inputs.jelly·src_dir)가 없습니다. extract_subgraph 로 다시 만드세요.",
                            "The package has no input paths (inputs.jelly/src_dir). Rebuild it with extract_subgraph."))
    return _abs(inputs["jelly"]), _abs(inputs.get("src_dir") or ".")


def _slug(text: Any) -> str:
    return "".join(c for c in str(text).lower() if c.isalnum() or c in "-_")


def _squash(text: str) -> str:
    """공백을 모두 지운 문자열(소스 비교용)."""
    return "".join(text.split())


def _require(obj: dict, fields: set[str], message: str) -> None:
    missing = sorted(fields - set(obj))
    if missing:
        raise ValueError(f"{message}: {missing}")


# ── 코어(CLI run_pipeline 도 같은 함수를 부른다) ───────────────────────────────
def build_package(jelly: str, src_dir: str, llm_json: str, graph_json: str, html: str,
                  max_neighbors: int = 5, max_depth: int = 4, no_html: bool = False) -> str:
    """엔진(jelly_subgraph_v2.py)으로 서브그래프·증거 패키지를 만든다. 엔진 로그를 돌려준다."""
    _resolve(llm_json).parent.mkdir(parents=True, exist_ok=True)
    _resolve(graph_json).parent.mkdir(parents=True, exist_ok=True)
    cmd = [PYTHON, str(BASE / "src" / "jelly_subgraph_v2.py"),
           "--jelly", jelly, "--src-dir", src_dir,
           "--max-neighbors", str(max_neighbors), "--max-depth", str(max_depth),
           "--output", html, "--json", graph_json, "--llm-json", llm_json]
    return _run(cmd + (["--no-html"] if no_html else []))


def selection_prompt(pkg_path: Path, pkg: dict[str, Any], source: str) -> dict[str, Any]:
    """패키지 → 선택 지시문(v12). 지시문 전문은 원장(SL)에 남긴다."""
    prompt = SP.build_prompt_for(pkg)
    log = SL.record_prompt(str(pkg_path), prompt, SP.VERSION, source)
    return {"version": SP.VERSION, "selection_prompt": prompt, "prompt_sha256": log["prompt_sha256"]}


# ── 도구 1: 증거 패키지 + 선택 지시문 ───────────────────────────────────────────
@mcp.tool(description=_desc("extract_subgraph"))
def extract_subgraph(
    jelly: str,
    src_dir: str = ".",
    max_neighbors: int = 5,
    max_depth: int = 4,
    out_prefix: str = "subgraph",
    reuse: bool = False,
) -> dict[str, Any]:
    """
    Jelly 콜그래프 JSON 에서 암호(KDF·복호화·vault) 관련 서브그래프와 증거 패키지를 만들고,
    그 패키지로 만든 선택·분석 지시문(selection_prompt, v12)을 돌려준다. 지시문에 판단에 필요한
    증거(후보 카드·흐름 함수·호출 관계·소스)가 모두 들어 있으므로 패키지 원본은 돌려주지 않는다.
    호스트 LLM 은 이 지시문만 근거로 함수 하나를 고르고 단계별 분석(①~④, 줄 끝 {func id})과
    select=/kdf=/cipher= 로 답한 뒤, 그 답 전체를 selection_response 로 codify 에 넘긴다.

    Args:
        jelly: Jelly 콜그래프 JSON 경로.
        src_dir: 확장프로그램 소스 디렉터리.
        max_neighbors: 노드당 확장할 이웃 최대 수.
        max_depth: BFS 확장 깊이.
        out_prefix: 출력 파일 접두사. "{prefix}.json/_llm.json/.html" 생성.
        reuse: True 이고 "{prefix}_llm.json" 이 이미 있으면 다시 만들지 않고 지시문만 낸다.

    Returns:
        graph_meta(노드/엣지/시드 수), outputs(생성 파일 경로), selection_prompt, next_step.
    """
    graph_json, llm_json, html = f"{out_prefix}.json", f"{out_prefix}_llm.json", f"{out_prefix}.html"
    pkg_path = _resolve(llm_json)
    if not (reuse and pkg_path.exists()):
        build_package(jelly, src_dir, llm_json, graph_json, html, max_neighbors, max_depth)
    pkg = _load_pkg(pkg_path)
    return {"graph_meta": pkg.get("graph_meta", {}),
            "outputs": {"llm_json": str(pkg_path), "graph_json": str(_resolve(graph_json)),
                        "html": str(_resolve(html))},
            **selection_prompt(pkg_path, pkg, "mcp.extract_subgraph"),
            "next_step": _L("selection_prompt 대로 답한 뒤 codify(llm_json, func_id=<select>, "
                            "selection_response=<답 전체>) 를 호출하세요.",
                            "After answering as selection_prompt says, call codify(llm_json, "
                            "func_id=<select>, selection_response=<the full answer>).")}


# ── 도구 2: 함수 소스 조회 ─────────────────────────────────────────────────────
@mcp.tool(description=_desc("get_function_source"))
def get_function_source(func_id: str, llm_json: str) -> dict[str, Any]:
    """
    함수 id 의 실제 소스 스니펫(최대 6000자)을 돌려준다. 후보가 정말 복호화하는지 소스로
    확인할 때 쓴다. 입력(jelly·src_dir)은 패키지에 기록된 것을 쓴다. 열람 기록(함수 id·위치)은
    out/log/mcp_source_evidence.jsonl 에 남아, export_verified_flow 가 근거 함수로 인정한다.
    """
    jelly_abs, src_abs = _pkg_inputs(_load_pkg(_resolve(llm_json)))
    data, sources = load_inputs(jelly_abs, src_abs)
    file_list = data.get("files", [])
    loc_str = data.get("functions", {}).get(str(func_id))
    if loc_str is None:
        raise KeyError(_L(f"func {func_id} 가 jelly functions 에 없음.",
                          f"func {func_id} is not in jelly functions."))
    snippet = get_source(loc_str, sources)
    if not snippet:
        return {"func_id": func_id, "location": loc_str, "snippet": None,
                "note": _L("소스 파일을 읽지 못함 (패키지의 src_dir 확인).",
                           "Could not read the source file (check the package's src_dir).")}
    fidx = int(loc_str.split(":", 1)[0])
    file_name = file_list[fidx] if fidx < len(file_list) else None
    SL.append_jsonl(SOURCE_LEDGER, {"func_id": str(func_id), "jelly": jelly_abs, "src_dir": src_abs,
                                    "location": loc_str, "file": file_name})
    return {"func_id": func_id, "location": loc_str, "file": file_name, "snippet": snippet[:6000]}


# ── 도구 2-b: 2단계 선택 (vault indirection → 내부 레코드 복호화기 선택·분석) ────
@mcp.tool(description=_desc("stage2_select"))
def stage2_select(llm_json: str, referenced_records: Optional[list] = None,
                  selection_response: str = "", model: str = "") -> dict[str, Any]:
    """
    1단계 run_decrypt 결과가 vault indirection(평문이 포인터)일 때, 포인터가 가리킨 '내부 레코드'를
    복호화하는 함수를 후보에서 **새로** 고르고 ⑤~⑧ 흐름을 분석하기 위한 2단계 선택 지시문을 낸다.
    1단계 선택과 달리 과제가 내부 레코드로 좁혀지고, 기준이 '내부 레코드 암호 스킴 일치'이며,
    1단계에서 라이브러리(JSON_wallet=외부 keystore 가져오기)로 제외된 후보도 2단계 후보에 포함된다.

    두 번 부른다(1단계 extract_subgraph→codify 와 같은 두 호출 방식).
    1) stage2_select(llm_json, referenced_records=<run_decrypt 결과의 vault_indirection.referenced_records>)
       → stage2_selection_prompt. 지시문대로 ⑤~⑧ 분석과 select=/kdf=/cipher= 로 답한다.
    2) stage2_select(llm_json, selection_response=<1)의 답 전체>) → 그 선택을 원장에 기록하고,
       이어서 복호화기를 포인터 추적 단계까지 확장해 codify·run_decrypt 로 넘어가게 안내한다.
       응답의 select= 가 후보에 없으면 거부한다.
    """
    pkg_path = _resolve(llm_json)
    pkg = _load_pkg(pkg_path)
    if not selection_response.strip():
        prompt = SP.build_stage2_prompt_for(pkg, referenced_records)
        log = SL.record_prompt(str(pkg_path), prompt, SP.VERSION_STAGE2, "mcp.stage2_select")
        return {"version": SP.VERSION_STAGE2, "stage2_selection_prompt": prompt,
                "prompt_sha256": log["prompt_sha256"],
                "next_step": _L("stage2_selection_prompt 대로 이유·⑤~⑧ 분석·select=/kdf=/cipher= 로 답한 뒤 "
                                "stage2_select(llm_json, selection_response=<답 전체>) 로 2단계 선택을 기록하세요.",
                                "After answering as stage2_selection_prompt says (reason, ⑤–⑧ analysis, "
                                "select=/kdf=/cipher=), record the stage-2 selection via "
                                "stage2_select(llm_json, selection_response=<the full answer>).")}
    sel = SL.parse(selection_response).get("select")
    if not sel:
        return {"status": "select_required",
                "why": _L("응답에 select=<func id> 줄이 없습니다. 2단계 복호화 함수를 골라 select= 로 적으세요.",
                          "The response has no select=<func id> line. Choose the stage-2 decryption function "
                          "and write it as select=.")}
    cand, err = CF.find_candidate(pkg, sel)
    if cand is None:
        return err
    sel_rec = SL.record_response(str(pkg_path), str(sel), selection_response,
                                 source="mcp.stage2_select", model=model, pkg=pkg,
                                 version=SP.VERSION_STAGE2)  # stage-2 selection prompt
    return {"status": "stage2_selected", "selected_func": str(sel),
            "stage_issues": sel_rec["parsed"].get("stage_issues") or [],
            "next_step": _L(
                f"2단계 선택(func {sel})이 기록됐습니다. 이제 2단계(내부 레코드) 복호화기를 func {sel} 로 "
                "따로 등록합니다 — 1단계 복호화기를 고치는 게 아니라 func {sel} 의 '첫 제출'입니다. record 에는 "
                "저장소 전체가 들어오므로, 그 ⑤~⑧ 분석대로 바깥 vault 를 열고(1단계와 같은 방식) 포인터가 가리킨 "
                f"레코드를 찾아 안쪽 시드 vault 까지 복호화하는 완결된 `def decrypt(record, password)` 를 짜서 "
                f"codify(llm_json, func_id={sel}, decryptor_code=<코드>) 로 등록하고, "
                f"run_decrypt(wallet, llm_json, func_id={sel}) 를 부르세요. 원샷이므로 복호화가 실패해도 고쳐 "
                "다시 내지 마세요. 2단계 선택·분석 원문은 export 결과물에 함께 실립니다.",
                f"Stage-2 selection (func {sel}) is recorded. Now register the stage-2 (inner-record) decryptor "
                f"under func {sel} as that function's OWN first submission — this is NOT a fix/extension of the "
                "stage-1 decryptor. The whole storage is in record, so, following that ⑤–⑧ analysis, write a "
                "COMPLETE `def decrypt(record, password)` that opens the outer vault (as stage-1 does), follows "
                "the pointer to the referenced record, and decrypts the inner seed vault to the mnemonic; register "
                f"it via codify(llm_json, func_id={sel}, decryptor_code=<code>), then call "
                f"run_decrypt(wallet, llm_json, func_id={sel}). This is one-shot: if decryption fails, do not fix "
                "and resubmit. The stage-2 selection/analysis text is included in the export artifact.")}


# ── 도구 3: 코드화 (선택된 흐름 → 복호화기 코드) ────────────────────────────────
_PASSWORD_GUIDE = _L(
    "사용자에게 '설치된 vault 로 복호화해 볼까요?'라고 묻는다. 비밀번호 후보는 채팅이 아니라 "
    f"{DEFAULT_PASSWORD_FILE}(한 줄에 하나, 'N. 비밀번호' 번호 양식이면 맞은 번호로 돌아온다)에 적어 두게 한다. "
    "사용자가 동의하면 run_decrypt(wallet, llm_json, func_id) 를 부른다(다른 파일이면 password_file='<경로>'). "
    "비밀번호 값은 인자로 넘기지 않는다. 평문은 반환되지 않고 secrets/output.<지갑>.txt 에 저장되며, 성공 여부·"
    "지문 해시·맞은 번호만 돌아온다.",
    "Ask the user 'Shall we decrypt the installed vault?'. Have them write password candidates not in chat "
    f"but in {DEFAULT_PASSWORD_FILE} (one per line; with the 'N. password' numbered form, the matching number "
    "comes back). If the user agrees, call run_decrypt(wallet, llm_json, func_id) (for another file, "
    "password_file='<path>'). Do not pass the password value as an argument. Plaintext is not returned; it is "
    "saved to secrets/output.<wallet>.txt, and only success, the fingerprint hash, and the matched number come back."
)


@mcp.tool(description=_desc("codify"))
def codify(llm_json: str, func_id: str, selection_response: str = "", decryptor_code: str = "",
           model: str = "", wallet: str = "") -> dict[str, Any]:
    """
    선택 함수의 흐름을 바탕으로 복호화 코드를 짠다. 두 번 부른다.

    1) codify(llm_json, func_id, selection_response[, wallet]) → code_prompt(c3).
       selection_response 는 선택 지시문에 대한 LLM 답 전체를 고치지 않고 넣는다(원장
       out/log/selection_responses.jsonl 에 원문으로 남고 export 결과물에 실린다). 응답의 select=
       가 func_id 와 다르면 거부한다. code_prompt 에는 그 응답, 선택된 흐름(선택 지시문과 같은
       흐름 규칙으로 고른 함수와 분석이 가리킨 함수)의 소스, 토대 연산의 호출 형태, record 구조
       (wallet — 지갑 이름 또는 확장 ID — 을 주면 그 확장의 설치 저장소 구조)가 들어간다.
    2) code_prompt 대로 짠 `def decrypt(record, password)` 를 codify(llm_json, func_id,
       decryptor_code=...) 로 넘긴다. 계약·안전 검증을 통과하면 out/llm_output/decrypt_code/ 에
       등록하고 reconstruction_prompt(결과물 재구성 지시문)를 돌려준다.
    실제 검증은 run_decrypt 가 등록된 복호화기를 설치 vault 로 돌려 한다. func_id 가 비거나 후보에
    없으면 후보를 대신 고르지 않고 available_funcs 만 돌려준다.

    Returns:
        1) {status: "code_required", selected_func, stage_issues, code_prompt, next_step}
        2) {status: "ok", selected_func, generated_path, reconstruction_prompt, next_step}
           또는 {status: "generated_invalid", generated_issues}
    """
    pkg_path = _resolve(llm_json)
    pkg = _load_pkg(pkg_path)
    cand, err = CF.find_candidate(pkg, func_id)
    if cand is None:
        return err
    if selection_response.strip():
        sel_rec = SL.record_response(str(pkg_path), str(func_id), selection_response,
                                     source="mcp.codify", model=model, pkg=pkg,
                                     version=SP.VERSION)  # stage-1 selection prompt
    else:
        sel_rec = SL.latest_response(str(pkg_path), str(func_id))
    if sel_rec is None:
        return {"status": "selection_response_required", "selected_func": str(func_id),
                "why": _L("선택 응답 원문이 없습니다. 선택 지시문에 대한 답 전체(이유·분석·select=·"
                          "kdf=·cipher=)를 고치지 않고 selection_response 로 넣어 다시 호출하세요.",
                          "No selection response text. Put the full answer to the selection instruction "
                          "(reason, analysis, select=, kdf=, cipher=) into selection_response unchanged and "
                          "call again.")}
    stages = sel_rec["parsed"].get("stages") or []

    if not decryptor_code.strip():
        cited = {f for st in stages for f in st.get("functions", [])}
        prompt = C1.build_prompt(func_id=str(func_id), response=sel_rec["response"],
                                 shape=PD.storage_shape(wallet) if wallet else None,
                                 pkg=pkg, cand=cand, cited=cited)
        return {"status": "code_required", "selected_func": str(func_id),
                "stage_issues": sel_rec["parsed"].get("stage_issues") or [],
                "code_prompt": prompt,
                "next_step": _L("code_prompt 대로 `def decrypt(record, password)` 를 짜서 "
                                "codify(llm_json, func_id, decryptor_code=<코드>) 로 넘기세요.",
                                "Write `def decrypt(record, password)` as code_prompt says and pass it to "
                                "codify(llm_json, func_id, decryptor_code=<code>).")}

    reg = CF.register_code(pkg_path, func_id, decryptor_code)
    if reg.get("status") != "ok":
        return reg
    skel = RP.skeleton(func_id=str(func_id), llm_json=str(pkg_path), stages=RP.stages_draft(stages))
    return {**reg,
            "reconstruction_prompt": RP.build_prompt(func_id=str(func_id), skel=skel,
                                                     response=sel_rec["response"]),
            "next_step": _L("그다음 run_decrypt(wallet, llm_json, func_id) 로 설치된 vault 에 대해 복호화를 "
                            "검증하세요(사용자가 이미 동의했으면 바로). vault_indirection(2단계)이 나오면 그 "
                            "next_step 을 따라 2단계 함수로 따로 등록·실행해 끝까지 간 뒤, 전체 흐름이 확인되면 "
                            "reconstruction_prompt 대로 result_skeleton 을 채워 export_verified_flow(result_json) 를 "
                            "'마지막에 한 번만' 부릅니다. 원샷이므로 복호화 실패 뒤 같은 함수를 고쳐 다시 내지 마세요.",
                            "Next, call run_decrypt(wallet, llm_json, func_id) to verify decryption against the "
                            "installed vault (right away if the user already agreed). If it returns "
                            "vault_indirection (stage-2), follow its next_step to register/run the stage-2 function "
                            "separately and finish the chain; then, once the full flow is confirmed, fill "
                            "result_skeleton as reconstruction_prompt says and call export_verified_flow(result_json) "
                            "ONCE, at the end. One-shot: do not fix and resubmit the same function after a "
                            "decryption failure.")}


# ── 도구 4: 설치 확인 + 실제 복호화 (사용자 동의 후) ──────────────────────────────
def _decrypt_next_step(res: dict) -> dict:
    """복호화 뒤 할 일: 사용자에게 결과를 알린다(결과물은 다시 만들지 않는다)."""
    if res.get("success"):
        # 종결(니모닉까지 복원)이면 성공 안내.
        if res.get("terminal"):
            mn = res.get("mnemonic") or {}
            extra = _L(f" BIP39 니모닉 {mn.get('words')}단어가 확인됐다고({mn.get('how')}) 함께 알리세요.",
                       f" Also tell them a BIP39 mnemonic of {mn.get('words')} words was confirmed "
                       f"({mn.get('how')}).") if mn else ""
            return {"tell_user": _L(
                "복호화 성공을 알리고 지문 해시·맞은 번호·평문 저장 경로(revealed_to)를 알려 주세요.",
                "Report the decryption success and give the fingerprint hash, the matched number, and the "
                "plaintext save path (revealed_to).") + extra}
        # 평문이 다른 레코드를 가리키는 인덱스 → 포인터를 따라 한 단계 더 복호화(2단계 체인).
        if res.get("vault_indirection"):
            vi = res["vault_indirection"]
            keys = ", ".join(r.get("key", "") for r in vi.get("referenced_records", []))
            return {"follow_pointer": _L(
                        "복호화 평문에서 BIP39 니모닉을 찾지 못했고, 평문이 저장소의 다른 암호화 레코드를 "
                        f"가리키는 인덱스다. 가리킨 레코드: {keys}. 2단계는 함수 선택부터 새로 한다: 먼저 "
                        "stage2_select(llm_json, referenced_records=<이 결과의 vault_indirection.referenced_records>) "
                        "로 내부 레코드 복호화 함수를 후보에서 고르고 ⑤~⑧ 흐름을 분석한 뒤, stage2_select 로 그 "
                        "선택을 기록한다. 그다음은 stage2_select 가 돌려주는 next_step 대로, 2단계 복호화기를 그 "
                        "2단계 함수로 따로 등록(1단계 복호화기 수정이 아님)하고 run_decrypt 를 그 함수로 부른다. "
                        "그 결과에서 니모닉을 다시 확인한다.",
                        "No BIP39 mnemonic was found in the decrypted plaintext; the plaintext is an index "
                        f"pointing to another encrypted record in storage. Referenced records: {keys}. Stage 2 "
                        "starts from function selection again: first call "
                        "stage2_select(llm_json, referenced_records=<this result's "
                        "vault_indirection.referenced_records>) to choose the inner-record decryption function "
                        "from the candidates and analyze its ⑤–⑧ flow, then record that selection via "
                        "stage2_select. After that, follow the next_step that stage2_select returns: register the "
                        "stage-2 decryptor under that stage-2 function id as its own first submission (NOT a fix of "
                        "the stage-1 decryptor) and call run_decrypt with that function id. Check for a mnemonic "
                        "again in that result."),
                    "referenced_records": vi.get("referenced_records", []),
                    "tell_user": _L(
                        "중간 인덱스까지 복호화됐고, 가리키는 실제 vault 레코드를 2단계로 새로 선택·분석해 한 단계 더 복호화하는 중이라고 알리세요.",
                        "Tell them an intermediate index was decrypted and that we are now selecting/analyzing "
                        "the referenced actual vault record anew (stage 2) and decrypting one more step.")}
        # 니모닉도 포인터도 없음 → 사용자에게 값 확인 허락을 묻는다(평문은 LLM 에 자동 노출하지 않음).
        if res.get("needs_user_review"):
            q = res["needs_user_review"].get("question", _L(
                "복호화된 값에서 니모닉을 찾지 못했습니다. 이 값을 열어봐도 될까요?",
                "No mnemonic was found in the decrypted value. May I open this value?"))
            return {"ask_user": q,
                    "tell_user": _L(
                        f"복호화는 됐으나 BIP39 니모닉을 찾지 못했다고 알리고, 그대로 물으세요: \"{q}\" "
                        "(사용자가 허락하면 revealed_to 경로의 값을 열어 어떤 데이터인지 알려 주세요.)",
                        f"Tell them decryption succeeded but no BIP39 mnemonic was found, and ask exactly: \"{q}\" "
                        "(if they allow it, open the value at the revealed_to path and tell them what kind of data it is.)")}
        return {"tell_user": _L(
            "복호화 성공을 알리고 지문 해시·맞은 번호·평문 저장 경로(revealed_to)를 알려 주세요.",
            "Report the decryption success and give the fingerprint hash, the matched number, and the "
            "plaintext save path (revealed_to).")}
    if not res.get("installed"):
        return {"tell_user": _L("이 PC 에서 해당 확장의 vault 를 찾지 못했다고 알리세요.",
                                "Tell them the extension's vault was not found on this PC.")}
    if not res.get("candidates_total"):
        return {"tell_user": _L(
            f"비밀번호 후보가 없습니다. {DEFAULT_PASSWORD_FILE} 에 후보를 적은 뒤 다시 '돌려'라고 하면 된다고 알리세요(값을 채팅에 적지 않게).",
            f"There are no password candidates. Tell them to write candidates in {DEFAULT_PASSWORD_FILE} and say "
            "'go ahead' again (without writing the values in chat).")}
    tried = res.get("tried") or res.get("candidates_total")
    tell = _L(f"후보 비밀번호 {tried}개가 모두 맞지 않았다고(note 포함) 알리고, 다른 후보가 있으면 "
              f"{DEFAULT_PASSWORD_FILE}(또는 다른 파일)에 적어 다시 돌릴지 물으세요.",
              f"Tell them all {tried} candidate passwords failed (include note), and ask whether to write other "
              f"candidates in {DEFAULT_PASSWORD_FILE} (or another file) and run again.")
    left = (res.get("revision") or {}).get("fixes_left", 0)
    if left > 0 and (res.get("failures") or res.get("failure")):
        return {"fix_decryptor": _L(
                    f"failures(예외 종류·생성 코드 줄·호출 체인)를 보고 원인이 복호화기 코드라고 판단되면 고쳐서 "
                    f"codify(llm_json, func_id, decryptor_code=<고친 코드>) 로 다시 등록하고 run_decrypt 를 다시 "
                    f"부를 수 있다(남은 수정 {left}회). 근거는 code_prompt 의 [2]·[4] 와 이 보고뿐이며, 비밀번호 "
                    f"불일치로 보이면(모든 후보가 같은 복호화·인증 줄에서 실패) 고치지 말고 사용자에게 알린다.",
                    f"If, from failures (exception kind, generated-code line, call chain), you judge the cause is "
                    f"the decryptor code, you may fix it and re-register via codify(llm_json, func_id, "
                    f"decryptor_code=<fixed code>) and call run_decrypt again ({left} fixes left). The only "
                    f"grounds are [2] and [4] of code_prompt and this report; if it looks like a password "
                    f"mismatch (all candidates fail at the same decryption/authentication line), do not fix it — "
                    f"tell the user."),
                "tell_user": tell}
    used_up = left == 0 and (res.get("revision") or {}).get("revision", 0) > 1
    return {"tell_user": tell + (_L(" 복호화기 수정 한도도 모두 썼다고 알리세요.",
                                    " Also tell them the decryptor-fix limit is used up.") if used_up else "")}


@mcp.tool(description=_desc("run_decrypt"))
def run_decrypt(
    wallet: str,
    llm_json: str,
    func_id: str,
    password: str = "",
    passwords: Optional[list[str]] = None,
    password_file: str = DEFAULT_PASSWORD_FILE,
    reveal_file: str = "secrets/output.txt",
    ext_id: str = "",
    extractor_code: str = "",
    extractor_path: str = "",
) -> dict[str, Any]:
    """
    codify 가 등록한 복호화기(선택된 흐름에서 짠 코드)를 이 PC 에 설치된 지갑 vault 로 실행한다.
    **export 뒤 "설치된 vault 로 복호화해 볼까요?"에 사용자가 동의한 뒤에만** 호출한다.

    동작: 설치 확인 → 확장 저장소 읽기 → 등록된 복호화기로 복호화 → 성공 여부와 평문 지문
    (SHA-256 앞 12자리) 등만 반환한다. 결과물(html)은 다시 만들지 않는다. 선택이 틀리면 그 흐름에서
    짠 코드도 틀리므로 복호화가 실패한다.

    비밀번호(택1 또는 병행) — password_file 권장:
      - password_file: 기본 secrets/pw.txt. 한 줄당 후보 하나(# 주석·빈 줄 무시). 'N. 비밀번호' 번호
        양식이면 맞은 후보를 그 N(matched_label="3번")으로, 아니면 물리 줄 번호("3번째 줄")로 돌려준다.
        파일이 없거나 비면 설치 여부만 돌려준다.
      - password / passwords: 단일 값 / 후보 목록.
    맞은 비밀번호 값 자체는 반환하지 않는다. 평문은 secrets/output.<지갑>.txt 에 저장하고 그
    경로(revealed_to)만 반환한다(reveal_file="" 이면 저장 안 함).

    record 는 기본으로 확장 저장소 전체 {저장 키: 값}이다. 다른 모양이 필요하면 추출기를 준다:
      extractor_code: `def extract(records, ext_id):` — records 는 범용 LevelDB 리더가 준 (key, value)
        바이트 목록. 토대(src/wallet_access/extractorlib.py: records_blob·iter_records·find_by_key·
        unescape_json·loads·to_int_array)와 re·json·base64·binascii·struct 만 쓴다. 계약·안전 검증 뒤
        out/llm_output/extract_code/ 에 등록되고 그 경로(extractor_path)가 반환된다.
      extractor_path: 이미 등록된 추출기 경로(다시 쓸 때).

    Args:
        wallet: 확장 ID 를 아는 지갑 이름(metamask | rabby | coinbase | phantom | trust) 또는 ext_id 사용 시 보고용 라벨.
        llm_json: codify 에 준 증거 패키지 경로.
        func_id: codify 한 함수 id.
        password / passwords / password_file: 위 참조.
        reveal_file: 평문 저장 경로.
        ext_id: 임의 확장의 Chrome 확장 ID(이름을 모르는 확장).
        extractor_code / extractor_path: 위 참조(선택).
    """
    pkg_abs = _abs(llm_json)
    dpath = CF.generated_path_for(pkg_abs, func_id)
    if not Path(dpath).exists():
        return {"wallet": wallet, "success": False, "status": "not_codified", "func_id": str(func_id),
                "next_step": _L("codify(llm_json, func_id, decryptor_code=...) 로 선택된 흐름의 복호화기를 "
                                "먼저 등록한 뒤 run_decrypt 를 다시 호출하세요.",
                                "First register the selected flow's decryptor via codify(llm_json, func_id, "
                                "decryptor_code=...), then call run_decrypt again.")}
    extra: dict[str, Any] = {}
    if extractor_code.strip():
        tag = ext_id or wallet
        reg = GR.register(extractor_code, f"{tag}__extract" if tag else "extract", GR.EXTRACTOR)
        if not reg["ok"]:
            return {"wallet": wallet, "success": False, "status": "extractor_invalid",
                    "issues": reg["issues"], "signature": reg["signature"],
                    "allowed_imports": reg["allowed_imports"],
                    "reason": _L("추출기 코드가 계약(def extract(records, ext_id))·안전 검증을 통과하지 못함. "
                                 "issues 를 보고 고쳐 다시 넘기세요.",
                                 "The extractor code did not pass the contract (def extract(records, ext_id)) "
                                 "and safety checks. See issues, fix it, and pass it again.")}
        extractor_path = reg["path"]
        extra["extractor_path"] = extractor_path
    n = CF.run_index(pkg_abs, func_id)   # n 차 실행이면 평문도 output.<지갑>_n.txt 로 분리
    res = PD.run(wallet, password=password, passwords=passwords, password_file=password_file,
                 reveal_file=_abs(reveal_file) if reveal_file else "", print_plain=False,
                 decryptor_path=dpath, extractor_path=_abs(extractor_path) if extractor_path else "",
                 ext_id=ext_id, reveal_suffix=(f"_{n}" if n > 1 else ""))
    res.update({"func_id": str(func_id), "llm_json": pkg_abs, **extra})
    res["revision"] = CF.revision_info(pkg_abs, func_id)
    res["next_step"] = _decrypt_next_step(res)
    return res


# ── 도구 5: 재구성 결과 → 최종 흐름 그래프 ────────────────────────────────────────
def _ground_functions(result: dict, pkg: dict[str, Any]) -> tuple[set[str], set[str], set[str]]:
    """근거 함수 확인. (원장 확인, 패키지 확인, 선언된 근거) 집합을 돌려준다.

    - 원장: get_function_source 로 같은 jelly+src_dir 에서 열람한 함수.
    - 패키지: 증거 패키지 main_nodes[].code 가 실제 로컬 소스(Jelly 위치)와 공백 정규화
      기준으로 같은 함수. 지어낸 스니펫은 일치할 수 없다.
    """
    jelly_abs, src_abs = _abs(result["inputs"]["jelly"]), _abs(result["inputs"]["src_dir"])
    by_ledger = {str(r.get("func_id")) for r in SL.read_jsonl(SOURCE_LEDGER)
                 if r.get("jelly") == jelly_abs and r.get("src_dir") == src_abs}

    declared = {str(x) for x in result.get("evidence_functions", [])}
    stage_funcs = {str(x) for s in result.get("stages", []) for x in s.get("functions", []) or []}
    to_check = ({str(result["selected_function"])} | declared | stage_funcs) - by_ledger

    by_package: set[str] = set()
    if to_check and Path(jelly_abs).exists():
        codes = {str(n.get("id")): n.get("code") or "" for n in pkg.get("main_nodes", [])}
        jdata, sources = load_inputs(jelly_abs, src_abs)
        funcs = jdata.get("functions", {})
        for fid in to_check:
            code, loc = codes.get(fid, ""), funcs.get(fid)
            if code.strip() and loc:
                real = get_source(loc, sources)
                if real.strip() and _squash(code) == _squash(real):
                    by_package.add(fid)
    return by_ledger, by_package, declared


@mcp.tool(description=_desc("export_verified_flow"))
def export_verified_flow(
    result_json: str,
    output_prefix: str = "out/llm_output/decrypt_flow/verified_result",
    exclude: Optional[list[str]] = None,
) -> dict[str, Any]:
    """LLM 이 재구성한 최종 복호화 흐름을 JSON 과 인터랙티브 HTML·PNG(영/한)로 저장한다(최종 결과물).

    특정 지갑의 함수 ID 나 경로를 내장하지 않고, 호스트 LLM 이 만든 구조화 결과를 그대로
    소비한다. 산출물은 ① 복호화 알고리즘(수식형), ② LLM 의 해석 근거, ③ 실제 함수 소스(XAI)를
    보여준다. result_json 은 codify 의 result_skeleton 을 reconstruction_prompt 대로 채운 것이다.
    결과물은 분석(선택·분석 응답)과 그 분석으로 짠 복호화기만으로 정해지며, 복호화 실행 결과는 담지 않는다.

    result_json 필수 필드:
      title, context, selected_function, scheme(프리미티브 이름 사슬), inputs{llm_json}, stages,
      llm_analysis
    도구가 채우는 값(LLM 이 옮겨 적지 않는다): inputs.jelly·src_dir(패키지에 기록된 입력),
      decryptor_path(codify 가 등록한 복호화기), wallet_key(title 첫 낱말).
    선택 필드: evidence_functions
    선택 응답 원문: codify 가 원장에 남긴 같은 (inputs.llm_json, selected_function)의 가장 최근
      응답을 selection_record 로 싣는다. 기록이 없으면 export 를 거부한다.

    stages 항목: {kind, title, subtitle, functions:[func_id...], evidence}
      kind ∈ storage/orchestrate/kdf/decrypt/verify(마지막 verify 는 평문 단계).
      symbols(선택)는 Jelly 함수 id 가 없는 소스 심볼, title_ko(선택)는 한국어 제목,
      store(선택)는 저장 위치. subtitle 의 프리미티브 이름(PBKDF2·scrypt·AES-GCM·keccak256 등)을
      수식형 알고리즘이 가장 먼저 읽는다.

    llm_analysis: {summary, why_selected, reconstruction, uncertainty} 필수,
      algorithm_summary(선택, 3~6개 짧은 단계), rejected_candidates(선택, [{function, reason}]).
      설명문은 가공하지 않고 그대로 저장한다.

    selected_function 은 근거가 확인돼야 한다(패키지 소스가 실제 로컬 소스와 일치하거나
    get_function_source 로 열람).

    exclude(선택): 결과물에서 뺄 부분. 기본(비움)은 모두 생성한다. 사용자가 빼 달라고 한 것만 넣는다.
      algorithm(요약·알고리즘 탭·PNG 의 알고리즘), reasoning(LLM 추론 탭), selection_response(선택 응답 원문만),
      code(코드 탭·노드 원본 소스·복호화기), decryptor(복호화기만), png·png_en·png_ko(PNG).
      뺀 부분은 html 에 싣지 않는다. JSON(.verified.json)은 그대로 다 남는다.
    """
    excluded = RV.parse_exclude(exclude or [])
    try:
        result = json.loads(result_json)
    except json.JSONDecodeError as e:
        raise ValueError(f"result_json is not valid JSON: {e}") from e
    _require(result, {"title", "context", "selected_function", "scheme", "inputs", "stages",
                      "llm_analysis"}, "missing required fields")
    _require(result["inputs"], {"llm_json"}, "missing inputs fields")
    _require(result["llm_analysis"], {"summary", "why_selected", "reconstruction", "uncertainty"},
             "llm_analysis missing fields")
    for i, stage in enumerate(result["stages"]):
        _require(stage, {"kind", "title", "subtitle"}, f"stages[{i}] missing fields")
    pkg_path = _resolve(result["inputs"]["llm_json"])
    pkg_abs = str(pkg_path.resolve())
    func = str(result["selected_function"])
    pkg = _load_pkg(pkg_path)
    jelly_abs, src_abs = _pkg_inputs(pkg)
    result["inputs"].setdefault("jelly", jelly_abs)
    result["inputs"].setdefault("src_dir", src_abs)
    sel_rec = SL.latest_response(str(pkg_path), func)
    if sel_rec is None:
        raise ValueError(
            "no selection response recorded for this llm_json + selected_function. Call "
            "codify(llm_json, func_id, selection_response=<선택 응답 원문 전체>) first; "
            "final export refused")
    result["decryptor_path"] = CF.generated_path_for(pkg_abs, func)
    key = _slug(result.get("wallet_key") or result["title"].split()[0])
    if not key:
        raise ValueError("wallet_key must contain an alphanumeric character")
    # n 차 실행(복호화기 리비전)이면 모든 산출물에 _n 을 붙여 (n-1)차 산출물을 덮어쓰지 않는다:
    # verified.json·html 디렉터리·그래프 파일 이름(wallet_key)·출력 접두사 모두 같은 n 을 쓴다.
    n = CF.run_index(pkg_abs, func)
    if n > 1:
        key = f"{key}_{n}"
        output_prefix = f"{output_prefix}_{n}"
    result["wallet_key"] = key
    result["run_index"] = n

    by_ledger, by_package, declared = _ground_functions(result, pkg)
    grounded = by_ledger | by_package
    if func not in grounded:
        raise ValueError(
            "selected_function is not grounded: its package-embedded source did not "
            "match the real local source (missing/truncated/mismatched). Call "
            "get_function_source(func_id, llm_json) for it as the fallback, "
            "then export again; final export refused")
    result["evidence_functions"] = sorted(declared | grounded, key=SP.num_key)
    result["ungrounded_declared_functions"] = sorted(declared - grounded, key=SP.num_key)
    result["grounding_methods"] = {
        fid: "get_function_source" if fid in by_ledger else "package_verified"
        for fid in sorted(grounded, key=SP.num_key)
    }
    result.pop("grounded_functions", None)
    result["selection_record"] = sel_rec
    result["xai_provenance"] = {"generated_by": "jelly_mcp.export_verified_flow",
                                "generated_at_utc": SL.now(), "fixture": False}

    try:  # 알고리즘 생성 실패가 산출을 막지 않게 한다.
        algo = for_flow(result, BASE, pkg=pkg)
    except Exception as e:  # noqa: BLE001
        algo, result["algorithm_error"] = [], str(e)
    if algo:
        result["algorithm"] = algo
        result["algorithm_text"] = "\n".join(algo)

    prefix = _resolve(output_prefix)
    prefix.parent.mkdir(parents=True, exist_ok=True)
    json_path = prefix.with_suffix(".verified.json")
    json_path.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    out_dir = prefix.parent / f"{prefix.name}_html"
    log = _run([PYTHON, str(BASE / "src" / "visualize" / "render_verified_graph.py"),
                "--input", str(json_path), "--out-dir", str(out_dir)]
               + (["--exclude", ",".join(excluded)] if excluded else []))
    html_path = out_dir / f"{key}_verified_function_graph.html"
    png_en = html_path.with_suffix(".png")                      # 렌더러 규칙: 영문 <stem>.png
    png_ko = html_path.with_name(html_path.stem + "_ko.png")    #             한글 <stem>_ko.png
    wallet = key if key in PD.WALLETS else _L("<지갑 이름 또는 라벨(+ ext_id)>", "<wallet name or label (+ ext_id)>")
    return {"status": "ok", "wallet_key": key, "result_json": str(json_path),
            "algorithm": result.get("algorithm", []),
            "algorithm_gaps": RP.algorithm_gaps(result.get("algorithm", [])),
            "html": str(html_path),
            "png_ko": str(png_ko) if png_ko.exists() and not {"png", "png_ko"} & set(excluded) else None,
            "png_en": str(png_en) if png_en.exists() and not {"png", "png_en"} & set(excluded) else None,
            "excluded": excluded,
            "log_tail": log[-1000:],
            "next_step": {"tell_user": _L("html 경로를 알리세요(분석 끝).",
                                          "Give the html path (analysis complete)."), "ask_user": _PASSWORD_GUIDE,
                          "tool": "run_decrypt",
                          "args": {"wallet": wallet, "llm_json": pkg_abs, "func_id": func}}}


if __name__ == "__main__":
    mcp.run()
