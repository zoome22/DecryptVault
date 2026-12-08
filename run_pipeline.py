#!/usr/bin/env python3
"""MCP 서버(jelly_mcp.py)와 같은 코어를 명령행에서 단계별로 돌린다.

LLM 은 부르지 않는다. 각 단계에서 LLM 에 줄 지시문을 out/llm_input/ 에 쓰고 멈추며, 그 답을
다음 실행에 옵션으로 넘기면 이어 간다.

  1) python run_pipeline.py --callgraph CG --src SRC --tag NAME                  → 선택 지시문
  2) ... --skip-subgraph --selection-file answer.txt                             → 코드 작성 지시문
  3) ... --skip-subgraph --selection-file answer.txt --decryptor-file dec.py     → 재구성 지시문
  4) 3 에 --flow-file flow.json                                                  → 결과 HTML
  5) 3 에 --wallet W --decrypt --password-file secrets/pw.txt                    → 설치 vault 복호화
"""
from __future__ import annotations

import argparse
import contextlib
import json
import sys
from pathlib import Path

BASE = Path(__file__).resolve().parent
LLM_INPUT = BASE / "out" / "llm_input"
SUBGRAPH = BASE / "out" / "subgraph"
FLOW_DIR = BASE / "out" / "llm_output" / "decrypt_flow"

with contextlib.suppress(Exception):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")


class Stop(Exception):
    """이 실행에서 더 진행하지 않는다. 메시지는 요약 상태."""


def _parse_args(argv=None) -> argparse.Namespace:
    ap = argparse.ArgumentParser(description="브라우저 확장 지갑 vault 복호화 분석 (MCP 없이 단계별 실행)")
    ap.add_argument("--callgraph", required=True, help="Jelly 콜그래프 JSON")
    ap.add_argument("--src", default=".", help="콜그래프를 만든 확장 소스 디렉터리 (기본 .)")
    ap.add_argument("--tag", default="", help="산출물 이름 (기본 콜그래프 파일명)")
    ap.add_argument("--skip-subgraph", action="store_true", help="이미 만든 out/llm_input/<tag>.llm.json 재사용")
    ap.add_argument("--html", action="store_true", help="서브그래프 HTML 도 만든다")
    ap.add_argument("--selection-file", default="", help="선택 지시문에 대한 LLM 답 전체 (select=N 포함)")
    ap.add_argument("--func-id", default="", help="선택한 함수 id (--selection-file 의 select= 와 같아야 함)")
    ap.add_argument("--model", default="", help="답을 낸 모델 이름 (기록용)")
    ap.add_argument("--decryptor-file", default="", help="코드 작성 지시문으로 LLM 이 짠 복호화기 .py")
    ap.add_argument("--flow-file", default="", help="재구성 지시문으로 LLM 이 채운 결과 JSON → HTML")
    ap.add_argument("--decrypt", action="store_true", help="등록된 복호화기로 설치 vault 를 복호화")
    ap.add_argument("--wallet", default="", help="(--decrypt) 지갑 이름: metamask, rabby, coinbase, phantom, trust")
    ap.add_argument("--ext-id", default="", help="(--decrypt) 그 밖의 확장이면 확장 ID")
    ap.add_argument("--extractor-file", default="", help="(--decrypt, 선택) LLM 이 짠 레코드 추출기 .py")
    ap.add_argument("--password-file", default="", help="(--decrypt) 비밀번호 후보 파일, 한 줄에 하나")
    ap.add_argument("--password", default="", help="(--decrypt) 비밀번호 하나")
    ap.add_argument("--reveal", default=str(BASE / "secrets" / "output.txt"),
                    help="(--decrypt) 평문 저장 파일. 지갑별로 output.<지갑>.txt 로 나뉜다")
    ap.add_argument("--no-reveal", action="store_true", help="(--decrypt) 평문을 저장하지 않는다")
    return ap.parse_args(argv)


def _prepare_package(mcp, args, pkg: Path) -> None:
    if args.skip_subgraph:
        if not pkg.exists():
            print(f"[1] 패키지 없음: {pkg}  (--skip-subgraph 를 빼고 다시 실행하세요)")
            raise Stop("NO_PACKAGE")
        print(f"[1] 기존 패키지 사용: {pkg.name}")
        return
    cg, src = Path(args.callgraph).resolve(), Path(args.src).resolve()
    if not cg.is_file():
        print(f"[1] 콜그래프 없음: {cg}")
        raise Stop("NO_INPUT")
    print("[1] 서브그래프 생성 중…")
    try:
        mcp.build_package(str(cg), str(src), str(pkg), str(SUBGRAPH / f"{args.tag}.json"),
                          str(SUBGRAPH / f"{args.tag}.html"), no_html=not args.html)
    except RuntimeError as e:
        print(f"[1] 생성 실패:\n{str(e)[-600:]}")
        raise Stop("GEN_FAIL") from e
    print(f"[1] 패키지 → {pkg}")


def _selection(sl, args) -> tuple[str, str]:
    """(func_id, 답 원문)."""
    if not args.selection_file:
        return args.func_id, ""
    answer = Path(args.selection_file).read_text(encoding="utf-8")
    picked = sl.parse(answer)["select"] or ""
    if args.func_id and picked and args.func_id != picked:
        raise SystemExit(f"[!] --func-id={args.func_id} 와 답의 select={picked} 가 다릅니다.")
    if not (args.func_id or picked):
        raise SystemExit("[!] 답에 select= 줄이 없습니다. --func-id 로 함께 주세요.")
    return args.func_id or picked, answer


def _write(name: str, text: str) -> Path:
    path = LLM_INPUT / name
    path.write_text(text, encoding="utf-8")
    return path


def _ask_selection(mcp, pkg: Path, tag: str) -> None:
    got = mcp.selection_prompt(pkg, json.loads(pkg.read_text(encoding="utf-8")), "cli.run_pipeline")
    path = _write(f"{tag}.selection_prompt.txt", got["selection_prompt"])
    print(f"[2] 선택 지시문({got['version']}) → {path}\n"
          "    LLM 의 답 전체를 파일로 저장해 --skip-subgraph --selection-file 로 다시 실행하세요.")
    raise Stop("NEED_SELECTION")


def _codify(mcp, args, pkg: str, func: str, answer: str, decryptor_code: str) -> dict:
    print(f"[2] codify (func {func})")
    res = mcp.codify(pkg, func_id=func, selection_response=answer, model=args.model,
                     wallet=args.wallet or args.ext_id)
    if res.get("status") == "code_required" and decryptor_code:
        res = mcp.codify(pkg, func_id=func, decryptor_code=decryptor_code)
    status = res.get("status")
    if status == "code_required":
        path = _write(f"{args.tag}.code_prompt.txt", res["code_prompt"])
        print(f"    코드 작성 지시문 → {path}\n"
              "    LLM 이 짠 복호화기를 --decryptor-file 로 넣어 다시 실행하세요.")
        raise Stop("NEED_DECRYPTOR")
    if status != "ok":
        print(f"    status={status}  {res.get('reason') or res.get('why') or res.get('generated_issues') or ''}")
        raise Stop(str(status))
    print(f"    복호화기 등록 → {res.get('generated_path')}")
    path = _write(f"{args.tag}.reconstruction_prompt.txt", res["reconstruction_prompt"])
    print(f"    재구성 지시문 → {path}")
    return res


def _export(mcp, args) -> None:
    if not args.flow_file:
        print("    LLM 이 채운 결과 JSON 을 --flow-file 로 넣으면 결과 HTML 을 만듭니다.")
        return
    print("[3] 결과 HTML 생성 중…")
    try:
        res = mcp.export_verified_flow(Path(args.flow_file).read_text(encoding="utf-8"),
                                       output_prefix=str(FLOW_DIR / args.tag))
    except (ValueError, RuntimeError, OSError) as e:
        print(f"    실패: {e}")
        raise Stop("EXPORT_FAIL") from e
    print(f"    HTML → {res['html']}")


def _decrypt(mcp, args, pkg: str, func: str) -> bool | None:
    if not args.decrypt:
        return None
    if not (args.wallet or args.ext_id):
        print("[4] 복호화 생략: --wallet 또는 --ext-id 가 필요합니다.")
        return None
    print(f"[4] 설치 vault 복호화 ({args.ext_id or args.wallet})")
    dec = mcp.run_decrypt(args.wallet or args.tag, pkg, func,
                          password=args.password, password_file=args.password_file,
                          reveal_file="" if args.no_reveal else args.reveal,
                          ext_id=args.ext_id,
                          extractor_path=str(Path(args.extractor_file).resolve()) if args.extractor_file else "")
    dec.pop("next_step", None)
    print("    " + json.dumps(dec, ensure_ascii=False))
    return bool(dec.get("success"))


def run(args) -> str:
    import jelly_mcp as mcp
    import selection_log as sl

    decryptor_code = Path(args.decryptor_file).read_text(encoding="utf-8") if args.decryptor_file else ""
    LLM_INPUT.mkdir(parents=True, exist_ok=True)
    SUBGRAPH.mkdir(parents=True, exist_ok=True)
    pkg = LLM_INPUT / f"{args.tag}.llm.json"

    _prepare_package(mcp, args, pkg)
    func, answer = _selection(sl, args)
    recorded = sl.latest_response(str(pkg), func) if func and answer else None
    if recorded and recorded.get("response") == answer:
        answer = ""  # 같은 답을 다시 넘긴 재실행이면 원장에 또 남기지 않는다
    if not func:
        _ask_selection(mcp, pkg, args.tag)
    _codify(mcp, args, str(pkg), func, answer, decryptor_code)
    _export(mcp, args)
    ok = _decrypt(mcp, args, str(pkg), func)
    return "DONE" if ok is None else ("DECRYPTED" if ok else "DECRYPT_FAILED")


def main(argv=None) -> int:
    args = _parse_args(argv)
    args.tag = args.tag or Path(args.callgraph).name.split(".")[0]
    try:
        status = run(args)
    except Stop as s:
        status = str(s)
    print(f"\n[{args.tag}] {status}")
    return 0 if status in {"DONE", "DECRYPTED"} or status.startswith("NEED_") else 1


if __name__ == "__main__":
    raise SystemExit(main())
