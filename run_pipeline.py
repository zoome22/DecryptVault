#!/usr/bin/env python3
"""
run_pipeline.py — 명령행 보조 진입점 (재현·배치 실행용)
==========================================================
도구 본체는 MCP 서버(jelly_mcp.py)이고, 이 스크립트는 같은 코어를 명령행에서 부른다.
함수 선택과 코드 작성(LLM)은 여기서 하지 않는다: 선택 응답이 없으면 선택 지시문 파일
out/llm_input/<tag>.selection_prompt.txt 를 써 주고 멈춘다. LLM 의 답 전체를 파일로 저장해
--selection-file 로 주면 그 원문을 원장에 남기고 코드 작성 지시문 out/llm_input/<tag>.code_prompt.txt
를 써 준다. LLM 이 그 지시문으로 짠 복호화기를 --decryptor-file 로 주면 등록(계약·안전 검증)한다.

단계: (1) 서브그래프+LLM패키지 생성 → (2) codify(선택된 흐름 → 코드 작성 지시문 / 복호화기 등록)
      → (3) [선택] 실제 설치 vault 복호화.

서브그래프 생성이 가장 무거운 단계다(지갑당 ~7–25초, 5종 전체 파이프라인 ~85초). 그래서:
  - 기본은 **생성까지 포함**(최종 확정용).
  - `--skip-subgraph` 를 주면 **기존 out/<tag>.llm.json 재사용**(개발 중 빠른 반복용).

실제 복호화는 기본 OFF. `--decrypt` 를 줘야만 돌고, 비밀번호가 있어야 한다.
평문은 출력하지 않는다(성공여부 + 지문 해시만).

예시(도구 — 임의 확장):
  python run_pipeline.py --callgraph path/to/ext.callgraph.json --src path/to/src --tag myext
  python run_pipeline.py --callgraph ext.json --src src --selection-file answer.txt   # LLM 답 기록+코드화

예시(이름붙은 예시 지갑 — 재현):
  python run_pipeline.py                              # 예시 5종 전체, 서브그래프부터 새로 생성
  python run_pipeline.py --skip-subgraph coinbase     # coinbase 예시만, 기존 패키지 재사용
  python run_pipeline.py --skip-subgraph --decrypt --password-file wl.txt metamask
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

BASE = Path(__file__).resolve().parent
OUT = BASE / "out"
LLM_INPUT = OUT / "llm_input"      # codify 입력(*.llm.json)·선택 프롬프트
SUBGRAPH = OUT / "subgraph"        # jelly 정적분석 산출(큰 패키지·서브그래프 HTML)
RESEARCH = BASE / "research"

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

MANIFEST = RESEARCH / "verified_decrypt_flows.json"   # 논문 재현 fixture(연구 폴더)
EXAMPLE_NAMES = ["metamask", "rabby", "coinbase", "phantom", "trust"]


def _example_registry():
    """예시 지갑 레지스트리(research/wallets.py) — 연구/재현 전용. 없으면 예시 모드 불가.
    도구 본체(임의 확장 --callgraph)는 이 레지스트리에 의존하지 않는다."""
    if str(RESEARCH) not in sys.path:
        sys.path.insert(0, str(RESEARCH))
    try:
        import wallets  # research/wallets.py
    except ModuleNotFoundError:
        raise SystemExit(
            "[!] 예시 지갑 모드에는 research/wallets.py 가 필요합니다(연구/재현 전용).\n"
            "    임의 확장을 분석하려면 --callgraph <콜그래프> --src <소스> 를 쓰세요.")
    return wallets


def recorded_llm_selection(wallet: str) -> str:
    """verified_decrypt_flows.json 에 기록된 LLM 선택 func_id. 없으면 빈 문자열.
    도구가 후보를 고르는 기본값(fallback)은 없다 — 선택은 항상 LLM 의 것이다."""
    try:
        flows = json.loads(MANIFEST.read_text(encoding="utf-8")).get("flows", {})
    except (OSError, ValueError):
        return ""
    return str((flows.get(wallet) or {}).get("selected_function") or "")


def _pkg_path(tag: str) -> Path:
    return LLM_INPUT / f"{tag}.llm.json"


def gen_subgraph(mcp, cfg: dict, no_html: bool) -> tuple[bool, str]:
    """MCP extract_subgraph 와 같은 엔진 호출(jelly_mcp.build_package)로 패키지를 만든다."""
    tag = cfg["tag"]
    try:
        log = mcp.build_package(str(BASE / cfg["cg"]), str(BASE / cfg["src"]), str(_pkg_path(tag)),
                                str(SUBGRAPH / f"{tag}.json"), str(SUBGRAPH / f"{tag}.html"),
                                no_html=no_html)
        return True, log[-600:]
    except RuntimeError as e:
        return False, str(e)[-600:]


def _build_jobs(args) -> list[dict]:
    """실행할 작업 목록을 만든다.

    - 도구 모드: --callgraph 를 주면 '임의 확장' 1건을 분석한다(이름붙은 5종에 묶이지 않음).
      func_id 는 LLM/--func-id 로만 온다(임의 입력엔 논문 재현 기록을 쓰지 않는다).
    - 예시/재현 모드: 위치 인자로 이름붙은 예시 지갑(wallets.py)들을 돌린다. 예시에 한해
      --func-id 가 없으면 verified_decrypt_flows.json 의 재현 기록 선택을 쓴다([재현 모드]).
    """
    if args.callgraph:
        tag = args.tag or Path(args.callgraph).stem
        return [{
            "label": args.wallet or tag,
            "cg": args.callgraph,
            "src": args.src or ".",
            "tag": tag,
            "wallet_name": (args.wallet or "").lower(),  # vault 추출용(알려진 리더가 있을 때만)
            "example": False,
        }]
    W = _example_registry()
    names = [w.lower() for w in args.wallets] or list(W.WALLET_ORDER)
    bad = [w for w in names if w not in W.WALLETS]
    if bad:
        raise SystemExit(
            f"[!] 알 수 없는 예시 지갑: {bad}. 예시: {list(W.WALLET_ORDER)}\n"
            f"    임의 확장을 분석하려면 --callgraph <콜그래프> --src <소스> [--tag <이름>] 을 쓰세요.")
    return [{"label": w, "cg": W.callgraph(w), "src": W.src(w),
             "tag": W.tag(w), "wallet_name": w, "example": True} for w in names]


def main() -> int:
    ap = argparse.ArgumentParser(
        description="Jelly 지갑 복호화 분석 파이프라인 — 임의 확장 분석(도구) 또는 예시 지갑 재현.")
    ap.add_argument("wallets", nargs="*",
                    help=f"이름붙은 예시 지갑(기본 전체: {EXAMPLE_NAMES}). 임의 확장은 --callgraph 사용.")
    ap.add_argument("--callgraph", default="",
                    help="임의 확장의 Jelly 콜그래프 JSON 경로(도구 모드). 주면 예시 지갑 대신 이걸 분석.")
    ap.add_argument("--src", default="", help="(--callgraph 와 함께) 확장 소스 디렉터리. 기본 '.'")
    ap.add_argument("--tag", default="", help="(--callgraph 와 함께) 산출물 이름. 기본 콜그래프 파일명.")
    ap.add_argument("--wallet", default="",
                    help="(--callgraph 와 함께, --decrypt 시) 설치 vault 추출용 지갑 이름 "
                         "(설치 vault 리더가 아는 확장). 분석 자체엔 불필요.")
    ap.add_argument("--skip-subgraph", action="store_true",
                    help="서브그래프 생성 생략, 기존 out/<tag>.llm.json 재사용")
    ap.add_argument("--no-html", action="store_true", default=True,
                    help="HTML 그래프 생성 생략(기본 켜짐, 속도)")
    ap.add_argument("--html", dest="no_html", action="store_false",
                    help="HTML 그래프도 생성")
    ap.add_argument("--func-id", default="",
                    help="해석 레이어(LLM)가 선택한 복호화 후보 func_id(단일 대상 실행 시). codify 가 "
                         "이 후보를 코드화한다. 예시 지갑에서 비우면 verified_decrypt_flows.json 의 "
                         "재현 기록 선택을 쓰고, 임의 확장이면 codify 를 건너뛴다(도구는 후보를 "
                         "대신 고르지 않는다).")
    ap.add_argument("--selection-file", default="",
                    help="선택 지시문에 대한 LLM 답 전체를 저장한 파일. 원문을 "
                         "out/log/selection_responses.jsonl 에 남기고 답의 select= 를 func_id 로 쓴다"
                         "(--func-id 를 함께 주면 둘이 같아야 한다).")
    ap.add_argument("--model", default="", help="(--selection-file 과 함께) 답을 낸 모델 이름")
    ap.add_argument("--decryptor-file", default="",
                    help="LLM 이 코드 작성 지시문(code_prompt)으로 짠 복호화기 .py 경로. 주면 codify 가 "
                         "계약·안전 검증 뒤 등록한다.")
    ap.add_argument("--extractor-file", default="",
                    help="(--decrypt 시, 선택) LLM 이 토대(extractorlib)로 짠 추출기 .py 경로. 주면 확장 "
                         "저장소 전체 대신 이 추출기의 출력을 record 로 쓴다.")
    ap.add_argument("--ext-id", default="",
                    help="(--decrypt 시) 임의 확장의 확장 ID(확장 ID 를 아는 5종이 아닐 때).")
    ap.add_argument("--decrypt", action="store_true",
                    help="codify 후 실제 설치 vault 복호화까지 실행(비밀번호 필요)")
    ap.add_argument("--password", default="", help="복호화 비밀번호(단일)")
    ap.add_argument("--password-file", default="", help="후보 비밀번호 파일(한 줄당 하나)")
    ap.add_argument("--reveal", default=str(BASE / "secrets" / "output.txt"),
                    help="(--decrypt 시) 복호화 평문을 저장할 로컬 파일(기본 secrets/output.txt). "
                         "지갑별로 나뉜다(output.txt → output.<지갑>.txt). 출력·로그엔 저장 경로만 남는다.")
    ap.add_argument("--no-reveal", action="store_true",
                    help="(--decrypt 시) 복호화 평문을 파일로 저장하지 않음")
    args = ap.parse_args()

    # LLM 이 짠 복호화기(파일→코드). codify 가 계약·안전 검증 뒤 등록한다.
    decryptor_code = ""
    if args.decryptor_file:
        decryptor_code = Path(args.decryptor_file).read_text(encoding="utf-8")

    OUT.mkdir(parents=True, exist_ok=True)   # fresh clone 엔 out/ 이 없으므로 자동 생성
    LLM_INPUT.mkdir(parents=True, exist_ok=True)
    SUBGRAPH.mkdir(parents=True, exist_ok=True)
    sys.path.insert(0, str(BASE / "src"))
    sys.path.insert(0, str(BASE))
    import jelly_mcp as _mcp  # type: ignore  # MCP 코어(패키지 생성·선택 지시문·codify·run_decrypt)
    import selection_log as _sl  # type: ignore

    jobs = _build_jobs(args)
    single = len(jobs) == 1

    summary = []
    for job in jobs:
        label, tag = job["label"], job["tag"]
        header = f"{label}  ({tag})" + ("" if job["example"] else "  [임의 확장]")
        print(f"\n{'='*64}\n# {header}\n{'='*64}")

        # (1) 서브그래프 생성 (또는 생략)
        if args.skip_subgraph:
            if not _pkg_path(tag).exists():
                print(f"  [1] 생략 but 패키지 없음: {_pkg_path(tag)}  → 건너뜀")
                summary.append((label, "NO_PACKAGE", None))
                continue
            print(f"  [1] 서브그래프 생성 생략 → 기존 패키지 재사용: {_pkg_path(tag).name}")
        else:
            if not (BASE / job["cg"]).exists():
                print(f"  [1] 입력 콜그래프 없음: {job['cg']}")
                if job["example"]:
                    print("      예시 지갑의 jelly/ 입력은 용량 때문에 레포에 없습니다(별도 전달).\n"
                          "      clone 상태에서 바로 돌려보려면 번들 데모를 쓰세요:\n"
                          "        python run_pipeline.py --callgraph examples/demo_wallet/extension.callgraph.json "
                          "--src examples/demo_wallet --tag demo")
                else:
                    print("      --callgraph 경로를 확인하세요(본인 확장의 Jelly 콜그래프 JSON).")
                summary.append((label, "NO_INPUT", None))
                continue
            print("  [1] 서브그래프 생성 중… (jelly_subgraph_v2.py)")
            ok, tail = gen_subgraph(_mcp, job, args.no_html)
            if not ok:
                print(f"  [1] 생성 실패:\n{tail}")
                summary.append((label, "GEN_FAIL", None))
                continue
            print(f"  [1] 생성 완료 → {_pkg_path(tag).name}")

        # (2) MCP codify — LLM 이 고른 함수(func_id)의 흐름 → 코드 작성 지시문 / 복호화기 등록.
        #     func_id 출처: ① --selection-file ② --func-id ③ 예시 지갑이면 재현 기록.
        pkg_str = str(_pkg_path(tag))
        answer = ""
        if args.selection_file and single:
            answer = Path(args.selection_file).read_text(encoding="utf-8")
            picked = _sl.parse(answer)["select"] or ""
            if args.func_id and picked and args.func_id != picked:
                raise SystemExit(f"[!] --func-id={args.func_id} 와 답의 select={picked} 가 다릅니다.")
            sel, src = args.func_id or picked, "--selection-file"
            if not sel:
                raise SystemExit("[!] 답에 select= 줄이 없습니다. --func-id 로 함께 주세요.")
        elif args.func_id and single:
            sel, src = args.func_id, "--func-id"
        elif job["example"]:
            sel, src = recorded_llm_selection(job["wallet_name"]), "[재현 모드] 논문 기록"
            if sel and _sl.latest_response(pkg_str, sel) is None:
                answer = (f"[재현 모드] {MANIFEST.name} 에 기록된 선택. 이 실행의 LLM 응답 원문은 없음.\n"
                          f"select={sel}")
        else:
            sel, src = "", ""
        if not sel:
            # 선택은 LLM 몫: MCP extract_subgraph 와 같은 선택 지시문을 파일로 내 준다.
            got = _mcp.selection_prompt(_pkg_path(tag), json.loads(_pkg_path(tag).read_text(encoding="utf-8")),
                                        "cli.run_pipeline")
            prompt_path = LLM_INPUT / f"{tag}.selection_prompt.txt"
            prompt_path.write_text(got["selection_prompt"], encoding="utf-8")
            print("  [2] codify 건너뜀: LLM 선택 func_id 없음.\n"
                  f"      선택 지시문({got['version']}) → {prompt_path}\n"
                  "      이 지시문을 LLM 에 주고 답 전체를 파일로 저장해 --selection-file 로 넣어 다시 실행하세요"
                  "(MCP 로 쓰면 이 단계가 자동입니다).")
            summary.append((label, "NO_LLM_SELECTION", None))
            continue
        print(f"  [2] codify … (LLM 선택 func_id={sel}, 출처={src})")
        res = _mcp.codify(pkg_str, func_id=sel, selection_response=answer, model=args.model,
                          wallet=job["wallet_name"] or "")
        if res.get("status") == "code_required" and decryptor_code:
            res = _mcp.codify(pkg_str, func_id=sel, decryptor_code=decryptor_code)
        status = res.get("status")
        if status == "code_required":
            code_prompt_path = LLM_INPUT / f"{tag}.code_prompt.txt"
            code_prompt_path.write_text(res["code_prompt"], encoding="utf-8")
            print(f"      코드 작성 지시문 → {code_prompt_path}\n"
                  "      이 지시문을 LLM 에 주고 짠 복호화기를 --decryptor-file 로 넣어 다시 실행하세요.")
            summary.append((label, "CODE_REQUIRED", None))
            continue
        if status != "ok":
            print(f"      status={status}  {res.get('reason') or res.get('generated_issues') or ''}")
            summary.append((label, str(status), None))
            continue
        print(f"      등록 → {res.get('generated_path')}")
        recon_path = LLM_INPUT / f"{tag}.reconstruction_prompt.txt"
        recon_path.write_text(res["reconstruction_prompt"], encoding="utf-8")
        print(f"      재구성 지시문 → {recon_path}")

        # (3) 선택: 실제 복호화. MCP run_decrypt 그대로(codify 가 등록한 복호화기).
        dec = None
        if args.decrypt:
            wname = job["wallet_name"]
            if not wname and not args.ext_id:
                print("  [3] 복호화 생략: 확장 ID 를 아는 지갑(--wallet <지갑>) 또는 --ext-id 가 필요하다.")
            else:
                how_read = f"ext_id={args.ext_id}" if args.ext_id else wname
                print(f"  [3] 실제 vault 복호화 …  (확장={how_read}, 복호화기={res.get('generated_path')})")
                dec = _mcp.run_decrypt(
                    wname or (args.wallet or tag), pkg_str, sel,
                    password=args.password, password_file=args.password_file,
                    reveal_file="" if args.no_reveal else args.reveal,
                    ext_id=args.ext_id, extractor_path=args.extractor_file)
                dec.pop("next_step", None)
                print("      " + json.dumps(dec, ensure_ascii=False))
        summary.append((label, "CODIFIED", (dec or {}).get("success")))

    print(f"\n{'='*64}\n# 요약\n{'='*64}")
    for label, sch, dec in summary:
        tail = "" if dec is None else f"  복호화={'성공' if dec else '실패/미실행'}"
        print(f"  {label:12s} {sch}{tail}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
