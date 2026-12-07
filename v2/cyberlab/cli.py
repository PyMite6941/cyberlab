"""The `cyberlab` command.

    cyberlab list                   challenges and your progress
    cyberlab start <id>             set up a challenge and show its goal
    cyberlab submit <id> <answer>   check an answer
    cyberlab learn <id>             review the lesson, real-world impact and defenses
    cyberlab learn                  HTML page of everything you've solved
    cyberlab hint <id>              next hint for a challenge
    cyberlab stop                   stop every running target
    cyberlab report [-o FILE]       progress summary to hand in
    cyberlab reset                  stop targets and delete your workspace
"""

from __future__ import annotations

import argparse
import difflib
import shutil
import sys
import textwrap
import webbrowser
from typing import List, Optional

from cyberlab import __version__, learnpage, report, targets
from cyberlab.challenges import REGISTRY, Challenge, ordered
from cyberlab.workspace import Workspace


def _wrap(text: str, indent: str = "  ", rest: Optional[str] = None) -> str:
    """Wrap to 78 columns. `rest` indents the continuation lines (default: `indent`)."""
    return textwrap.fill(text, width=78, initial_indent=indent,
                         subsequent_indent=indent if rest is None else rest)


def _find(challenge_id: str) -> Optional[Challenge]:
    challenge = REGISTRY.get(challenge_id)
    if challenge is None:
        print(f"No challenge called '{challenge_id}'.", file=sys.stderr)
        close = difflib.get_close_matches(challenge_id, REGISTRY, n=3)
        if close:
            print(f"Did you mean: {', '.join(close)}?", file=sys.stderr)
        print("Run 'cyberlab list' to see them all.", file=sys.stderr)
    return challenge


def _print_debrief(ws: Workspace, challenge: Challenge) -> None:
    print(f"\nThe vulnerability\n  {challenge.vulnerability}\n  Read more: {challenge.wiki}")
    print(f"\nWhat you learned\n{_wrap(challenge.learned)}")
    print(f"\nWhy this was possible\n{_wrap(challenge.root_cause)}")
    print(f"\nWhat this exercise shows about apps and systems\n"
          f"{_wrap(challenge.software_lesson)}")
    print(f"\nWhy it matters in practice\n{_wrap(challenge.real_world)}")

    if challenge.research:
        print("\nResearch more")
        for label, url in challenge.research:
            print(f"  - {label}\n    {url}")

    if challenge.ap_unit and challenge.ap_topic:
        skills = ", ".join(challenge.ap_skill) or "Not specified"
        print(f"\nAP Cybersecurity alignment\n"
              f"  {challenge.ap_unit}: {challenge.ap_topic}\n"
              f"  Skills: {skills}")

    snippets = challenge.snippets(ws)
    if snippets:
        print("\nTry these commands")
        print("  Start this challenge first if its target or files are not available.")
        for label, command in snippets:
            print(f"\n  {label}")
            print("\n".join(f"    {line}" for line in command.splitlines()))

    if challenge.defend:
        print("\nHow to defend")
        for advice in challenge.defend:
            print(_wrap(advice, indent="  - ", rest="    "))

    if challenge.after_lesson:
        print("\nAfter the lesson")
        for activity in challenge.after_lesson:
            print(_wrap(activity, indent="  - ", rest="    "))


def cmd_list(ws: Workspace, args: argparse.Namespace) -> int:
    challenges = ordered()
    solved = sum(ws.is_solved(c.id) for c in challenges)
    w = max(len(c.id) for c in challenges)
    print(f"{'':4}{'ID':<{w}} {'TRACK':<9} {'LEVEL':<8} TITLE")
    for c in challenges:
        mark = "x" if ws.is_solved(c.id) else " "
        print(f"[{mark}] {c.id:<{w}} {c.track:<9} {c.difficulty:<8} {c.title}")
    print(f"\n{solved}/{len(challenges)} solved. Start one with: cyberlab start <id>")
    running = [name for name in list(ws.state["targets"]) if targets.running(ws, name)]
    if running:
        print(f"Running targets: {', '.join(running)} (stop them with: cyberlab stop)")
    return 0


def cmd_start(ws: Workspace, args: argparse.Namespace) -> int:
    c = _find(args.id)
    if c is None:
        return 2
    try:
        details = c.setup(ws)
    except RuntimeError as e:
        print(f"Couldn't set up {c.id}: {e}", file=sys.stderr)
        return 1
    print(f"{c.title}  [{c.track}, {c.difficulty}]\n")
    print(_wrap(c.goal))
    if details:
        print("\n" + "\n".join("  " + line for line in details.splitlines()))
    if c.tools:
        print(f"\n  Tools that help: {', '.join(c.tools)}")
    print(f"\n  Submit with:  cyberlab submit {c.id} <answer>")
    print(f"  Stuck?        cyberlab hint {c.id}")
    if ws.is_solved(c.id):
        print("\n  (You've already solved this one.)")
    return 0


def cmd_submit(ws: Workspace, args: argparse.Namespace) -> int:
    c = _find(args.id)
    if c is None:
        return 2
    answer = " ".join(args.answer)
    if c.check(ws, answer):
        ws.mark_solved(c.id)
        solved = sum(ws.is_solved(x.id) for x in REGISTRY.values())
        print(f"Correct! {c.id} solved. ({solved}/{len(REGISTRY)} solved)")
        _print_debrief(ws, c)
        page = learnpage.write(ws)
        print(f"\nAdded to your learning page: {page}  (open it with: cyberlab learn)")
        return 0
    print(f"Not quite. Keep going, or try: cyberlab hint {c.id}")
    return 1


def cmd_learn(ws: Workspace, args: argparse.Namespace) -> int:
    if args.id is None:
        page = learnpage.write(ws)
        print(f"Learning page: {page}")
        if not args.no_open:
            try:
                opened = webbrowser.open(page.as_uri())
            except Exception:  # no browser at all (a bare server, say)
                opened = False
            if not opened:
                print("Open that file in Firefox to read it.")
        return 0
    c = _find(args.id)
    if c is None:
        return 2
    print(f"{c.title}\n{'=' * len(c.title)}")
    _print_debrief(ws, c)
    return 0


def cmd_hint(ws: Workspace, args: argparse.Namespace) -> int:
    c = _find(args.id)
    if c is None:
        return 2
    if not c.hints:
        print("No hints for this one.")
        return 0
    seen = ws.next_hint_index(c.id)
    shown = min(seen + 1, len(c.hints))
    for i, hint in enumerate(c.hints[:shown], 1):
        print(f"Hint {i}/{len(c.hints)}:")
        print(_wrap(hint))
    if shown == len(c.hints) and seen >= len(c.hints):
        print("\nThat's every hint for this challenge.")
    ws.record_hint(c.id, shown)
    return 0


def cmd_stop(ws: Workspace, args: argparse.Namespace) -> int:
    stopped = targets.stop_all(ws)
    print(f"Stopped: {', '.join(stopped)}" if stopped else "Nothing was running.")
    return 0


def cmd_report(ws: Workspace, args: argparse.Namespace) -> int:
    data = report.build(ws, name=args.name)
    text = report.as_json(data) if args.json else report.as_text(data)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as f:
            f.write(text)
        print(f"Saved your report to {args.output}")
    else:
        sys.stdout.write(text)
    if not args.name:
        print(f"(Reported as '{data['student']}'. Use --name \"Your Name\" if that's not you.)",
              file=sys.stderr)
    return 0


def cmd_reset(ws: Workspace, args: argparse.Namespace) -> int:
    if not args.yes:
        reply = input(f"Delete {ws.home} and all your progress? Type 'yes' to confirm: ")
        if reply.strip().lower() != "yes":
            print("Cancelled.")
            return 1
    targets.stop_all(ws)
    shutil.rmtree(ws.home, ignore_errors=True)
    print(f"Deleted {ws.home}. Your next command starts a fresh workspace.")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cyberlab",
        description="Offline cyber range: vulnerable targets on 127.0.0.1, attacked with real tools.",
    )
    parser.add_argument("--version", action="version", version=f"cyberlab {__version__}")
    sub = parser.add_subparsers(dest="command", metavar="<command>")

    sub.add_parser("list", help="challenges and your progress").set_defaults(func=cmd_list)
    p = sub.add_parser("start", help="set up a challenge and show its goal")
    p.add_argument("id")
    p.set_defaults(func=cmd_start)
    p = sub.add_parser("submit", help="check an answer")
    p.add_argument("id")
    p.add_argument("answer", nargs="+")
    p.set_defaults(func=cmd_submit)
    p = sub.add_parser("learn", help="review a challenge's lesson; no id: HTML page of all you've solved")
    p.add_argument("id", nargs="?")
    p.add_argument("--no-open", action="store_true", help="write the page but don't open a browser")
    p.set_defaults(func=cmd_learn)
    p = sub.add_parser("hint", help="next hint for a challenge")
    p.add_argument("id")
    p.set_defaults(func=cmd_hint)
    sub.add_parser("stop", help="stop every running target").set_defaults(func=cmd_stop)
    p = sub.add_parser("report", help="progress summary to hand in")
    p.add_argument("--name", help="your name as it should appear (default: your login name)")
    p.add_argument("-o", "--output", metavar="FILE", help="save the report to FILE instead of printing it")
    p.add_argument("--json", action="store_true", help="machine-readable JSON instead of text")
    p.set_defaults(func=cmd_report)
    p = sub.add_parser("reset", help="stop targets and delete your workspace")
    p.add_argument("--yes", action="store_true", help="don't ask for confirmation")
    p.set_defaults(func=cmd_reset)
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not getattr(args, "func", None):
        parser.print_help()
        return 0
    try:
        return args.func(Workspace(), args)
    except KeyboardInterrupt:
        print()
        return 130
