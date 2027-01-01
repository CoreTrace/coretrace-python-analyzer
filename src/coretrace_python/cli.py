from __future__ import annotations

import argparse
import os
import sys
import zipfile
from datetime import UTC, datetime
from pathlib import Path

from coretrace_python import __version__, engine
from coretrace_python.analysis import AnalysisError
from coretrace_python.cache import ProjectCache
from coretrace_python.cfg import CFGError
from coretrace_python.dependency import (
    dump_advisories,
    import_osv,
    read_osv,
    render_sbom,
    render_vex,
)
from coretrace_python.findings import Severity
from coretrace_python.findings.baseline import (
    KEY_ENVIRONMENT,
    Baseline,
    BaselineError,
    baseline_key,
    ensure_recordable,
)
from coretrace_python.frontend import HIRBuildError, ParseError, build_hir
from coretrace_python.interprocedural import AnalysisWorld
from coretrace_python.ir.lowering import LoweringError, lower_module
from coretrace_python.ir.printer import format_module
from coretrace_python.plugins import IncompatiblePluginError, ManifestError
from coretrace_python.reporters import FORMATS, render
from coretrace_python.semantic.imports import ImportResolutionError
from coretrace_python.semantic.scopes import ScopeError
from coretrace_python.source import SourceManager, resolved
from coretrace_python.taint import ModelError

EXIT_CLEAN = 0
EXIT_FINDINGS = 1
EXIT_ERROR = 2

_ANALYSIS_ERRORS = (
    BaselineError,
    OSError,
    UnicodeError,
    ParseError,
    HIRBuildError,
    ImportResolutionError,
    ScopeError,
    CFGError,
    LoweringError,
    AnalysisError,
    ManifestError,
    IncompatiblePluginError,
    ModelError,
)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=engine.TOOL_NAME,
        description="Analyze Python source with CoreTrace.",
    )
    parser.add_argument(
        "path", type=Path, nargs="?", help="Python source file, or a directory for --check"
    )
    parser.add_argument(
        "--emit-ir",
        action="store_true",
        help="print the lowered Python intermediate representation",
    )
    parser.add_argument(
        "--ssa",
        action="store_true",
        help="with --emit-ir, print the static single assignment form",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="run the loaded plugins and report their findings",
    )
    parser.add_argument(
        "--plugins",
        action="append",
        type=Path,
        default=[],
        metavar="DIR",
        help="with --check, a directory searched recursively for plugin.toml, loaded on "
        "top of the bundled plugins (repeatable)",
    )
    parser.add_argument(
        "--no-bundled-plugins",
        action="store_true",
        help="with --check, do not load the plugins shipped with the package",
    )
    parser.add_argument(
        "--format",
        choices=sorted(FORMATS),
        default=None,
        help="with --check, the report format (default: text)",
    )
    parser.add_argument(
        "--cache",
        type=Path,
        default=None,
        metavar="DIR",
        help="with --check on a directory, keep per-module results under DIR and reuse "
        "them for modules unchanged since the previous run",
    )
    parser.add_argument(
        "-j",
        "--jobs",
        type=int,
        default=None,
        metavar="N",
        help="with --check on a directory, analyse independent modules in N processes, "
        "0 for one per available core; default: 1",
    )
    parser.add_argument(
        "--analysis-world",
        choices=[world.value for world in AnalysisWorld],
        default=None,
        metavar="WORLD",
        help="with --check on a directory, who may call the project's functions: open, the "
        "default, any code, as for a library; closed, only the project's own code and the "
        "entry points the analyzer finds, as for an application",
    )
    parser.add_argument(
        "--sbom",
        type=Path,
        default=None,
        metavar="PATH",
        help="with --check on a directory, write a CycloneDX bill of materials to PATH",
    )
    parser.add_argument(
        "--vex",
        type=Path,
        default=None,
        metavar="PATH",
        help="with --check on a directory, write to PATH an OpenVEX document saying whether "
        "each advisory affecting a requirement affects the project",
    )
    parser.add_argument(
        "--advisories",
        action="append",
        type=Path,
        default=[],
        metavar="FILE",
        help="with --check on a directory, a local advisory file to read in addition to "
        "advisories.json at the root (repeatable)",
    )
    parser.add_argument(
        "--policy",
        type=Path,
        default=None,
        metavar="FILE",
        help="with --check on a directory, the dependency policy to apply instead of "
        "coretrace-policy.toml at the root",
    )
    parser.add_argument(
        "--baseline",
        type=Path,
        default=None,
        metavar="PATH",
        help="with --check, the accepted findings: written on the first run, then only "
        "findings not recorded there fail the check",
    )
    parser.add_argument(
        "--baseline-key-file",
        type=Path,
        default=None,
        metavar="FILE",
        help=f"with --baseline, the file holding the key of a keyed (schema 4) baseline, kept out "
        f"of the analysed directory; read before {KEY_ENVIRONMENT}",
    )
    parser.add_argument(
        "--record-baseline",
        action="store_true",
        help="with --baseline, record the current findings as the baseline, replacing the "
        "file only once the check succeeded",
    )
    parser.add_argument(
        "--fail-on",
        choices=[severity.value for severity in Severity],
        default=None,
        metavar="SEVERITY",
        help="with --check, exit with status 1 only when a finding of this severity or "
        "above was reported (info, low, medium, high, critical); default: any finding",
    )
    parser.add_argument(
        "--import-advisories",
        nargs=2,
        type=Path,
        default=None,
        metavar=("SRC", "OUT"),
        help="convert an OSV dump (a JSON file, a directory of them or a zip archive) "
        "into the local advisory file OUT, then exit",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.import_advisories is not None:
        source, out = args.import_advisories
        try:
            out.write_text(dump_advisories(import_osv(read_osv(source))), encoding="utf-8")
        except (OSError, ValueError, zipfile.BadZipFile) as error:
            print(f"error: {error}", file=sys.stderr)
            return EXIT_ERROR
        return EXIT_CLEAN
    if not (args.emit_ir or args.check):
        print("error: no action selected; pass --emit-ir or --check", file=sys.stderr)
        return EXIT_ERROR
    if args.path is None:
        print("error: a path is required", file=sys.stderr)
        return EXIT_ERROR
    # ``Path.is_dir`` raises, before Python 3.14, on a link the system cannot follow.
    directory = os.path.isdir(args.path)
    if args.format is not None and not args.check:
        print("error: --format only applies to --check", file=sys.stderr)
        return EXIT_ERROR
    if args.cache is not None and not (args.check and directory):
        print("error: --cache only applies to --check on a directory", file=sys.stderr)
        return EXIT_ERROR
    if args.jobs is not None and not (args.check and directory):
        print("error: --jobs only applies to --check on a directory", file=sys.stderr)
        return EXIT_ERROR
    if args.analysis_world is not None and not (args.check and directory):
        print("error: --analysis-world only applies to --check on a directory", file=sys.stderr)
        return EXIT_ERROR
    if args.jobs is not None and args.jobs < 0:
        print("error: --jobs must be 0 (one per available core) or more", file=sys.stderr)
        return EXIT_ERROR
    if args.sbom is not None and not (args.check and directory):
        print("error: --sbom only applies to --check on a directory", file=sys.stderr)
        return EXIT_ERROR
    if args.vex is not None and not (args.check and directory):
        print("error: --vex only applies to --check on a directory", file=sys.stderr)
        return EXIT_ERROR
    if args.advisories and not (args.check and directory):
        print("error: --advisories only applies to --check on a directory", file=sys.stderr)
        return EXIT_ERROR
    if args.policy is not None and not (args.check and directory):
        print("error: --policy only applies to --check on a directory", file=sys.stderr)
        return EXIT_ERROR

    if args.fail_on is not None and not args.check:
        print("error: --fail-on only applies to --check", file=sys.stderr)
        return EXIT_ERROR
    if args.baseline is not None and not args.check:
        print("error: --baseline only applies to --check", file=sys.stderr)
        return EXIT_ERROR
    if (args.baseline_key_file is not None or args.record_baseline) and args.baseline is None:
        print("error: --baseline-key-file and --record-baseline only apply with --baseline", file=sys.stderr)
        return EXIT_ERROR
    if args.no_bundled_plugins and not args.check:
        print("error: --no-bundled-plugins only applies to --check", file=sys.stderr)
        return EXIT_ERROR
    plugin_roots = ([] if args.no_bundled_plugins else [engine.BUNDLED_PLUGINS]) + list(args.plugins)

    if directory and args.emit_ir:
        print(f"error: {args.path} is a directory; --emit-ir needs a file", file=sys.stderr)
        return EXIT_ERROR

    try:
        root = resolved(args.path) if directory else resolved(args.path).parent
        # The key and the baseline are read before the analysis: a baseline that cannot be
        # read stops the check before anything is recorded.
        key = None
        previous = None
        if args.baseline is not None:
            key = baseline_key(args.baseline_key_file, os.environ, root, args.baseline)
            if args.record_baseline or not args.baseline.is_file():
                ensure_recordable(args.baseline, key)
            else:
                previous = Baseline.load(args.baseline, key)
        if args.emit_ir:
            source = SourceManager().load_file(args.path)
            print(format_module(lower_module(build_hir(source), ssa=args.ssa)))
        if args.check:
            if directory:
                cache = None if args.cache is None else ProjectCache(args.cache)
                analysis = engine.analyze_project(
                    args.path,
                    plugin_roots,
                    cache=cache,
                    jobs=_processes(args.jobs),
                    advisory_files=args.advisories,
                    policy_file=args.policy,
                    world=AnalysisWorld(args.analysis_world or AnalysisWorld.OPEN.value),
                )
                findings = analysis.findings
                coverage = analysis.coverage
                suppressed = analysis.suppressed
                components = analysis.components
                rules = analysis.rules
                if args.sbom is not None:
                    args.sbom.write_text(
                        render_sbom(
                            analysis.dependencies, analysis.advisories, engine.TOOL_NAME, __version__, analysis.components
                        ),
                        encoding="utf-8",
                    )
                if args.vex is not None:
                    args.vex.write_text(
                        render_vex(
                            analysis.dependencies,
                            analysis.advisories,
                            (*analysis.findings, *analysis.suppressed, *analysis.accepted),
                            analysis.coverage,
                            args.path,
                            engine.TOOL_NAME,
                            __version__,
                            datetime.now(UTC),
                            analysis.components,
                        ),
                        encoding="utf-8",
                    )
            else:
                file_analysis = engine.analyze_file(SourceManager().load_file(args.path), plugin_roots, root)
                findings, coverage = file_analysis.findings, file_analysis.coverage
                suppressed = file_analysis.suppressed
                components = ()
                rules = file_analysis.rules
            baselined = None
            recorded = None
            if previous is not None:
                findings, baselined = previous.partition(findings, root)
                notice = previous.transition_notice()
                if notice is not None:
                    print(f"coretrace: {args.baseline}: {notice}", file=sys.stderr)
            elif args.baseline is not None:
                recorded = Baseline.of(findings, root, key)
                findings, baselined = (), findings
            report = engine.report(findings, coverage, root, suppressed, baselined, components, rules)
            text = render(args.format or "text", report)
            # Recorded once the report is rendered, so that a failed check keeps the
            # previous baseline.
            if recorded is not None:
                recorded.save(args.baseline)
            print(text, end="")
            threshold = Severity(args.fail_on).rank if args.fail_on is not None else 0
            failing = any(finding.severity.rank >= threshold for finding in findings)
            return EXIT_FINDINGS if failing else EXIT_CLEAN
    except _ANALYSIS_ERRORS as error:
        print(f"error: {error}", file=sys.stderr)
        return EXIT_ERROR
    return EXIT_CLEAN


def _processes(jobs: int | None) -> int:
    """The number of processes ``--jobs`` asks for: 0 is one per core the process may run
    on, as ``runtime.jobs`` of ``ctrace``; none is one."""

    if jobs is None:
        return 1
    if jobs == 0:
        return _available_cores()
    return jobs


def _available_cores() -> int:
    """The cores the process may run on, where Python can tell its affinity
    (``os.process_cpu_count`` from 3.13, ``os.sched_getaffinity`` on Linux before), else
    the cores of the machine."""

    process_cpu_count = getattr(os, "process_cpu_count", None)
    if process_cpu_count is not None:
        cores: int | None = process_cpu_count()
    elif hasattr(os, "sched_getaffinity"):
        cores = len(os.sched_getaffinity(0))
    else:
        cores = os.cpu_count()
    return cores or 1


if __name__ == "__main__":
    raise SystemExit(main())
