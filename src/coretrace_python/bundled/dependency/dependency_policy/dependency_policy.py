"""Requirements the project's policy denies or leaves unpinned."""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from typing import ClassVar

from coretrace_python.analysis import AnyAnalysis
from coretrace_python.dependency import DependencyAnalysis
from coretrace_python.findings import Confidence, Finding, RuleDescription, Severity
from coretrace_python.plugins import ProjectContext, ProjectPlugin

# A URL, and not a path, which a letter may start too: ``C:\vendor``.
_URL = re.compile(r"[A-Za-z][A-Za-z0-9+.-]+:")


class DependencyPolicyPlugin(ProjectPlugin):
    name: ClassVar[str] = "dependency-policy"
    rules: ClassVar[Mapping[str, RuleDescription]] = {
        "denied-dependency": RuleDescription(
            "Denied dependency",
            "A requirement on a package the policy denies.",
        ),
        "unpinned-dependency": RuleDescription(
            "Unpinned dependency",
            "A requirement without an exact pin, when the policy requires pins.",
        ),
    }
    requires: ClassVar[frozenset[AnyAnalysis]] = frozenset({DependencyAnalysis})

    def analyze_project(self, ctx: ProjectContext) -> Sequence[Finding]:
        findings: list[Finding] = []
        for requirement in ctx.dependencies.requirements:
            metadata = {"package": requirement.name, "specifier": requirement.specifier}
            if ctx.policy.denies(requirement.name):
                findings.append(
                    Finding(
                        "denied-dependency",
                        f"{requirement.name} is denied by the dependency policy",
                        Severity.HIGH,
                        Confidence.HIGH,
                        requirement.span,
                        None,
                        metadata,
                    )
                )
            elif ctx.policy.require_pinned and requirement.pinned is None:
                findings.append(
                    Finding(
                        "unpinned-dependency",
                        f"{requirement.name}{requirement.specifier} is not pinned to one version",
                        Severity.LOW,
                        Confidence.HIGH,
                        requirement.span,
                        None,
                        metadata,
                    )
                )
        if ctx.policy.require_pinned:
            # The URL is left out: it may hold a password, and what it leads to may change.
            message = "a package installed from a URL that does not name it is not pinned to one version"
            findings.extend(
                Finding("unpinned-dependency", message, Severity.LOW, Confidence.HIGH, package.span)
                for package in ctx.dependencies.unnamed
                if _URL.match(package.location)
            )
        return findings
