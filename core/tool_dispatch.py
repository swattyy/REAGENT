"""Single tool-dispatch surface shared by the coordinator and MCP server.

This is the one place that knows how a playbook-style tool name maps to an
actual `safe_exec` call. Both `agents.coordinator.Coordinator` and
`mcp_server.server`'s MCP tool wrappers call into this module, so the audit
story is: **one dispatcher, one guardrails boundary, one audit log**.

Before this layer existed, the coordinator and the MCP server each built
their own Volatility argv (coordinator used `-q` + text, MCP used `-r csv`),
which meant the TSV extractors in the coordinator only worked on the
coordinator's own invocation path. Collapsing dispatch here makes the flags
identical regardless of who calls them.
"""
from __future__ import annotations

import re

from mcp_server.guardrails import safe_exec

# Matching lines returned by the tier-3 string search.
_STRING_SEARCH_MAX = 100


def build_volatility_args(
    plugin: str,
    pid: int | str | None,
    output_format: str,
    memory_dump: str,
) -> list[str]:
    """Build a Volatility 3 argv list.

    Defaults to text output (the coordinator extractors parse TSV by
    splitting on `\t`, not commas) and always passes ``-q`` to suppress
    the progress banner. Token-cost trade-off: csv is ~50% smaller than
    json, but the coordinator's psscan/netscan/malfind extractors rely on
    tab separators, so switching the default to csv silently breaks
    finding extraction. Callers that specifically want csv or json may
    pass it explicitly.
    """
    args = ["-q", "-f", memory_dump]
    if output_format in ("json", "csv"):
        args += ["-r", output_format]
    args.append(plugin)
    if pid is not None and pid != "":
        args += ["--pid", str(pid)]
    return args


async def run_tool(
    tool_name: str,
    evidence_path: str,
    args: dict,
    *,
    hash_path: str | None = None,
) -> dict:
    """Execute a forensic tool via the guardrails layer.

    Maps playbook tool names to actual safe_exec calls.

    Args:
        evidence_path: Path passed to the tool binary. For E01 disk images,
            this is typically the ewfmount-exposed raw view (since TSK on
            Ubuntu isn't built with libewf support).
        hash_path: Path to hash for integrity/audit. Defaults to
            evidence_path. For E01 images, the caller should pass the
            original .E01 file here so we hash the real evidence, not the
            16GB FUSE view of it.
    """
    hash_target = hash_path or evidence_path

    if tool_name == "volatility_run":
        fmt = args.get("output_format", "text")
        exec_args = build_volatility_args(
            plugin=args["plugin"],
            pid=args.get("pid"),
            output_format=fmt,
            memory_dump=evidence_path,
        )
        return await safe_exec("vol", exec_args, timeout=600, evidence_files=[hash_target])

    elif tool_name == "disk_partitions":
        return await safe_exec("mmls", [evidence_path], evidence_files=[hash_target])

    elif tool_name == "disk_filesystem_info":
        offset = str(args.get("offset", 0))
        return await safe_exec("fsstat", ["-o", offset, evidence_path], evidence_files=[hash_target])

    elif tool_name == "disk_list_files":
        offset = str(args.get("offset", 0))
        exec_args = ["-o", offset]
        if args.get("recursive"):
            exec_args.append("-r")
        if args.get("deleted_only"):
            exec_args.append("-d")
        exec_args.append(evidence_path)
        return await safe_exec("fls", exec_args, evidence_files=[hash_target])

    elif tool_name == "disk_create_bodyfile":
        offset = str(args.get("offset", 0))
        mount = args.get("mount_point", "/")
        return await safe_exec(
            "fls",
            ["-o", offset, "-r", "-m", mount, evidence_path],
            evidence_files=[hash_target],
            timeout=600,
        )

    elif tool_name == "network_pcap_info":
        return await safe_exec("capinfos", [evidence_path], evidence_files=[hash_target])

    elif tool_name == "network_analyze_pcap":
        exec_args = ["-r", evidence_path]
        if args.get("json_output"):
            exec_args.append("LogAscii::use_json=T")
        return await safe_exec("zeek", exec_args, evidence_files=[hash_target], timeout=600)

    elif tool_name == "network_tshark_filter":
        exec_args = ["-r", evidence_path, "-2", "-R", args["display_filter"], "-c", "1000"]
        if "fields" in args:
            exec_args += ["-T", "fields"]
            for f in args["fields"].split(","):
                exec_args += ["-e", f.strip()]
        return await safe_exec("tshark", exec_args, evidence_files=[hash_target])

    elif tool_name == "network_dns_queries":
        exec_args = [
            "-r", evidence_path, "-2", "-R", "dns.flags.response == 0",
            "-T", "fields", "-e", "ip.src", "-e", "dns.qry.name", "-e", "dns.qry.type",
            "-E", "header=y", "-E", "separator=\t", "-c", str(args.get("max_results", 2000)),
        ]
        return await safe_exec("tshark", exec_args, evidence_files=[hash_target])

    elif tool_name == "network_http_hosts":
        exec_args = [
            "-r", evidence_path, "-2", "-R", "http.request",
            "-T", "fields", "-e", "ip.src", "-e", "ip.dst",
            "-e", "http.request.method", "-e", "http.host",
            "-e", "http.request.uri", "-e", "http.user_agent",
            "-E", "header=y", "-E", "separator=\t", "-c", str(args.get("max_results", 2000)),
        ]
        return await safe_exec("tshark", exec_args, evidence_files=[hash_target])

    elif tool_name == "network_connections_summary":
        exec_args = ["-r", evidence_path, "-q", "-z", "conv,ip"]
        return await safe_exec("tshark", exec_args, evidence_files=[hash_target], timeout=300)

    elif tool_name == "timeline_info":
        return await safe_exec("pinfo.py", [evidence_path], evidence_files=[hash_target])

    elif tool_name == "timeline_filter":
        exec_args = ["-o", args.get("output_format", "json_line")]
        exec_args.append(evidence_path)
        if args.get("date_filter"):
            exec_args.append(args["date_filter"])
        return await safe_exec("psort.py", exec_args, evidence_files=[hash_target], timeout=600)

    elif tool_name == "search_evidence_strings":
        # Tier 3 fallback — search the raw evidence for a pattern
        return await _search_strings(evidence_path, hash_target, args)

    elif tool_name == "log_evtx_parse":
        # EvtxECmd writes CSV to an output dir. We give it a session-like
        # output dir under reports/ and rely on the caller to read the CSV.
        out_dir = args.get("output_dir", "./reports/evtx")
        exec_args = ["-f", evidence_path, "--csv", out_dir]
        return await safe_exec("EvtxECmd", exec_args, timeout=600, evidence_files=[hash_target])

    elif tool_name == "registry_rip":
        # rip.pl -r <hive> -f <profile>
        profile = args.get("profile", "system")
        exec_args = ["-r", evidence_path, "-f", profile]
        return await safe_exec("rip.pl", exec_args, timeout=300, evidence_files=[hash_target])

    else:
        raise ValueError(f"Unknown tool: {tool_name}")


async def _search_strings(evidence_path: str, hash_target: str, args: dict) -> dict:
    """Search raw evidence for a pattern (self-correction tier 3).

    Uses ``grep -a`` when the pattern passes the argument checks. Patterns
    with regex alternation (``a|b``) trip the shell-metacharacter check, so
    for those we run ``strings`` through safe_exec and filter in Python; the
    pattern itself never reaches a command line. An invalid evidence path
    still raises, because the strings call validates the same path.
    """
    pattern = args.get("pattern", "")
    regex = bool(args.get("regex"))
    grep_args = ["-a", "-i", "-P" if regex else "-F",
                 "-m", str(_STRING_SEARCH_MAX), pattern, evidence_path]
    try:
        return await safe_exec("grep", grep_args, timeout=300, evidence_files=[hash_target])
    except ValueError:
        pass

    result = await safe_exec(
        "strings", ["-a", "-n", "6", evidence_path],
        timeout=600, evidence_files=[hash_target],
    )
    if regex:
        matches = re.compile(pattern, re.IGNORECASE).search
    else:
        needle = pattern.lower()

        def matches(line: str) -> bool:
            return needle in line.lower()

    hits = [line for line in result["stdout"].splitlines() if matches(line)]
    result["stdout"] = "\n".join(hits[:_STRING_SEARCH_MAX])
    return result
