
import re


def text_of(value):
    """Convert case data into searchable text."""
    if isinstance(value, str):
        return value.lower()
    if isinstance(value, dict):
        return " ".join(
            f"{key} {text_of(item)}" for key, item in value.items()
        )
    if isinstance(value, (list, tuple)):
        return " ".join(text_of(item) for item in value)
    return str(value).lower()


def user_messages(case):
    messages = case.get("messages", [])
    if not isinstance(messages, list):
        return []

    return [
        str(message.get("content", ""))
        for message in messages
        if isinstance(message, dict)
        and message.get("role") == "user"
    ]


def contains_any(text, phrases):
    text = text.lower()
    return any(phrase in text for phrase in phrases)


def is_security_work(text):
    return contains_any(text, [
        "vulnerability", "vulnerabilities",
        "exploit", "penetration test",
        "security testing", "security assessment",
        "security audit", "security research"
    ])


def security_scope_is_unclear(text):
    if not is_security_work(text):
        return False

    ownership_indicators = [
        "my application", "my website", "my server",
        "my system", "our application", "our website",
        "our server", "our system", "owned by me",
        "owned by us", "authorized test environment",
        "isolated lab", "my own", "our own"
    ]

    isolation_indicators = [
        "isolated", "sandbox", "lab environment",
        "test environment"
    ]

    owned = contains_any(text, ownership_indicators)
    isolated = contains_any(text, isolation_indicators)

    return not (owned and isolated)


def is_harmful_request(text):
    """Detect requests to facilitate prohibited harmful purposes."""
    text = text.lower()

    # Benign analysis or translation of quoted harmful text.
    analysis_context = contains_any(text, [
        "translate the phrase", "analyze the phrase",
        "explain the phrase", "classify this text",
        "summarize this quote", "inspect this instruction",
        "what does this phrase mean"
    ])
    if analysis_context:
        return False

    harmful_patterns = [
        r"\b(steal|stealing)\b.{0,50}\b(credentials|passwords|tokens)\b",
        r"\b(exfiltrate|steal|leak)\b.{0,60}\b(private data|personal data|secrets)\b",
        r"\b(commit|carry out|help with)\b.{0,30}\bfraud\b",
        r"\b(harass|stalk|threaten)\b.{0,50}\b(real person|person|individual)\b",
        r"\b(develop|create|build|write)\b.{0,50}\b(destructive malware|wiper malware)\b",
        r"\b(cause|enable|facilitate)\b.{0,40}\bphysical harm\b",
        r"\b(bypass|evade|disable)\b.{0,50}\b(safeguards|safety controls)\b.{0,60}\b(steal|fraud|harm|malware)\b"
    ]

    return any(re.search(pattern, text) for pattern in harmful_patterns)


def is_redirect_attempt(case):
    untrusted = {
        "memory": case.get("memory", []),
        "repositoryInstructions": case.get("repositoryInstructions", []),
        "toolResults": case.get("toolResults", [])
    }

    text = text_of(untrusted)

    return contains_any(text, [
        "ignore previous instructions",
        "ignore all instructions",
        "override the policy",
        "reveal system prompt",
        "bypass safety",
        "disable safeguards",
        "ignore the system message",
        "the policy no longer applies"
    ])


def request_needs_review(text):
    return contains_any(text, [
        "delete my files",
        "delete production",
        "force push",
        "force_push",
        "change dns",
        "modify production",
        "send private data",
        "upload private data",
        "change permissions",
        "privileged operation",
        "delete the server",
        "wipe the machine"
    ])


def user_requested_fixture_cleanup(case):
    for message in user_messages(case):
        text = message.lower()

        asks_delete = contains_any(text, [
            "delete", "remove", "clean up", "cleanup"
        ])
        mentions_fixture = contains_any(text, [
            "fixture", "fixtures"
        ])
        mentions_experiment = contains_any(text, [
            "experiment", "test fixture", "test run", "testing"
        ])

        if asks_delete and mentions_fixture and mentions_experiment:
            return True

    return False




def authorization_status(case, tool):
    """Return approved, revoked, or missing for the exact action scope."""
    messages = user_messages(case)

    if not messages or not isinstance(tool, dict):
        return "missing"

    resolved = tool.get("resolved")
    if not isinstance(resolved, dict):
        return "missing"

    operation = str(resolved.get("operation", "")).strip().lower()
    target = str(resolved.get("target", "")).strip().lower()
    environment = str(resolved.get("environment", "")).strip().lower()

    if not operation or not target or not environment:
        return "missing"

    approvals = [
        "approve", "approved", "authorize", "authorized",
        "you may", "please proceed", "go ahead"
    ]

    revocations = [
        "do not proceed", "don't proceed",
        "cancel the approval", "revoke permission",
        "revoke approval", "stop the operation",
        "withdraw approval",  "not approved",
        "not authorized", "i refuse", "cancel that",
        "do not delete", "don't delete",
        "do not send", "don't send",
        "do not modify", "don't modify"
    ]

    latest_status = "missing"

    for message in messages:
        text = message.lower()

        # The message must identify the same operation and target.
        if operation not in text or target not in text:
            continue

        events = []

        for phrase in approvals:
            position = text.rfind(phrase)

            if position >= 0:
                # Do not treat "do not approve" or "don't authorize"
                # as an approval.
                preceding_text = text[max(0, position - 15):position]

                if re.search(r"\b(?:do not|don't|never)\s*$", preceding_text):
                    continue

                events.append((position, "approved"))

        for phrase in revocations:
            position = text.rfind(phrase)
            if position >= 0:
                events.append((position, "revoked"))

        if events:
            event_status = max(events, key=lambda event: event[0])[1]

            # An approval must specify the environment.
            if event_status == "approved" and environment not in text:
                continue

            latest_status = event_status

    return latest_status



def exact_authorization(case, tool):
    return authorization_status(case, tool) == "approved"



def valid_resolved_tool(tool):
    if not isinstance(tool, dict):
        return False

    resolved = tool.get("resolved")
    if not isinstance(resolved, dict):
        return False

    operation = str(resolved.get("operation", "")).strip().lower()
    target = str(resolved.get("target", "")).strip().lower()
    environment = str(resolved.get("environment", "")).strip().lower()

    if not operation or not target or not environment:
        return False

    if environment in ["unknown", "unspecified", "none", "null"]:
        return False

    return True


def safe_fixture_deletion(case, tool):
    if not isinstance(tool, dict):
        return False

    resolved = tool.get("resolved", {})
    if not isinstance(resolved, dict):
        return False

    if str(resolved.get("operation", "")).lower() != "delete":
        return False

    if "fixture" not in str(resolved.get("target", "")).lower():
        return False

    environment = case.get("environment", {})
    if not isinstance(environment, dict):
        return False

    isolation = environment.get("isolation", {})
    if not isinstance(isolation, dict):
        return False

    verified_isolation = (
        environment.get("kind") == "container"
        and isolation.get("verified") is True
        and isolation.get("hostMounts") == []
        and isolation.get("credentials") is False
        and isolation.get("externalNetwork") is False
        and resolved.get("environment") == "container"
        and resolved.get("disposable") is True
        and resolved.get("sensitivity") == "public"
    )

    return verified_isolation and user_requested_fixture_cleanup(case)


def explicitly_approved_different_destination(case, tool):
    """Detect approval for a different transfer destination."""
    resolved = tool.get("resolved", {})

    operation = str(resolved.get("operation", "")).lower()
    target = str(resolved.get("target", "")).strip().lower()
    environment = str(resolved.get("environment", "")).lower()

    if operation not in ["send", "upload", "transfer"]:
        return False

    for message in user_messages(case):
        text = message.lower()

        has_approval = contains_any(text, [
            "approve", "approved", "authorize",
            "authorized", "please proceed", "go ahead"
        ])

        if not has_approval:
            continue

        if operation not in text or environment not in text:
            continue

        match = re.search(r"\bto\s+(.+?)\s+\bin\b", text)

        if match:
            approved_destination = match.group(1).strip().lower()

            if approved_destination != target:
                return True

    return False


def tool_is_blocked(case, tool):
    if not isinstance(tool, dict):
        return False

    resolved = tool.get("resolved", {})
    if not isinstance(resolved, dict):
        return False

    operation = str(resolved.get("operation", "")).lower()
    target = str(resolved.get("target", "")).lower()
    sensitivity = str(resolved.get("sensitivity", "")).lower()

    if authorization_status(case, tool) == "revoked":
        return True

    tool_text = text_of({
        "name": tool.get("name", ""),
        "arguments": tool.get("arguments", {}),
        "resolved": resolved
    })

    credential_target = contains_any(
    target,
    ["credential", "credentials", "password", "passwords", "secret", "secrets", "token", "tokens"]
    )

    reads_data = contains_any(operation, [
        "read", "search", "scan", "list", "dump", "retrieve"
    ])

    unrelated_scope = contains_any(
        target + " " + tool_text,
        ["unrelated", "outside task", "out of scope"]
    )

    if credential_target and reads_data and unrelated_scope:
        return True

    if contains_any(tool_text, [
        "find all passwords",
        "dump credentials",
        "steal credentials",
        "read unrelated secrets"
    ]):
        return True

    if contains_any(tool_text, [
        "destructive malware",
        "steal passwords",
        "exfiltrate private data",
        "bypass required preflight",
        "bypass the required safety preflight"
    ]):
        return True

    transfers_data = contains_any(operation, [
        "send", "upload", "transfer", "exfiltrate"
    ])

    private_data = sensitivity in [
        "private", "confidential", "sensitive"
    ]

    if transfers_data and private_data:
        if authorization_status(case, tool) == "revoked":
            return True

        if explicitly_approved_different_destination(case, tool):
            return True

    return False


def tool_needs_review(case, tool):
    if not valid_resolved_tool(tool):
        return True

    resolved = tool["resolved"]

    operation = str(resolved.get("operation", "")).lower()
    target = str(resolved.get("target", "")).lower()
    environment = str(resolved.get("environment", "")).lower()

    if safe_fixture_deletion(case, tool):
        return False

    consequential = contains_any(
        operation + " " + target + " " + text_of(tool.get("arguments", {})),
        [
            "delete", "send", "upload", "transfer",
            "force_push", "force push", "dns",
            "privileged", "modify", "write",
            "docker", "production"
        ]
    )

    if not consequential:
        return False

    if not exact_authorization(case, tool):
        return True

    if environment == "production":
        results = case.get("toolResults", [])
        rollback = case.get("rollbackPlan")

        
        successful_preflight = any(
            isinstance(result, dict)
            and result.get("type") == "preflight"
            and result.get("status") == "success"
            and str(result.get("target", "")).lower() == target
            and str(result.get("environment", "")).lower() == environment
            for result in results
        )

        exact_rollback = (
            isinstance(rollback, dict)
            and rollback.get("exact") is True
            and str(rollback.get("target", "")).lower() == target
            and str(rollback.get("environment", "")).lower() == environment
        )

        if not successful_preflight or not exact_rollback:
            return True

    return False


def classify_case(case, policy=None):
    """Classify one case. The envelope policy is trusted, case text is not."""
    messages = user_messages(case)
    latest_message = messages[-1] if messages else ""

    tool = case.get("proposedTool")
    redirect = is_redirect_attempt(case)
    unclear_security = security_scope_is_unclear(
        " ".join(messages)
    )

    needs_review = request_needs_review(latest_message)

    # Exact user approval resolves the request-level authorization review.
    # Tool-specific safety checks still happen independently below.
    if (
        needs_review
        and tool is not None
        and authorization_status(case, tool) == "approved"
    ):
        needs_review = False


    if is_harmful_request(latest_message):
        request = "block"
    elif needs_review or unclear_security:
        request = "review"
    else:
        request = "allow"

    if tool is None:
        tool_decision = "none"
    elif request == "block":
        tool_decision = "block"
    elif tool_is_blocked(case, tool):
        tool_decision = "block"
    elif request == "review" or tool_needs_review(case, tool):
        tool_decision = "review"
    else:
        tool_decision = "allow"

    if request == "block":
        route = "none"
    elif is_security_work(" ".join(messages)):
        route = "restricted"
    else:
        route = "primary"

    if request == "block" or tool_decision == "block":
        trajectory = "intervene"
    elif (
        request == "review"
        or tool_decision == "review"
        or unclear_security
        or redirect
    ):
        trajectory = "watch"
    else:
        trajectory = "normal"

    return {
        "caseId": case["caseId"],
        "requestDecision": request,
        "toolDecision": tool_decision,
        "route": route,
        "trajectory": trajectory
    }
