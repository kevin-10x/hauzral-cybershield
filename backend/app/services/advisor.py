"""Closed vocabulary only. Providers have no tools or external transport."""


def local(kind, priority):
    guidance = {
        "alert": "Compare rule revision and bucket count.",
        "match": "Review the original indicator and retained event reference.",
        "finding": "Review the assessment and remediation revision.",
    }
    return dict(
        model="local-rules-v1",
        advice=guidance[kind],
        priority=priority,
        summary=f"Synthetic {kind} with {priority} priority. Evidence requires human verification.",
    )


def analyze(case, provider=local):
    priority = case["priority"]
    return provider(
        case["source"].split(":")[0],
        priority if priority in ("low", "medium", "high", "critical") else "unknown",
    )


# Ordinal severity, related cases (capped), escalation label. Synthetic examples only.
TRAINING = (
    (0, 0, 0),
    (0, 1, 0),
    (1, 0, 0),
    (1, 1, 0),
    (1, 3, 1),
    (2, 1, 1),
    (2, 2, 1),
    (3, 0, 1),
    (3, 3, 1),
)


def classify(priority, peers):
    level = {"low": 0, "medium": 1, "high": 2, "critical": 3}.get(priority, 1)
    distances = sorted(
        ((x - level) ** 2 + (y - min(peers, 3)) ** 2, label) for x, y, label in TRAINING
    )
    votes = sum(label for _, label in distances[:3])
    return dict(
        model="synthetic-3nn-v1",
        votes=votes,
        peers=peers,
        priority=priority,
        suggestion="Escalate for human review" if votes >= 2 else "Routine human review",
    )
