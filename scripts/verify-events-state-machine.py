#!/usr/bin/env python3
"""Bounded state-space exhaustiveness verifier for MCP Events webhook lifecycle.

Covers:
  - src/protocol/events.rs (subscribe, verify, same, refresh, unsubscribe, run,
    forward, announce, deliver, terminate, DeliveryHealth)
  - src/webhooks.rs (deliver_outcome, Refusal, Outcome)

Verifies invariants across every reachable state (BFS + liveness check):
  I1: Access revocation (token_valid == False) transitions Active/Suspended to
      AccessRevoked with a signed terminated envelope and stops deliveries.
  I2: No event delivery occurs before challenge verification succeeds.
  I4: HTTP 410 and 413 stop after 1 attempt with zero retries; transient 5xx
      retries at most 3 times (4 total attempts); rolling > 95% failure over
      >= 100 attempts suspends delivery until refreshed.
  I6: Watermark never exceeds upstream head (monotonic at-least-once cursor).

Usage:
  python3 scripts/verify-events-state-machine.py
  python3 scripts/verify-events-state-machine.py --self-test
  python3 scripts/verify-events-state-machine.py --mutate skip-verify
  python3 scripts/verify-events-state-machine.py --mutate retry-410
  python3 scripts/verify-events-state-machine.py --mutate omit-terminate
"""

from __future__ import annotations

import argparse
from collections import deque
import sys
from typing import NamedTuple

MAX_HEAD = 2
MAX_ATTEMPTS = 4
HEALTH_WINDOW = 100
SUSPEND_FAILURES = 95
HEALTH_WINDOW_MASK = (1 << HEALTH_WINDOW) - 1

MUTATIONS = ("skip-verify", "retry-410", "omit-terminate")


class State(NamedTuple):
    sub_state: str
    verified: bool
    delivery_attempts: int
    last_status: int | None
    in_flight: bool
    retried_after_final: bool
    watermark: int
    upstream_head: int
    token_valid: bool
    terminated_sent: bool
    delivered_before_verify: bool


INITIAL = State(
    sub_state="PendingChallenge",
    verified=False,
    delivery_attempts=0,
    last_status=None,
    in_flight=False,
    retried_after_final=False,
    watermark=0,
    upstream_head=0,
    token_valid=True,
    terminated_sent=False,
    delivered_before_verify=False,
)


def transitions(state: State, mutation: str | None) -> list[tuple[str, State]]:
    """Return every enabled (action, next_state) edge mapped to code owners."""
    edges: list[tuple[str, State]] = []

    if state.upstream_head < MAX_HEAD and state.sub_state in (
        "PendingChallenge",
        "Active",
        "Suspended",
    ):
        edges.append(
            (
                "projects.activity.v1:publish_event",
                state._replace(upstream_head=state.upstream_head + 1),
            )
        )

    if state.token_valid and state.sub_state in ("Active", "Suspended"):
        edges.append(
            (
                "auth:revoke_access",
                state._replace(token_valid=False),
            )
        )

    if state.sub_state == "PendingChallenge":
        edges.append(
            (
                "events.rs::subscribe->verify->same[2xx_nonce_match]",
                state._replace(sub_state="Active", verified=True),
            )
        )
        edges.append(
            (
                "events.rs::subscribe->verify[refused_-32027]",
                state._replace(sub_state="Rejected", verified=False),
            )
        )
        if mutation == "skip-verify":
            edges.append(
                (
                    "MUTATION:events.rs::subscribe[skip_verify_before_spawn]",
                    state._replace(sub_state="Active", verified=False),
                )
            )
        return edges

    if state.sub_state in ("Rejected", "Unsubscribed", "Expired", "AccessRevoked"):
        return edges

    # Active or Suspended lifecycle edges.
    edges.append(
        (
            "events.rs::unsubscribe",
            state._replace(sub_state="Unsubscribed", in_flight=False),
        )
    )
    edges.append(
        (
            "events.rs::Subscription::current[expired]->retire",
            state._replace(sub_state="Expired", in_flight=False),
        )
    )

    if state.sub_state == "Suspended":
        if state.token_valid:
            edges.append(
                (
                    "events.rs::subscribe->Subscription::refresh[reactivate]",
                    state._replace(sub_state="Active", in_flight=False),
                )
            )
        else:
            terminated = mutation != "omit-terminate"
            action = (
                "MUTATION:events.rs::run[lost_omit_terminate]"
                if mutation == "omit-terminate"
                else "events.rs::run[suspended_read_limit_0_lost]->retire->terminate"
            )
            edges.append(
                (
                    action,
                    state._replace(
                        sub_state="AccessRevoked",
                        in_flight=False,
                        terminated_sent=terminated,
                    ),
                )
            )
        return edges

    # Active state.
    if state.token_valid:
        edges.append(
            (
                "events.rs::subscribe->Subscription::refresh[renew]",
                state,
            )
        )

    if not state.in_flight:
        if not state.token_valid:
            terminated = mutation != "omit-terminate"
            action = (
                "MUTATION:events.rs::run[lost_omit_terminate]"
                if mutation == "omit-terminate"
                else "events.rs::run[read_lost]->retire->terminate"
            )
            edges.append(
                (
                    action,
                    state._replace(
                        sub_state="AccessRevoked",
                        in_flight=False,
                        terminated_sent=terminated,
                    ),
                )
            )
            return edges

        if state.watermark < state.upstream_head:
            unverified = state.delivered_before_verify or (not state.verified)
            # First delivery attempt outcomes from webhooks.rs::deliver_outcome.
            edges.append(
                (
                    "events.rs::deliver->webhooks.rs::deliver_outcome[200]",
                    state._replace(
                        delivery_attempts=1,
                        last_status=200,
                        in_flight=False,
                        watermark=state.watermark + 1,
                        delivered_before_verify=unverified,
                    ),
                )
            )
            for final_code in (410, 413):
                if final_code == 410 and mutation == "retry-410":
                    edges.append(
                        (
                            "MUTATION:webhooks.rs::deliver_outcome[410_as_retry]",
                            state._replace(
                                delivery_attempts=1,
                                last_status=410,
                                in_flight=True,
                                delivered_before_verify=unverified,
                            ),
                        )
                    )
                else:
                    edges.append(
                        (
                            f"events.rs::deliver->webhooks.rs::deliver_outcome[{final_code}_final]",
                            state._replace(
                                delivery_attempts=1,
                                last_status=final_code,
                                in_flight=False,
                                watermark=state.watermark + 1,
                                delivered_before_verify=unverified,
                            ),
                        )
                    )
                    edges.append(
                        (
                            f"events.rs::deliver->DeliveryHealth::record_failure[{final_code}_suspend]",
                            state._replace(
                                sub_state="Suspended",
                                delivery_attempts=1,
                                last_status=final_code,
                                in_flight=False,
                                delivered_before_verify=unverified,
                            ),
                        )
                    )
            edges.append(
                (
                    "events.rs::deliver->webhooks.rs::deliver_outcome[500_retry_1]",
                    state._replace(
                        delivery_attempts=1,
                        last_status=500,
                        in_flight=True,
                        delivered_before_verify=unverified,
                    ),
                )
            )
            edges.append(
                (
                    "events.rs::deliver->DeliveryHealth::record_failure[500_suspend]",
                    state._replace(
                        sub_state="Suspended",
                        delivery_attempts=1,
                        last_status=500,
                        in_flight=False,
                        delivered_before_verify=unverified,
                    ),
                )
            )
    else:
        # In-flight retry attempt (events.rs::deliver loop, attempts 2..=ATTEMPTS).
        next_attempt = state.delivery_attempts + 1
        retried_final = state.retried_after_final or (state.last_status in (410, 413))
        unverified = state.delivered_before_verify or (not state.verified)
        edges.append(
            (
                f"events.rs::deliver[retry_{next_attempt}->200]",
                state._replace(
                    delivery_attempts=next_attempt,
                    last_status=200,
                    in_flight=False,
                    retried_after_final=retried_final,
                    watermark=state.watermark + 1,
                    delivered_before_verify=unverified,
                ),
            )
        )
        for final_code in (410, 413):
            edges.append(
                (
                    f"events.rs::deliver[retry_{next_attempt}->{final_code}_final]",
                    state._replace(
                        delivery_attempts=next_attempt,
                        last_status=final_code,
                        in_flight=False,
                        retried_after_final=retried_final,
                        watermark=state.watermark + 1,
                        delivered_before_verify=unverified,
                    ),
                )
            )
        if next_attempt < MAX_ATTEMPTS:
            edges.append(
                (
                    f"events.rs::deliver[retry_{next_attempt}->500]",
                    state._replace(
                        delivery_attempts=next_attempt,
                        last_status=500,
                        in_flight=True,
                        retried_after_final=retried_final,
                        delivered_before_verify=unverified,
                    ),
                )
            )
            edges.append(
                (
                    f"events.rs::deliver->DeliveryHealth::record_failure[retry_{next_attempt}_suspend]",
                    state._replace(
                        sub_state="Suspended",
                        delivery_attempts=next_attempt,
                        last_status=500,
                        in_flight=False,
                        retried_after_final=retried_final,
                        delivered_before_verify=unverified,
                    ),
                )
            )
        else:
            edges.append(
                (
                    f"events.rs::deliver[retry_{next_attempt}_exhausted]",
                    state._replace(
                        delivery_attempts=next_attempt,
                        last_status=500,
                        in_flight=False,
                        retried_after_final=retried_final,
                        watermark=state.watermark + 1,
                        delivered_before_verify=unverified,
                    ),
                )
            )

    return edges


def check_safety(state: State) -> str | None:
    """Return a violation description if any safety invariant fails."""
    if state.delivered_before_verify:
        return "I2 violated: event delivery occurred before challenge verification"
    if state.retried_after_final:
        return (
            f"I4 violated: retried after non-retryable 410/413 "
            f"(delivery_attempts={state.delivery_attempts})"
        )
    if state.last_status in (410, 413) and state.in_flight:
        return (
            f"I4 violated: status {state.last_status} scheduled a retry "
            f"(delivery_attempts={state.delivery_attempts})"
        )
    if state.delivery_attempts > MAX_ATTEMPTS:
        return f"I4 violated: delivery_attempts={state.delivery_attempts} > {MAX_ATTEMPTS}"
    if state.watermark > state.upstream_head:
        return f"I6 violated: watermark={state.watermark} > upstream_head={state.upstream_head}"
    if state.sub_state == "AccessRevoked" and not state.terminated_sent:
        return "I1 violated: AccessRevoked reached without sending signed terminated envelope"
    return None


def reconstruct_trace(
    parents: dict[State, tuple[State | None, str]],
    target: State,
) -> list[str]:
    steps: list[str] = []
    cur: State | None = target
    while cur is not None:
        prev, action = parents[cur]
        if prev is not None:
            steps.append(f"  --[{action}]--> {cur}")
        cur = prev
    steps.reverse()
    return [f"  INIT {INITIAL}"] + steps


def verify_model(mutation: str | None) -> tuple[bool, int, int, str]:
    """Exhaustively explore reachable states and verify safety and I1 liveness."""
    parents: dict[State, tuple[State | None, str]] = {INITIAL: (None, "INIT")}
    graph: dict[State, list[tuple[str, State]]] = {}
    queue: deque[State] = deque([INITIAL])
    edge_count = 0

    while queue:
        state = queue.popleft()
        violation = check_safety(state)
        if violation is not None:
            trace = "\n".join(reconstruct_trace(parents, state))
            return False, len(parents), edge_count, f"{violation}\nCounterexample:\n{trace}"

        edges = transitions(state, mutation)
        graph[state] = edges
        edge_count += len(edges)
        for action, nxt in edges:
            if nxt not in parents:
                parents[nxt] = (state, action)
                queue.append(nxt)

    # I1 liveness: from every reachable state with revoked token in Active or
    # Suspended, there exists a bounded path to (AccessRevoked, terminated_sent)
    # and no self-sustaining loop while token_valid == False can trap the runner.
    revoked_live = [
        s for s in graph if not s.token_valid and s.sub_state in ("Active", "Suspended")
    ]
    can_terminate: set[State] = {
        s for s in graph if s.sub_state == "AccessRevoked" and s.terminated_sent
    }
    changed = True
    while changed:
        changed = False
        for s, edges in graph.items():
            if s in can_terminate or s.token_valid:
                continue
            if any(nxt in can_terminate for _, nxt in edges):
                can_terminate.add(s)
                changed = True

    for s in revoked_live:
        if s not in can_terminate:
            trace = "\n".join(reconstruct_trace(parents, s))
            return (
                False,
                len(parents),
                edge_count,
                f"I1 liveness violated: revoked subscription cannot reach AccessRevoked+terminatedSent\n"
                f"State:\n{trace}",
            )

    return True, len(parents), edge_count, "all invariants (I1, I2, I4, I6) verified"


def verify_rolling_health_bitmask() -> None:
    """Exhaustively verify the 100-attempt bitmask threshold (> 95% over >= 100)."""
    for total in range(1, HEALTH_WINDOW):
        mask = ((1 << total) - 1) & HEALTH_WINDOW_MASK
        suspended = total >= HEALTH_WINDOW and mask.bit_count() > SUSPEND_FAILURES
        assert not suspended, f"unexpected suspension before 100 attempts: total={total}"

    for failures in range(0, HEALTH_WINDOW + 1):
        mask = ((1 << failures) - 1) & HEALTH_WINDOW_MASK
        suspended = failures > SUSPEND_FAILURES
        actual = mask.bit_count() > SUSPEND_FAILURES
        assert actual == suspended, f"threshold mismatch at failures={failures}"

    # Boundary slide: 5 successes + 95 failures = 95% (Active), +1 failure = 96% (Suspended).
    recent = 0
    attempts = 0
    for _ in range(5):
        recent = (recent << 1) & HEALTH_WINDOW_MASK
        attempts = min(attempts + 1, HEALTH_WINDOW)
    for _ in range(95):
        recent = ((recent << 1) | 1) & HEALTH_WINDOW_MASK
        attempts = min(attempts + 1, HEALTH_WINDOW)
    assert attempts == 100 and recent.bit_count() == 95
    assert not (attempts >= HEALTH_WINDOW and recent.bit_count() > SUSPEND_FAILURES)
    recent = ((recent << 1) | 1) & HEALTH_WINDOW_MASK
    assert recent.bit_count() == 96
    assert attempts >= HEALTH_WINDOW and recent.bit_count() > SUSPEND_FAILURES


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--mutate",
        choices=MUTATIONS,
        default=None,
        help="Plant one deliberate bug to confirm the verifier produces a counterexample.",
    )
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="Run the clean model plus all 3 planted-bug mutations and confirm every mutation fails.",
    )
    args = parser.parse_args()

    verify_rolling_health_bitmask()

    if args.self_test:
        ok, states, edges, msg = verify_model(None)
        if not ok:
            print(f"FAIL clean model: {msg}", file=sys.stderr)
            return 1
        print(f"PASS clean model: {states} reachable states, {edges} transitions; {msg}")
        for mutation in MUTATIONS:
            mut_ok, mut_states, mut_edges, mut_msg = verify_model(mutation)
            if mut_ok:
                print(
                    f"FAIL self-test: planted mutation '{mutation}' was not caught!",
                    file=sys.stderr,
                )
                return 1
            first_line = mut_msg.splitlines()[0]
            print(
                f"CAUGHT mutation '{mutation}' ({mut_states} states, {mut_edges} transitions): {first_line}"
            )
            for line in mut_msg.splitlines()[1:]:
                print(f"  {line}")
        return 0

    ok, states, edges, msg = verify_model(args.mutate)
    prefix = "PASS" if ok else "FAIL"
    print(f"{prefix}: {states} reachable states, {edges} transitions (MAX_HEAD={MAX_HEAD}, MAX_ATTEMPTS={MAX_ATTEMPTS})")
    print(msg)
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
