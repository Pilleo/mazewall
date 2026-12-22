package io.mazewall.core

import java.util.ArrayDeque

/**
 * Exhaustive bounded BFS model checker driving **actual production pure state-machine transition
 * functions** directly (never a parallel abstract model).
 *
 * Verifies:
 * 1. State-space boundedness (no accidental infinite expansion).
 * 2. Safety invariant holds in every reachable state.
 * 3. Terminal states are absorbing (no outgoing transition mutates them or produces illegal states).
 * 4. Every non-terminal reachable state has a path to a clean terminal state (no deadlocks/traps).
 */
public object StateMachineModelChecker {
    public data class VerificationReport<S>(
        val visitedCount: Int,
        val terminalCount: Int,
        val maxDepth: Int,
    )

    public fun <S, E> verify(
        initialState: S,
        eventsFor: (S) -> List<E>,
        step: (S, E) -> S?,
        isTerminal: (S) -> Boolean,
        stateInvariant: (S) -> Unit = {},
        maxStates: Int = 5_000,
        requireTerminalReachableFromAll: Boolean = true,
    ): VerificationReport<S> {
        val queue = ArrayDeque<Pair<S, Int>>()
        val visited = LinkedHashSet<S>()
        val reverseEdges = HashMap<S, MutableList<S>>()
        val terminals = LinkedHashSet<S>()
        var maxDepth = 0

        visited.add(initialState)
        queue.add(initialState to 0)

        while (queue.isNotEmpty()) {
            val (state, depth) = queue.removeFirst()
            check(visited.size <= maxStates) {
                "StateMachineModelChecker exceeded maxStates=$maxStates from initial=$initialState"
            }
            if (depth > maxDepth) maxDepth = depth
            stateInvariant(state)

            val terminal = isTerminal(state)
            if (terminal) {
                terminals.add(state)
            }

            for (event in eventsFor(state)) {
                val next = step(state, event) ?: continue
                if (terminal && next != state) {
                    throw AssertionError(
                        "Terminal state $state was not absorbing under event $event -> $next",
                    )
                }
                reverseEdges.getOrPut(next) { ArrayList() }.add(state)
                if (visited.add(next)) {
                    queue.add(next to (depth + 1))
                }
            }
        }

        if (requireTerminalReachableFromAll) {
            check(terminals.isNotEmpty()) {
                "StateMachineModelChecker found zero reachable terminal states from $initialState (visited=${visited.size})"
            }
            val canReachTerminal = HashSet<S>(terminals)
            val revQueue = ArrayDeque<S>(terminals)
            while (revQueue.isNotEmpty()) {
                val node = revQueue.removeFirst()
                val predecessors = reverseEdges[node] ?: continue
                for (pred in predecessors) {
                    if (canReachTerminal.add(pred)) {
                        revQueue.add(pred)
                    }
                }
            }
            val trapped = visited.filter { it !in canReachTerminal }
            if (trapped.isNotEmpty()) {
                throw AssertionError(
                    "StateMachineModelChecker found ${trapped.size} state(s) with no path to a terminal state: $trapped",
                )
            }
        }

        return VerificationReport(
            visitedCount = visited.size,
            terminalCount = terminals.size,
            maxDepth = maxDepth,
        )
    }
}
