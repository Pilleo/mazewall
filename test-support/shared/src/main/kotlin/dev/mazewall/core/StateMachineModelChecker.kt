package dev.mazewall.core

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
 *
 * On any safety or terminal-absorption failure, reports the shortest counterexample event trace.
 */
public object StateMachineModelChecker {
    public data class VerificationReport<S>(
        val visitedCount: Int,
        val terminalCount: Int,
        val maxDepth: Int,
    )

    public data class ProductState<S1, S2>(
        val left: S1,
        val right: S2,
    )

    public sealed interface ProductEvent<out E1, out E2, out ES> {
        public data class Left<out E1>(
            val event: E1,
        ) : ProductEvent<E1, Nothing, Nothing>

        public data class Right<out E2>(
            val event: E2,
        ) : ProductEvent<Nothing, E2, Nothing>

        public data class Sync<out ES>(
            val event: ES,
        ) : ProductEvent<Nothing, Nothing, ES>
    }

    public fun <S, E> verify(
        initialState: S,
        eventsFor: (S) -> List<E>,
        step: (S, E) -> S?,
        isTerminal: (S) -> Boolean,
        stateInvariant: (S) -> Unit = {},
        maxStates: Int = 5_000,
        requireTerminalReachableFromAll: Boolean = true,
    ): VerificationReport<S> {
        val graph = ExplorationGraph<S>(initialState, maxStates)
        while (graph.queue.isNotEmpty()) {
            val (state, depth) = graph.queue.removeFirst()
            graph.updateMaxDepth(depth)
            graph.checkInvariant(state, stateInvariant)
            val terminal = isTerminal(state)
            if (terminal) graph.terminals.add(state)
            graph.expandState(state, depth, terminal, eventsFor, step)
        }
        if (requireTerminalReachableFromAll) {
            graph.verifyAllCanReachTerminal()
        }
        return VerificationReport(
            visitedCount = graph.visited.size,
            terminalCount = graph.terminals.size,
            maxDepth = graph.maxDepth,
        )
    }

    public fun <S1, S2, E1, E2, ES> verifyProduct(
        initialLeft: S1,
        initialRight: S2,
        leftEvents: (S1, S2) -> List<E1>,
        rightEvents: (S1, S2) -> List<E2>,
        syncEvents: (S1, S2) -> List<ES> = { _, _ -> emptyList() },
        stepLeft: (S1, S2, E1) -> S1?,
        stepRight: (S1, S2, E2) -> S2?,
        stepSync: (S1, S2, ES) -> ProductState<S1, S2>? = { _, _, _ -> null },
        isTerminal: (S1, S2) -> Boolean,
        jointInvariant: (S1, S2) -> Unit = { _, _ -> },
        maxStates: Int = 25_000,
        requireTerminalReachableFromAll: Boolean = true,
    ): VerificationReport<ProductState<S1, S2>> =
        verify(
            initialState = ProductState(initialLeft, initialRight),
            eventsFor = { product ->
                buildList {
                    leftEvents(product.left, product.right).forEach { add(ProductEvent.Left(it)) }
                    rightEvents(product.left, product.right).forEach { add(ProductEvent.Right(it)) }
                    syncEvents(product.left, product.right).forEach { add(ProductEvent.Sync(it)) }
                }
            },
            step = { product, event ->
                when (event) {
                    is ProductEvent.Left -> stepLeft(product.left, product.right, event.event)?.let { ProductState(it, product.right) }
                    is ProductEvent.Right -> stepRight(product.left, product.right, event.event)?.let { ProductState(product.left, it) }
                    is ProductEvent.Sync -> stepSync(product.left, product.right, event.event)
                }
            },
            isTerminal = { product -> isTerminal(product.left, product.right) },
            stateInvariant = { product -> jointInvariant(product.left, product.right) },
            maxStates = maxStates,
            requireTerminalReachableFromAll = requireTerminalReachableFromAll,
        )

    private class ExplorationGraph<S>(
        private val initialState: S,
        private val maxStates: Int,
    ) {
        val queue = ArrayDeque<Pair<S, Int>>()
        val visited = LinkedHashSet<S>()
        val reverseEdges = HashMap<S, MutableList<S>>()
        val terminals = LinkedHashSet<S>()
        val parent = HashMap<S, Pair<S, String>>()
        var maxDepth: Int = 0
            private set

        init {
            visited.add(initialState)
            queue.add(initialState to 0)
        }

        fun updateMaxDepth(depth: Int) {
            if (depth > maxDepth) maxDepth = depth
        }

        fun checkInvariant(
            state: S,
            stateInvariant: (S) -> Unit,
        ) {
            try {
                stateInvariant(state)
            } catch (failure: AssertionError) {
                throw AssertionError(
                    "${failure.message}\nCounterexample trace to $state:\n${formatTrace(state)}",
                    failure,
                )
            }
        }

        fun <E> expandState(
            state: S,
            depth: Int,
            terminal: Boolean,
            eventsFor: (S) -> List<E>,
            step: (S, E) -> S?,
        ) {
            for (event in eventsFor(state)) {
                val next = step(state, event) ?: continue
                if (terminal && next != state) {
                    throw AssertionError(
                        "Terminal state $state was not absorbing under event $event -> $next\nCounterexample trace:\n${formatTrace(state)}",
                    )
                }
                reverseEdges.getOrPut(next) { ArrayList() }.add(state)
                if (visited.add(next)) {
                    check(visited.size <= maxStates) {
                        "StateMachineModelChecker exceeded maxStates=$maxStates from initial=$initialState"
                    }
                    parent[next] = state to event.toString()
                    queue.add(next to (depth + 1))
                }
            }
        }

        fun verifyAllCanReachTerminal() {
            check(terminals.isNotEmpty()) {
                "StateMachineModelChecker found zero reachable terminal states from $initialState (visited=${visited.size})"
            }
            val canReachTerminal = HashSet<S>(terminals)
            val revQueue = ArrayDeque<S>(terminals)
            while (revQueue.isNotEmpty()) {
                val node = revQueue.removeFirst()
                val predecessors = reverseEdges[node] ?: continue
                for (pred in predecessors) {
                    if (canReachTerminal.add(pred)) revQueue.add(pred)
                }
            }
            val trapped = visited.filter { it !in canReachTerminal }
            if (trapped.isNotEmpty()) {
                val first = trapped.first()
                throw AssertionError(
                    "StateMachineModelChecker found ${trapped.size} state(s) with no path to a terminal state. " +
                        "First trapped state: $first\nCounterexample trace:\n${formatTrace(first)}",
                )
            }
        }

        private fun formatTrace(target: S): String {
            val steps = ArrayDeque<String>()
            var cursor = target
            while (cursor != initialState) {
                val edge = parent[cursor] ?: break
                steps.addFirst("  --[${edge.second}]--> $cursor")
                cursor = edge.first
            }
            steps.addFirst("  start: $initialState")
            return steps.joinToString("\n")
        }
    }
}
