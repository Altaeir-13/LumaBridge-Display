// SPDX-License-Identifier: Apache-2.0
package dev.lumabridge.receiver

import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import java.util.concurrent.atomic.AtomicLong

/**
 * Serializes receiver Start/Stop transitions and enforces strict per-generation ownership so a
 * cancelling worker's `finally` block can never close or reset a newly started session.
 */
class SessionLifecycleCoordinator {
    private val generationCounter = AtomicLong(0L)
    private val transitionMutex = Mutex()
    private var activeWorkerJob: Job? = null

    fun currentGeneration(): Long = generationCounter.get()

    fun isCurrentGeneration(generation: Long): Boolean = generationCounter.get() == generation

    /**
     * Requests immediate stop of the active worker generation. Advances generation first so any
     * in-flight old worker immediately loses ownership, invokes [onImmediateInterrupt] to unblock
     * native/FFI polling, cancels the worker job, and waits for its `finally` block before returning.
     */
    suspend fun stopAndJoin(): Long {
        return transitionMutex.withLock {
            val stoppedGen = generationCounter.incrementAndGet()
            val prev = activeWorkerJob
            activeWorkerJob = null
            prev?.cancelAndJoin()
            stoppedGen
        }
    }

    /**
     * Non-suspending stop initiation for UI/lifecycle callbacks (`stopReceiver` / `onCleared`):
     * advances generation immediately so stale callbacks/teardowns become no-ops, invokes
     * [onImmediateInterrupt], and launches serialized `cancelAndJoin` cleanup.
     */
    fun requestStopAsync(
        scope: CoroutineScope,
        dispatcher: CoroutineDispatcher,
        onImmediateInterrupt: (stoppedGeneration: Long) -> Unit,
        onAfterStopped: (stoppedGeneration: Long) -> Unit = {},
    ): Job {
        val stoppedGen = generationCounter.incrementAndGet()
        onImmediateInterrupt(stoppedGen)
        return scope.launch(dispatcher) {
            transitionMutex.withLock {
                if (!isCurrentGeneration(stoppedGen)) {
                    return@withLock
                }
                val prev = activeWorkerJob
                activeWorkerJob = null
                prev?.cancelAndJoin()
                if (isCurrentGeneration(stoppedGen)) {
                    onAfterStopped(stoppedGen)
                }
            }
        }
    }

    /**
     * Serializes a new Start behind any previous worker teardown (`cancelAndJoin`), then spawns
     * [workerBlock] under a fresh generation ID.
     */
    fun launchStartSerialized(
        scope: CoroutineScope,
        dispatcher: CoroutineDispatcher,
        onImmediateInterruptOld: () -> Unit,
        workerBlock: suspend (generationId: Long) -> Unit,
    ): Job {
        val startRequestGen = generationCounter.incrementAndGet()
        return scope.launch(dispatcher) {
            transitionMutex.withLock {
                if (!isCurrentGeneration(startRequestGen)) {
                    return@withLock
                }
                val existing = activeWorkerJob
                if (existing != null) {
                    onImmediateInterruptOld()
                    existing.cancelAndJoin()
                    activeWorkerJob = null
                }
                if (!isCurrentGeneration(startRequestGen)) {
                    return@withLock
                }
                val job = scope.launch(dispatcher) {
                    workerBlock(startRequestGen)
                }
                activeWorkerJob = job
            }
        }
    }

    /**
     * Atomically cancels and joins any prior worker, then starts [workerBlock] under a new
     * generation. Primarily useful for deterministic rapid Stop->Start tests.
     */
    suspend fun restartSerialized(
        scope: CoroutineScope,
        dispatcher: CoroutineDispatcher,
        onImmediateInterruptOld: () -> Unit,
        workerBlock: suspend (generationId: Long) -> Unit,
    ): Long {
        return transitionMutex.withLock {
            generationCounter.incrementAndGet()
            onImmediateInterruptOld()
            val prev = activeWorkerJob
            activeWorkerJob = null
            prev?.cancelAndJoin()
            val newGen = generationCounter.incrementAndGet()
            val job = scope.launch(dispatcher) {
                workerBlock(newGen)
            }
            activeWorkerJob = job
            newGen
        }
    }
}
