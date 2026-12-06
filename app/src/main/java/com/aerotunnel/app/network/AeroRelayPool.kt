package com.aerotunnel.app.network

import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.asCoroutineDispatcher
import kotlinx.coroutines.launch
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.Semaphore
import java.util.concurrent.SynchronousQueue
import java.util.concurrent.ThreadFactory
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

/**
 * Pool de hilos dedicado y acotado para relays TCP bidireccionales,
 * aislado de Dispatchers.IO para evitar inanición del dispatcher global.
 *
 * Limita explícitamente las conexiones concurrentes con un [Semaphore] (120 conexiones
 * × 2 hilos de dirección = 240 < 256 hilos máximos), ya que [ExecutorCoroutineDispatcher]
 * absorbe [RejectedExecutionException] sin relanzarlo sincrónicamente en `launch`.
 */
object AeroRelayPool {

    internal const val MAX_CONCURRENT_CONNECTIONS = 120

    private val threadSeq = AtomicInteger(0)
    private val connectionPermits = Semaphore(MAX_CONCURRENT_CONNECTIONS)

    private val executor = ThreadPoolExecutor(
        0,
        256,
        30L,
        TimeUnit.SECONDS,
        SynchronousQueue(),
        ThreadFactory { runnable ->
            Thread(runnable, "aero-relay-${threadSeq.incrementAndGet()}").apply {
                isDaemon = true
            }
        },
        ThreadPoolExecutor.AbortPolicy()
    )

    val dispatcher: CoroutineDispatcher = executor.asCoroutineDispatcher()

    fun activeThreadCount(): Int = executor.activeCount

    fun poolSize(): Int = executor.poolSize

    fun availableConnectionSlots(): Int = connectionPermits.availablePermits()

    fun tryLaunch(
        scope: CoroutineScope,
        block: suspend CoroutineScope.() -> Unit
    ): Job? = tryLaunchWithSemaphore(scope, connectionPermits, block)

    internal fun tryLaunchWithSemaphore(
        scope: CoroutineScope,
        permits: Semaphore,
        block: suspend CoroutineScope.() -> Unit
    ): Job? {
        if (!permits.tryAcquire()) {
            return null
        }
        val released = AtomicBoolean(false)
        fun releaseOnce() {
            if (released.compareAndSet(false, true)) {
                permits.release()
            }
        }
        return try {
            val job = scope.launch(dispatcher) {
                try {
                    block()
                } finally {
                    releaseOnce()
                }
            }
            job.invokeOnCompletion { releaseOnce() }
            job
        } catch (_: RejectedExecutionException) {
            releaseOnce()
            null
        } catch (t: Throwable) {
            releaseOnce()
            throw t
        }
    }
}
