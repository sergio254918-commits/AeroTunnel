package com.aerotunnel.app.network

import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.asCoroutineDispatcher
import kotlinx.coroutines.launch
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.SynchronousQueue
import java.util.concurrent.ThreadFactory
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger

/**
 * Pool de hilos dedicado y acotado para relays TCP bidireccionales,
 * aislado de Dispatchers.IO para evitar inanición del dispatcher global.
 */
object AeroRelayPool {

    private val threadSeq = AtomicInteger(0)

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

    fun tryLaunch(
        scope: CoroutineScope,
        block: suspend CoroutineScope.() -> Unit
    ): Job? {
        return try {
            scope.launch(dispatcher) {
                block()
            }
        } catch (_: RejectedExecutionException) {
            null
        }
    }
}
