package io.github.aedev.flow.discord

import androidx.annotation.OptIn
import androidx.media3.common.util.UnstableApi
import io.github.aedev.flow.player.EnhancedMusicPlayerManager
import io.github.aedev.flow.player.EnhancedPlayerManager
import io.github.aedev.flow.player.GlobalPlayerState
import io.github.aedev.flow.player.shorts.ShortsPlayerPool
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.emptyFlow
import kotlinx.coroutines.flow.flatMapLatest
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.flow.flowOn
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.flow.merge
import kotlinx.coroutines.isActive

@OptIn(UnstableApi::class, ExperimentalCoroutinesApi::class)
class DiscordPlaybackSource(
    private val videoManager: EnhancedPlayerManager = EnhancedPlayerManager.getInstance(),
    private val shortsPool: ShortsPlayerPool = ShortsPlayerPool.getInstance(),
    private val selector: DiscordPlaybackSelector = DiscordPlaybackSelector(),
) {
    val playback: Flow<PlaybackSnapshot?> =
        discordPlaybackSnapshotFlow(
            signals =
                merge(
                    GlobalPlayerState.currentVideo.map { Unit },
                    videoManager.playerState.map { Unit },
                    EnhancedMusicPlayerManager.currentTrack.map { Unit },
                    EnhancedMusicPlayerManager.playerState.map { Unit },
                    shortsPool.currentVideo.map { Unit },
                    ticker(),
                ),
            snapshotDispatcher = Dispatchers.Main.immediate,
            readSnapshot = {
                selector.select(
                    short = shortSnapshot(),
                    video = videoSnapshot(),
                    music = musicSnapshot(),
                )
            },
        )

    private fun shortSnapshot(): PlaybackSnapshot? {
        val short = shortsPool.currentVideo.value ?: return null
        if (shortsPool.currentVideoId.value != short.id) return null
        return PlaybackSnapshot(
            kind = PlaybackKind.SHORT,
            mediaId = short.id,
            title = short.title,
            subtitle = short.channelName,
            artworkUrl = short.thumbnailUrl,
            positionMs = shortsPool.playbackPosition(),
            durationMs = shortsPool.playbackDuration(),
            isPlaying = shortsPool.isPlaying(),
            isLive = false,
        )
    }

    private fun videoSnapshot(): PlaybackSnapshot? {
        val video = GlobalPlayerState.currentVideo.value ?: return null
        val state = videoManager.playerState.value
        if (state.currentVideoId != video.id) return null
        val isLive = state.isLive || video.isLive
        return PlaybackSnapshot(
            kind =
                when {
                    isLive -> PlaybackKind.LIVE
                    video.isShort -> PlaybackKind.SHORT
                    else -> PlaybackKind.VIDEO
                },
            mediaId = video.id,
            title = video.title,
            subtitle = video.channelName,
            artworkUrl = video.thumbnailUrl,
            positionMs = videoManager.getCurrentPosition(),
            durationMs = if (isLive) 0L else videoManager.getDuration().coerceAtLeast(0L),
            isPlaying = state.isPlaying,
            isLive = isLive,
        )
    }

    private fun musicSnapshot(): PlaybackSnapshot? {
        val track = EnhancedMusicPlayerManager.currentTrack.value ?: return null
        val state = EnhancedMusicPlayerManager.playerState.value
        return PlaybackSnapshot(
            kind = PlaybackKind.MUSIC,
            mediaId = track.videoId,
            title = track.title,
            subtitle = track.artist,
            artworkUrl = track.highResThumbnailUrl,
            positionMs = EnhancedMusicPlayerManager.getCurrentPosition(),
            durationMs = EnhancedMusicPlayerManager.getDuration().coerceAtLeast(0L),
            isPlaying = state.isPlaying,
            isLive = false,
            album = track.album,
        )
    }

    // The 5 s position sample is pure waste while nothing plays (paused or screen off): the
    // presence snapshot only changes when a player state does, and those flows are already
    // merged above, so play/pause transitions still emit immediately. Gate the ticker on any
    // player playing. Shorts expose no playing StateFlow here, so a current short keeps the
    // ticker; the gate itself reads only StateFlow values, keeping every Media3 read upstream
    // on the main dispatcher (see discordPlaybackSnapshotFlow).
    private fun ticker(): Flow<Unit> =
        combine(
            videoManager.playerState,
            EnhancedMusicPlayerManager.playerState,
            shortsPool.currentVideo,
        ) { video, music, short -> video.isPlaying || music.isPlaying || short != null }
            .distinctUntilChanged()
            .flatMapLatest { playing -> if (playing) tickerFlow() else emptyFlow() }

    private fun tickerFlow(): Flow<Unit> =
        flow {
            while (currentCoroutineContext().isActive) {
                emit(Unit)
                delay(POSITION_SAMPLE_INTERVAL_MS)
            }
        }

    private companion object {
        const val POSITION_SAMPLE_INTERVAL_MS = 5_000L
    }
}

internal fun discordPlaybackSnapshotFlow(
    signals: Flow<Unit>,
    snapshotDispatcher: CoroutineDispatcher,
    readSnapshot: () -> PlaybackSnapshot?,
): Flow<PlaybackSnapshot?> =
    signals
        .map { readSnapshot() }
        // Media3 players are owned by the main application thread. The presence runtime
        // collects on IO for its gateway calls, so keep every snapshot read upstream on main.
        .flowOn(snapshotDispatcher)
        .distinctUntilChanged()
