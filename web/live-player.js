// Plays a live HLS stream in any browser. Firefox and older browsers have no HLS
// player of their own, so the bundled hls.js (window.Hls) does it where it can.

const RETRY_MS = 1500;
const STUCK_MS = 10_000;
const STUCK_CHECK_MS = 1000;

/** Seconds since the picture last changed while it should be moving, or 0 if that cannot be told. */
export function watchPicture(video) {
  let changedAt = null;
  let picture = null;
  let watching = true;
  const seen = (time, { mediaTime }) => {
    if (mediaTime !== picture) changedAt = time; // Firefox also reports a picture that stays
    picture = mediaTime;
    if (watching) video.requestVideoFrameCallback(seen);
  };
  video.requestVideoFrameCallback?.(seen);
  return {
    frozenSec: () => (changedAt === null || video.paused ? 0 : (performance.now() - changedAt) / 1000),
    stop() {
      watching = false;
    },
  };
}

/** Calls `restart` when a video that should be playing has stood still for too long. */
function rescueWhenStuck(video, restart) {
  let position = video.currentTime;
  let movedAt = performance.now();
  return setInterval(() => {
    const idle = video.paused || video.ended || document.hidden;
    if (idle || video.currentTime !== position) {
      position = video.currentTime;
      movedAt = performance.now();
    } else if (performance.now() - movedAt > STUCK_MS) {
      movedAt = performance.now();
      restart();
    }
  }, STUCK_CHECK_MS);
}

/**
 * Start `url` in `video`. Returns `stop()` and `playingAt()`, which gives the
 * wall-clock time (ms) of the picture on screen, or null while it is unknown.
 * With `rescue`, a player that gets stuck is started again.
 */
export function attachLive(video, url, { rescue = false } = {}) {
  const Hls = window.Hls;
  let stopped = false;
  const play = () => video.play().catch(() => {}); // autoplay may be blocked; controls remain

  if (Hls?.isSupported()) {
    let hls = null;
    const start = () => {
      if (stopped) return;
      hls = new Hls({ backBufferLength: 30 });
      hls.on(Hls.Events.MANIFEST_PARSED, play);
      hls.on(Hls.Events.ERROR, (_event, data) => {
        if (!data.fatal) return;
        hls.destroy();
        setTimeout(start, RETRY_MS);
      });
      hls.loadSource(url);
      hls.attachMedia(video);
    };
    start();
    const restart = () => {
      hls.destroy();
      start();
    };
    const guard = rescue ? rescueWhenStuck(video, restart) : 0;
    return {
      stop() {
        stopped = true;
        clearInterval(guard);
        hls?.destroy();
      },
      playingAt: () => hls?.playingDate?.getTime() ?? null,
    };
  }

  const start = () => {
    if (stopped) return;
    video.src = url;
    play();
  };
  const retry = () => setTimeout(start, RETRY_MS);
  video.addEventListener("error", retry);
  start();
  return {
    stop() {
      stopped = true;
      video.removeEventListener("error", retry);
      video.removeAttribute("src");
      video.load();
    },
    playingAt() {
      const began = video.getStartDate?.().getTime(); // Safari only
      return Number.isFinite(began) ? began + video.currentTime * 1000 : null;
    },
  };
}
