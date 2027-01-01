// Plays a live HLS stream in any browser. Firefox and older browsers have no HLS
// player of their own, so the bundled hls.js (window.Hls) does it where it can.

const RETRY_MS = 1500;

/** Start `url` in `video`; returns a function that stops it. */
export function attachLive(video, url) {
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
    return () => {
      stopped = true;
      hls?.destroy();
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
  return () => {
    stopped = true;
    video.removeEventListener("error", retry);
    video.removeAttribute("src");
    video.load();
  };
}
