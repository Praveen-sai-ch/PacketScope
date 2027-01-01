/**
 * Auto-reconnecting WebSocket client for /ws/capture/.
 * Uses the current page host so Vite's dev proxy keeps everything same-origin.
 */

export function createCaptureSocket({ onMessage, onStatusChange }) {
  let socket = null;
  let reconnectTimer = null;
  let pingTimer = null;
  let closedByUser = false;

  const buildUrl = () => {
    const protocol = window.location.protocol === "https:" ? "wss:" : "ws:";
    return `${protocol}//${window.location.host}/ws/capture/`;
  };

  const cleanupTimers = () => {
    if (reconnectTimer) {
      clearTimeout(reconnectTimer);
      reconnectTimer = null;
    }
    if (pingTimer) {
      clearInterval(pingTimer);
      pingTimer = null;
    }
  };

  const connect = () => {
    if (closedByUser) return;
    cleanupTimers();
    onStatusChange?.("connecting");

    socket = new WebSocket(buildUrl());

    socket.onopen = () => {
      onStatusChange?.("open");
      pingTimer = setInterval(() => {
        if (socket?.readyState === WebSocket.OPEN) {
          socket.send(JSON.stringify({ type: "ping" }));
        }
      }, 25000);
    };

    socket.onmessage = (event) => {
      try {
        const data = JSON.parse(event.data);
        onMessage?.(data);
      } catch {
        // Ignore malformed messages
      }
    };

    socket.onerror = () => {
      onStatusChange?.("error");
    };

    socket.onclose = () => {
      cleanupTimers();
      if (!closedByUser) {
        onStatusChange?.("closed");
        reconnectTimer = setTimeout(connect, 2000);
      }
    };
  };

  connect();

  return {
    send: (obj) => {
      if (socket?.readyState === WebSocket.OPEN) {
        socket.send(JSON.stringify(obj));
      }
    },
    close: () => {
      closedByUser = true;
      cleanupTimers();
      socket?.close();
    },
  };
}
