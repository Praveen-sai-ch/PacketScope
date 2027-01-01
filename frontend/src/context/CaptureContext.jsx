import { createContext, useCallback, useContext, useEffect, useRef, useState } from "react";
import { api } from "../api/client";
import { createCaptureSocket } from "../api/ws";

const CaptureContext = createContext(null);
const MAX_LIVE_BUFFER = 20000;

export function CaptureProvider({ children }) {
  const [sessions, setSessions] = useState([]);
  const [activeSessionId, setActiveSessionId] = useState(null);
  const [loadingSessions, setLoadingSessions] = useState(false);

  // Live capture state streamed over /ws/capture/
  const [wsStatus, setWsStatus] = useState("connecting");
  const [liveState, setLiveState] = useState({
    session_id: null,
    status: "idle",
    interface_name: null,
    packet_count: 0,
    total_bytes: 0,
    dropped_count: 0,
    queue_depth: 0,
    error: null,
  });
  const [livePackets, setLivePackets] = useState([]);
  const [liveError, setLiveError] = useState(null);
  const [liveAlertsCount, setLiveAlertsCount] = useState(0);
  const prevSessionRef = useRef(null);

  const refreshSessions = useCallback(async () => {
    setLoadingSessions(true);
    try {
      const data = await api.listSessions();
      setSessions(data);
      setActiveSessionId((prev) => {
        if (prev && data.some((s) => s.id === prev)) return prev;
        return data[0]?.id || null;
      });
    } catch {
      // Handled by individual pages
    } finally {
      setLoadingSessions(false);
    }
  }, []);

  useEffect(() => {
    refreshSessions();
  }, [refreshSessions]);

  // Persistent single WebSocket connection for the whole SPA
  useEffect(() => {
    const client = createCaptureSocket({
      onStatusChange: (s) => setWsStatus(s),
      onMessage: (msg) => {
        if (!msg || !msg.type) return;

        if (msg.type === "session_state") {
          setLiveState(msg);
          if (msg.error) setLiveError(msg.error);

          // Reset buffer when a brand-new live session starts or clears
          if (msg.cleared_session_id) {
            setLivePackets([]);
            setLiveAlertsCount(0);
          } else if (
            msg.session_id &&
            msg.session_id !== prevSessionRef.current &&
            msg.status === "running"
          ) {
            prevSessionRef.current = msg.session_id;
            setLivePackets([]);
            setLiveAlertsCount(0);
            setActiveSessionId(msg.session_id);
            refreshSessions();
          } else if (msg.status === "stopped" || msg.status === "error") {
            refreshSessions();
          }
        } else if (msg.type === "alert_triggered") {
          setLiveAlertsCount((prev) => prev + 1);
        } else if (msg.type === "packet_batch") {
          setLiveState((prev) => ({
            ...prev,
            session_id: msg.session_id,
            packet_count: msg.packet_count ?? prev.packet_count,
            total_bytes: msg.total_bytes ?? prev.total_bytes,
            dropped_count: msg.dropped_count ?? prev.dropped_count,
          }));
          if (Array.isArray(msg.packets) && msg.packets.length > 0) {
            setLivePackets((prev) => {
              const combined = prev.concat(msg.packets);
              return combined.length > MAX_LIVE_BUFFER
                ? combined.slice(combined.length - MAX_LIVE_BUFFER)
                : combined;
            });
          }
        } else if (msg.type === "error") {
          setLiveError({
            code: msg.code,
            message: msg.message,
            hint: msg.hint,
          });
        }
      },
    });

    return () => client.close();
  }, [refreshSessions]);

  const activeSession = sessions.find((s) => s.id === activeSessionId) || null;

  return (
    <CaptureContext.Provider
      value={{
        sessions,
        setSessions,
        activeSessionId,
        setActiveSessionId,
        activeSession,
        loadingSessions,
        refreshSessions,
        wsStatus,
        liveState,
        setLiveState,
        livePackets,
        setLivePackets,
        liveError,
        setLiveError,
        liveAlertsCount,
        setLiveAlertsCount,
      }}
    >
      {children}
    </CaptureContext.Provider>
  );
}

export function useCapture() {
  const ctx = useContext(CaptureContext);
  if (!ctx) throw new Error("useCapture must be used inside CaptureProvider");
  return ctx;
}
