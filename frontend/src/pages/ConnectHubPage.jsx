import { NavLink, Navigate, Route, Routes } from "react-router-dom";
import { HostsScansView } from "../components/HostsScansView";
import { KaliBridgeView } from "../components/KaliBridgeView";
import { ROUTES } from "../routes/routes";

export function ConnectHubPage({
  scans,
  findings,
  recentEvents,
  sseConnected,
  isBusy,
  onNavigate,
  onDeleteScan,
  onSendTestEvent,
  onImportPayload
}) {
  return (
    <div className="space-y-6">
      <div className="flex items-center gap-1 p-1 rounded-lg bg-slate-200/70 border border-slate-200 w-fit">
        <NavLink
          to={ROUTES.CONNECT_BRIDGE}
          className={({ isActive }) =>
            `px-4 py-2 text-xs font-medium rounded-md transition-colors whitespace-nowrap ${
              isActive
                ? "bg-white text-slate-900 shadow-sm"
                : "text-slate-600 hover:text-slate-900"
            }`
          }
        >
          Kali Linux Bridge
        </NavLink>
        <NavLink
          to={ROUTES.CONNECT_HOSTS}
          className={({ isActive }) =>
            `px-4 py-2 text-xs font-medium rounded-md transition-colors whitespace-nowrap ${
              isActive
                ? "bg-white text-slate-900 shadow-sm"
                : "text-slate-600 hover:text-slate-900"
            }`
          }
        >
          Hosts &amp; Scans ({scans.length})
        </NavLink>
      </div>

      <Routes>
        <Route index element={<Navigate to={ROUTES.CONNECT_BRIDGE} replace />} />
        <Route
          path="bridge"
          element={
            <KaliBridgeView
              recentEvents={recentEvents}
              onSendTestEvent={onSendTestEvent}
              onImportPayload={onImportPayload}
              isBusy={isBusy}
              sseConnected={sseConnected}
            />
          }
        />
        <Route
          path="hosts"
          element={
            <HostsScansView
              scans={scans}
              findings={findings}
              onNavigate={onNavigate}
              onDeleteScan={onDeleteScan}
              isBusy={isBusy}
            />
          }
        />
        <Route path="*" element={<Navigate to={ROUTES.CONNECT_BRIDGE} replace />} />
      </Routes>
    </div>
  );
}
