import { BrowserRouter, Route, Routes } from "react-router-dom";
import { ThemeProvider } from "./context/ThemeContext";
import { CaptureProvider } from "./context/CaptureContext";
import AppLayout from "./components/Layout/AppLayout";
import DashboardPage from "./pages/DashboardPage";
import CapturePage from "./pages/CapturePage";
import PacketsPage from "./pages/PacketsPage";
import AlertsPage from "./pages/AlertsPage";
import FilesPage from "./pages/FilesPage";
import SettingsPage from "./pages/SettingsPage";

export default function App() {
  return (
    <ThemeProvider>
      <CaptureProvider>
        <BrowserRouter>
          <Routes>
            <Route element={<AppLayout />}>
              <Route index element={<DashboardPage />} />
              <Route path="capture" element={<CapturePage />} />
              <Route path="packets" element={<PacketsPage />} />
              <Route path="alerts" element={<AlertsPage />} />
              <Route path="files" element={<FilesPage />} />
              <Route path="settings" element={<SettingsPage />} />
            </Route>
          </Routes>
        </BrowserRouter>
      </CaptureProvider>
    </ThemeProvider>
  );
}
