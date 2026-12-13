import { BrowserRouter, Route, Routes } from "react-router-dom";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { AuthProvider } from "./auth/AuthContext";
import { AppShell } from "./components/AppShell";
import { IncidentDetailPage } from "./pages/IncidentDetailPage";
import { IncidentsPage } from "./pages/IncidentsPage";
import { InvestigationsPage } from "./pages/InvestigationsPage";
import { OverviewPage } from "./pages/OverviewPage";
import { PlatformHealthPage } from "./pages/PlatformHealthPage";
import { RecoveryPage } from "./pages/RecoveryPage";
import { RemediationsPage } from "./pages/RemediationsPage";
import { ServicesPage } from "./pages/ServicesPage";
import { TelemetryPage } from "./pages/TelemetryPage";

const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      refetchOnWindowFocus: false,
      retry: 1,
    },
  },
});

export function SentinelOpsRoutes() {
  return (
    <AppShell>
      <Routes>
        <Route path="/" element={<OverviewPage />} />
        <Route path="/incidents" element={<IncidentsPage />} />
        <Route path="/incidents/:incidentId" element={<IncidentDetailPage />} />
        <Route path="/investigations" element={<InvestigationsPage />} />
        <Route path="/remediations" element={<RemediationsPage />} />
        <Route path="/recovery" element={<RecoveryPage />} />
        <Route path="/services" element={<ServicesPage />} />
        <Route path="/telemetry" element={<TelemetryPage />} />
        <Route path="/platform" element={<PlatformHealthPage />} />
      </Routes>
    </AppShell>
  );
}

export default function App() {
  return (
    <QueryClientProvider client={queryClient}>
      <AuthProvider>
        <BrowserRouter>
          <SentinelOpsRoutes />
        </BrowserRouter>
      </AuthProvider>
    </QueryClientProvider>
  );
}
