import { BrowserRouter, Navigate, Route, Routes } from 'react-router-dom';
import Layout from './components/layout/Layout.jsx';
import AuthorityPanelPage from './pages/AuthorityPanelPage.jsx';
import CampaignIntelligencePage from './pages/CampaignIntelligencePage.jsx';
import DashboardPage from './pages/DashboardPage.jsx';
import EmailScannerPage from './pages/EmailScannerPage.jsx';
import EvaluationDashboardPage from './pages/EvaluationDashboardPage.jsx';
import InvestigationHistoryPage from './pages/InvestigationHistoryPage.jsx';
import LoginPage from './pages/LoginPage.jsx';
import OfficerQueuePage from './pages/OfficerQueuePage.jsx';
import ReportsPage from './pages/ReportsPage.jsx';
import SettingsPage from './pages/SettingsPage.jsx';
import ThreatAnalysisPage from './pages/ThreatAnalysisPage.jsx';
import ThreatIntelligencePage from './pages/ThreatIntelligencePage.jsx';

export default function App() {
  return (
    <BrowserRouter>
      <Routes>
        <Route path="/login" element={<LoginPage />} />
        <Route
          path="/*"
          element={
            <Layout>
              <Routes>
                <Route path="/" element={<DashboardPage />} />
                <Route path="/scanner" element={<EmailScannerPage />} />
                <Route path="/threat-analysis" element={<ThreatAnalysisPage />} />
                <Route path="/history" element={<InvestigationHistoryPage />} />
                <Route path="/officer" element={<OfficerQueuePage />} />
                <Route path="/authority" element={<AuthorityPanelPage />} />
                <Route path="/intelligence" element={<ThreatIntelligencePage />} />
                <Route path="/campaigns" element={<CampaignIntelligencePage />} />
                <Route path="/evaluation" element={<EvaluationDashboardPage />} />
                <Route path="/reports" element={<ReportsPage />} />
                <Route path="/settings" element={<SettingsPage />} />
                <Route path="*" element={<Navigate to="/" replace />} />
              </Routes>
            </Layout>
          }
        />
      </Routes>
    </BrowserRouter>
  );
}
