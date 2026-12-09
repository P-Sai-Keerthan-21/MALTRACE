import React, { useState, useEffect } from 'react';
import Sidebar from './components/Sidebar';
import Header from './components/Header';
import LoginModal from './components/LoginModal';
import OverviewView from './views/OverviewView';
import StaticAnalysisView from './views/StaticAnalysisView';
import DynamicAnalysisView from './views/DynamicAnalysisView';
import HistoryView from './views/HistoryView';
import ThreatIntelView from './views/ThreatIntelView';
import NetworkAnalysisView from './views/NetworkAnalysisView';
import DiskForensicsView from './views/DiskForensicsView';
import ReportsView from './views/ReportsView';
import SettingsView from './views/SettingsView';

import {
  fetchHealth,
  fetchStats,
  fetchAnalyses,
  fetchAnalysisById,
  deleteAnalysisById,
  fetchBundledSamples,
  analyzeBundledSample,
  getAuthToken,
  getStoredUser,
  clearAuth,
  fetchCurrentUser
} from './api';

export default function App() {
  const [user, setUser] = useState(() => (getAuthToken() ? getStoredUser() : null));
  const [activeTab, setActiveTab] = useState('overview');
  const [sidebarCollapsed, setSidebarCollapsed] = useState(false);
  const [mobileSidebarOpen, setMobileSidebarOpen] = useState(false);

  // Data states
  const [health, setHealth] = useState(null);
  const [healthState, setHealthState] = useState('checking');
  const [stats, setStats] = useState(null);
  const [bundledSamples, setBundledSamples] = useState([]);

  // Static Analysis states
  const [currentReport, setCurrentReport] = useState(null);
  const [isAnalyzing, setIsAnalyzing] = useState(false);

  // History states
  const [investigations, setInvestigations] = useState([]);
  const [totalCount, setTotalCount] = useState(0);
  const [searchQuery, setSearchQuery] = useState('');
  const [verdictFilter, setVerdictFilter] = useState('');
  const [typeFilter, setTypeFilter] = useState('');
  const [isLoadingHistory, setIsLoadingHistory] = useState(false);

  // Load initial environment data
  const loadInitialData = async () => {
    try {
      const [hData, sData, bSamples] = await Promise.all([
        fetchHealth().then((h) => { setHealthState('online'); return h; })
          .catch(() => { setHealthState('offline'); return null; }),
        fetchStats().catch(() => null),
        fetchBundledSamples().catch(() => []),
      ]);
      setHealth(hData);
      setStats(sData);
      setBundledSamples(bSamples);
    } catch (e) {
      console.error('Failed to load initial metadata', e);
    }
  };

  useEffect(() => {
    const handleUnauthorized = () => {
      setUser(null);
    };
    window.addEventListener('soc-unauthorized', handleUnauthorized);
    if (getAuthToken()) {
      fetchCurrentUser()
        .then((u) => {
          setUser(u);
          loadInitialData();
        })
        .catch(() => {
          clearAuth();
          setUser(null);
        });
    }
    return () => window.removeEventListener('soc-unauthorized', handleUnauthorized);
  }, []);

  // Fetch investigations when history filters change or when history tab is activated
  const loadInvestigations = async () => {
    setIsLoadingHistory(true);
    try {
      const res = await fetchAnalyses({
        limit: 50,
        offset: 0,
        search: searchQuery,
        verdict: verdictFilter,
        file_type: typeFilter,
      });
      setInvestigations(res.items || []);
      setTotalCount(res.total || 0);
    } catch (e) {
      console.error('Failed to load investigations', e);
    } finally {
      setIsLoadingHistory(false);
    }
  };

  useEffect(() => {
    if (user && (activeTab === 'history' || activeTab === 'overview')) {
      loadInvestigations();
    }
  }, [user, activeTab, searchQuery, verdictFilter, typeFilter]);

  // Handle clicking an investigation to view full report
  const handleSelectInvestigation = async (id) => {
    try {
      const record = await fetchAnalysisById(id);
      if (record && record.report) {
        setCurrentReport(record.report);
        setActiveTab('static');
      }
    } catch (e) {
      console.error('Failed to load investigation report', e);
    }
  };

  // Handle deleting an investigation
  const handleDeleteInvestigation = async (id) => {
    try {
      await deleteAnalysisById(id);
      await loadInvestigations();
      const newStats = await fetchStats().catch(() => null);
      if (newStats) setStats(newStats);
      if (currentReport && currentReport.analysis_id === id) {
        setCurrentReport(null);
      }
    } catch (e) {
      console.error('Failed to delete investigation', e);
    }
  };

  // Handle running a bundled test sample
  const handleRunBundledSample = async (sampleName) => {
    setIsAnalyzing(true);
    setActiveTab('static');
    try {
      const report = await analyzeBundledSample(sampleName);
      setCurrentReport(report);
      // Refresh stats and history
      const newStats = await fetchStats().catch(() => null);
      if (newStats) setStats(newStats);
      loadInvestigations();
    } catch (e) {
      console.error('Error running sample:', e);
      alert(`Analysis failed: ${e.message}`);
    } finally {
      setIsAnalyzing(false);
    }
  };

  // Triggered when any new analysis finishes
  const handleAnalysisSuccess = async () => {
    const newStats = await fetchStats().catch(() => null);
    if (newStats) setStats(newStats);
    loadInvestigations();
  };

  const handleNewAnalysis = () => {
    setCurrentReport(null);
    setActiveTab('static');
  };

  const handleLogout = () => {
    clearAuth();
    setUser(null);
    setCurrentReport(null);
  };

  if (!user) {
    return (
      <LoginModal
        onLoginSuccess={(loggedInUser) => {
          setUser(loggedInUser);
          loadInitialData();
          loadInvestigations();
        }}
      />
    );
  }

  return (
    <div className="min-h-screen bg-[#080c14] text-slate-100 flex flex-col font-sans selection:bg-cyan-500/30 selection:text-cyan-200">
      {/* Sidebar */}
      <Sidebar
        activeTab={activeTab}
        setActiveTab={(tab) => {
          setActiveTab(tab);
          setMobileSidebarOpen(false);
        }}
        collapsed={sidebarCollapsed}
        setCollapsed={setSidebarCollapsed}
        mobileOpen={mobileSidebarOpen}
        onCloseMobile={() => setMobileSidebarOpen(false)}
        health={health}
        healthState={healthState}
      />

      {/* Main Content Area */}
      <div
        className={`flex-1 flex flex-col transition-all duration-300 pl-0 ${sidebarCollapsed ? 'md:pl-20' : 'md:pl-64'
          }`}
      >
        {/* Persistent Top Header */}
        <Header
          activeTab={activeTab}
          onNewAnalysis={handleNewAnalysis}
          user={user}
          onLogout={handleLogout}
          onOpenMobileMenu={() => setMobileSidebarOpen(true)}
          onRefresh={() => {
            loadInitialData();
            loadInvestigations();
          }}
        />

        {/* Dynamic View Body */}
        <main className="flex-1 p-6 lg:p-8">
          {activeTab === 'overview' && (
            <OverviewView
              stats={stats}
              onNavigate={setActiveTab}
              onSelectInvestigation={handleSelectInvestigation}
              bundledSamples={bundledSamples}
              onRunSample={handleRunBundledSample}
              isLoadingSample={isAnalyzing}
            />
          )}

          {activeTab === 'static' && (
            <StaticAnalysisView
              currentReport={currentReport}
              setCurrentReport={setCurrentReport}
              bundledSamples={bundledSamples}
              onRunBundledSample={handleRunBundledSample}
              isAnalyzing={isAnalyzing}
              setIsAnalyzing={setIsAnalyzing}
              onAnalysisSuccess={handleAnalysisSuccess}
            />
          )}

          {activeTab === 'network' && <NetworkAnalysisView health={health} />}

          {activeTab === 'disk' && <DiskForensicsView health={health} />}

          {activeTab === 'dynamic' && (
            <DynamicAnalysisView />
          )}

          {activeTab === 'reports' && <ReportsView health={health} user={user} />}

          {activeTab === 'history' && (
            <HistoryView
              investigations={investigations}
              totalCount={totalCount}
              searchQuery={searchQuery}
              setSearchQuery={setSearchQuery}
              verdictFilter={verdictFilter}
              setVerdictFilter={setVerdictFilter}
              typeFilter={typeFilter}
              setTypeFilter={setTypeFilter}
              onRefresh={loadInvestigations}
              onSelectInvestigation={handleSelectInvestigation}
              onDeleteInvestigation={handleDeleteInvestigation}
              isLoading={isLoadingHistory}
              user={user}
            />
          )}

          {activeTab === 'threat-intel' && (
            <ThreatIntelView />
          )}

          {activeTab === 'settings' && (
            <SettingsView
              health={health}
              onRefreshHealth={loadInitialData}
              stats={stats}
            />
          )}
        </main>
      </div>
    </div>
  );
}
