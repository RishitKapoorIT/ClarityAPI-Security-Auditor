import { useState } from 'react';
import { LoginScreen } from './components/LoginScreen';
import { Layout } from './components/Layout';
import { ScanSetup } from './components/ScanSetup';
import { JwtInspector } from './components/JwtInspector';
import { LogTriageView } from './components/LogTriageView';
import { ResultsView } from './components/ResultsView';
import { ProfileView } from './components/ProfileView';
import { AdminView } from './components/AdminView';
import { HelperMascot } from './components/HelperMascot';
import { clearSessionUser, getCurrentSessionUser, saveScanRecord } from './utils/storage';
import type { AppPage, ScanResponse, UserAccount } from './types';

export function App() {
  const [user, setUser] = useState<UserAccount | null>(() => getCurrentSessionUser());
  const [page, setPage] = useState<Exclude<AppPage, 'login'>>('scan');
  const [latestScan, setLatestScan] = useState<ScanResponse | null>(null);

  const activePage: AppPage = user ? page : 'login';

  return (
    <>
      {!user ? (
        <LoginScreen
          onLogin={(loggedInUser) => {
            setUser(loggedInUser);
            setPage('scan');
          }}
        />
      ) : (
        <Layout
          user={user}
          currentPage={page}
          onNavigate={setPage}
          onLogout={() => {
            clearSessionUser();
            setUser(null);
            setLatestScan(null);
          }}
          findingsCount={latestScan?.findings.length ?? 0}
        >
          {page === 'scan' && (
            <ScanSetup
              onScanComplete={(res) => {
                saveScanRecord(user.username, res);
                setLatestScan(res);
                setPage('results');
              }}
            />
          )}
          {page === 'jwt' && <JwtInspector />}
          {page === 'logs' && <LogTriageView />}
          {page === 'results' && (
            <ResultsView scan={latestScan} onGoToScan={() => setPage('scan')} />
          )}
          {page === 'profile' && (
            <ProfileView
              user={user}
              onOpenReport={(scan) => {
                setLatestScan(scan);
                setPage('results');
              }}
              onStartScan={() => setPage('scan')}
            />
          )}
          {page === 'admin' && user.role === 'admin' && <AdminView />}
        </Layout>
      )}

      <HelperMascot currentPage={activePage} />
    </>
  );
}

export default App;
