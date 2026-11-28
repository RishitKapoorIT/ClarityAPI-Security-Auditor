import { useState } from 'react';
import { LoginScreen } from './components/LoginScreen';
import { Layout } from './components/Layout';
import { ScanSetup } from './components/ScanSetup';
import { JwtInspector } from './components/JwtInspector';
import { ResultsView } from './components/ResultsView';
import { HelperMascot } from './components/HelperMascot';
import type { AppPage, ScanResponse } from './types';

export function App() {
  const [analystName, setAnalystName] = useState<string | null>(null);
  const [page, setPage] = useState<Exclude<AppPage, 'login'>>('scan');
  const [latestScan, setLatestScan] = useState<ScanResponse | null>(null);

  const activePage: AppPage = analystName ? page : 'login';

  return (
    <>
      {!analystName ? (
        <LoginScreen
          onLogin={(name) => {
            setAnalystName(name);
            setPage('scan');
          }}
        />
      ) : (
        <Layout
          analystName={analystName}
          currentPage={page}
          onNavigate={setPage}
          onLogout={() => setAnalystName(null)}
          findingsCount={latestScan?.findings.length ?? 0}
        >
          {page === 'scan' && (
            <ScanSetup
              onScanComplete={(res) => {
                setLatestScan(res);
                setPage('results');
              }}
            />
          )}
          {page === 'jwt' && <JwtInspector />}
          {page === 'results' && (
            <ResultsView scan={latestScan} onGoToScan={() => setPage('scan')} />
          )}
        </Layout>
      )}

      <HelperMascot currentPage={activePage} />
    </>
  );
}

export default App;
