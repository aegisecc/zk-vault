import { BrowserRouter, NavLink, Navigate, Route, Routes } from "react-router-dom";
import { SessionProvider, useSession } from "./context/SessionContext";
import { ClipboardProvider } from "./hooks/useClipboard";
import { LoginPage, RecoverPage, RegisterPage } from "./pages/Auth";
import { VaultPage } from "./pages/Vault";
import { SharedPage } from "./pages/Shared";
import { SettingsPage } from "./pages/Settings";
import { GeneratorPanel } from "./components/Generator";
import { Button, Card } from "./components/ui";
import { LOCAL_ONLY } from "./platform";

function Layout({ children }: { children: React.ReactNode }) {
  const { session, lock } = useSession();
  const link = ({ isActive }: { isActive: boolean }) =>
    `rounded-lg px-3 py-1.5 text-sm ${isActive ? "bg-zinc-800 text-white" : "text-zinc-400 hover:text-white"}`;
  return (
    <div className="min-h-full">
      <header className="sticky top-0 z-30 border-b border-zinc-800 bg-zinc-950/90 backdrop-blur">
        <div className="mx-auto flex max-w-5xl flex-wrap items-center gap-2 px-4 py-3">
          <img src="/favicon.svg" alt="" className="h-7 w-7" />
          <span className="mr-4 font-semibold">ZK Vault</span>
          <nav className="flex flex-wrap gap-1">
            <NavLink to="/vault" className={link}>Vault</NavLink>
            {!LOCAL_ONLY && <NavLink to="/shared" className={link}>Shared</NavLink>}
            <NavLink to="/generator" className={link}>Generator</NavLink>
            <NavLink to="/settings" className={link}>Settings</NavLink>
          </nav>
          <div className="ml-auto flex items-center gap-3">
            <span className="hidden text-sm text-zinc-400 sm:inline">{session?.username}</span>
            <Button size="sm" onClick={() => lock("Vault locked.")}>🔒 Lock</Button>
          </div>
        </div>
      </header>
      <main className="mx-auto max-w-5xl px-4 py-6">{children}</main>
    </div>
  );
}

function Routed() {
  const { session } = useSession();
  if (!session) {
    return (
      <Routes>
        <Route path="/login" element={<LoginPage />} />
        <Route path="/register" element={<RegisterPage />} />
        <Route path="/recover" element={<RecoverPage />} />
        <Route path="*" element={<Navigate to="/login" replace />} />
      </Routes>
    );
  }
  return (
    <Layout>
      <Routes>
        <Route path="/vault" element={<VaultPage />} />
        {!LOCAL_ONLY && <Route path="/shared" element={<SharedPage />} />}
        <Route path="/settings" element={<SettingsPage />} />
        <Route
          path="/generator"
          element={
            <div className="max-w-xl space-y-4">
              <h1 className="text-xl font-semibold">Password generator</h1>
              <Card className="p-5"><GeneratorPanel /></Card>
            </div>
          }
        />
        <Route path="*" element={<Navigate to="/vault" replace />} />
      </Routes>
    </Layout>
  );
}

export function App() {
  return (
    <BrowserRouter>
      <ClipboardProvider>
        <SessionProvider>
          <Routed />
        </SessionProvider>
      </ClipboardProvider>
    </BrowserRouter>
  );
}
