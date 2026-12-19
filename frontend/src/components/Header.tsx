import {
  Activity,
  Cpu,
  HardDrive,
  KeyRound,
  Moon,
  Power,
  ShieldCheck,
  Sun,
} from 'lucide-react';
import type { ModelStatus, SystemInfo } from '../types';

interface HeaderProps {
  theme: 'dark' | 'light';
  onToggleTheme: () => void;
  model: ModelStatus | null;
  system: SystemInfo | null;
  oracleStatus: string;
  modelBusy: boolean;
  onToggleModel: () => void;
  onOpenHardware: () => void;
  operatorTokenActive: boolean;
  onToggleTokenPopover: () => void;
}

export function Header({
  theme,
  onToggleTheme,
  model,
  system,
  oracleStatus,
  modelBusy,
  onToggleModel,
  onOpenHardware,
  operatorTokenActive,
  onToggleTokenPopover,
}: HeaderProps) {
  const modelOnline = Boolean(model?.available);
  const sandboxReady = Boolean(system?.capabilities?.sandbox_execution_ready ?? system?.sandbox?.ready);
  const hostPlatform = system?.sandbox?.platform || system?.platform || 'Host';
  const tps = model?.last_generation_metrics?.tokens_per_second;

  return (
    <header className="topbar">
      <div className="brand-group">
        <div className="brand-mark" aria-hidden="true">
          <ShieldCheck size={17} />
        </div>
        <div>
          <div className="brand-title-row">
            <span className="brand-title">VeriSpec</span>
            <span className="brand-chip">C++17 · OFFLINE</span>
          </div>
          <div className="brand-sub">
            Evidence-Aware C++17 Verification &amp; OracleTrust Studio
          </div>
        </div>
      </div>

      <div className="header-pills">
        <span className={`pill ${modelOnline ? 'ok' : model?.model_file_present ? 'warn' : 'bad'}`}>
          <span className="pill-dot" />
          <Cpu size={12} />
          {modelOnline
            ? `${model?.model_identity || 'llama.cpp'} · ctx ${model?.context_size}`
            : model?.model_file_present
              ? 'Model offline (ready)'
              : 'Model missing'}
          {tps ? ` · ${tps.toFixed(1)} tok/s` : ''}
        </span>

        <span className={`pill ${sandboxReady ? 'ok' : 'warn'}`}>
          <span className="pill-dot" />
          <HardDrive size={12} />
          {sandboxReady ? 'Linux Sandbox Ready' : `Sandbox Fail-Closed (${hostPlatform})`}
        </span>

        <span
          className={`pill ${
            oracleStatus === 'SUPPORTED_CONTEXT'
              ? 'ok'
              : oracleStatus === 'BLOCKED_CONTRADICTION'
                ? 'bad'
                : 'violet'
          }`}
        >
          <span className="pill-dot" />
          <Activity size={12} />
          OracleTrust: {oracleStatus || 'NO_EVIDENCE'}
        </span>
      </div>

      <div className="header-actions">
        <button
          type="button"
          className={`btn btn-sm ${operatorTokenActive ? 'btn-secondary' : ''}`}
          onClick={onToggleTokenPopover}
          title="Configure runtime X-VeriSpec-Operator-Token in sessionStorage"
        >
          <KeyRound size={12} />
          {operatorTokenActive ? 'Token Set' : 'Operator Token'}
        </button>

        <button
          type="button"
          className="btn btn-sm"
          onClick={onOpenHardware}
          title="Inspect hardware, RAM budget, and acceleration capabilities"
        >
          Hardware
        </button>

        <button
          type="button"
          className={`btn btn-sm ${modelOnline ? 'btn-danger' : 'btn-primary'}`}
          disabled={modelBusy}
          onClick={onToggleModel}
        >
          <Power size={13} />
          {modelBusy ? 'Working...' : modelOnline ? 'Unload LLM' : 'Load LLM'}
        </button>

        <button
          type="button"
          className="btn btn-icon"
          onClick={onToggleTheme}
          title={theme === 'dark' ? 'Switch to Light Mode' : 'Switch to Dark Mode'}
          aria-label="Toggle color theme"
        >
          {theme === 'dark' ? <Sun size={15} /> : <Moon size={15} />}
        </button>
      </div>
    </header>
  );
}
