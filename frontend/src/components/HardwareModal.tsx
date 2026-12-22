import { useEffect, useId, useRef } from 'react';
import { X } from 'lucide-react';
import type { ModelStatus, SystemInfo } from '../types';

interface HardwareModalProps {
  open: boolean;
  onClose: () => void;
  showRaw: boolean;
  onToggleRaw: () => void;
  modelStatus: ModelStatus | null;
  systemInfo: SystemInfo | null;
}

export function HardwareModal({
  open,
  onClose,
  showRaw,
  onToggleRaw,
  modelStatus,
  systemInfo,
}: HardwareModalProps) {
  const titleId = useId();
  const closeButtonRef = useRef<HTMLButtonElement | null>(null);

  useEffect(() => {
    if (!open) return;
    const prevFocus = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    closeButtonRef.current?.focus();
    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') {
        event.preventDefault();
        onClose();
      }
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => {
      window.removeEventListener('keydown', handleKeyDown);
      prevFocus?.focus();
    };
  }, [open, onClose]);

  if (!open) return null;
  const cpu = systemInfo?.cpu || systemInfo?.hardware?.cpu;
  const mem = systemInfo?.memory || systemInfo?.hardware?.memory;
  const gpu = systemInfo?.gpu_and_acceleration || systemInfo?.hardware?.gpu_and_acceleration;
  const tools = systemInfo?.tools || systemInfo?.hardware?.tools;
  const availGiB = typeof mem?.available_bytes === 'number' ? (mem.available_bytes / 1073741824).toFixed(2) : '-';
  const totalGiB = typeof mem?.total_bytes === 'number' ? (mem.total_bytes / 1073741824).toFixed(2) : '-';

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-labelledby={titleId}
      style={{
        position: 'fixed',
        inset: 0,
        background: 'rgba(5, 7, 11, 0.72)',
        backdropFilter: 'blur(6px)',
        zIndex: 60,
        display: 'flex',
        alignItems: 'center',
        justifyContent: 'center',
        padding: 20,
      }}
      onClick={onClose}
    >
      <div
        className="pane"
        style={{ width: 'min(820px, 95vw)', maxHeight: '85vh' }}
        onClick={(e) => e.stopPropagation()}
      >
        <div className="pane-head">
          <span id={titleId} className="pane-title">Hardware &amp; Offline Capability Probe</span>
          <div style={{ display: 'flex', gap: 6 }}>
            <button type="button" className="btn btn-sm" onClick={onToggleRaw}>
              {showRaw ? 'Formatted View' : 'Raw JSON'}
            </button>
            <button ref={closeButtonRef} type="button" className="btn btn-sm" aria-label="Close Hardware Modal" onClick={onClose}>
              <X size={13} />
            </button>
          </div>
        </div>
        <div className="pane-scroll">
          {showRaw ? (
            <pre className="log-pre" style={{ maxHeight: '65vh' }}>
              {JSON.stringify({ model: modelStatus, system: systemInfo }, null, 2)}
            </pre>
          ) : (
            <>
              <div className="stat-grid">
                <div className="stat-card">
                  <div className="stat-label">Processor</div>
                  <div className="stat-value" style={{ fontSize: 13 }}>{cpu?.model_name || systemInfo?.platform || '-'}</div>
                  <div className="stat-note">
                    {cpu?.physical_cores ?? '?'}C/{cpu?.logical_cores ?? '?'}T · AVX2: {String(Boolean(cpu?.avx2))}
                  </div>
                </div>
                <div className="stat-card">
                  <div className="stat-label">Available RAM</div>
                  <div className="stat-value mono" style={{ color: 'var(--accent)' }}>{availGiB} GiB</div>
                  <div className="stat-note">of {totalGiB} GiB total physical</div>
                </div>
                <div className="stat-card">
                  <div className="stat-label">Backends</div>
                  <div className="stat-value" style={{ fontSize: 13, color: 'var(--accent-secondary)' }}>
                    {gpu?.backends?.vulkan ? 'CPU + Vulkan' : 'CPU Baseline'}
                  </div>
                  <div className="stat-note">{(gpu?.llama_server_devices || []).join(', ') || 'APU shared memory check active'}</div>
                </div>
                <div className="stat-card">
                  <div className="stat-label">Model Runtime</div>
                  <div className="stat-value" style={{ fontSize: 13 }}>{modelStatus?.model_identity || 'Offline GGUF'}</div>
                  <div className="stat-note">
                    ctx {modelStatus?.context_size ?? '-'} · Z3 v{tools?.z3 || '-'}
                  </div>
                </div>
              </div>
              <div className="card card-highlight">
                <div className="card-head"><span>Compiler &amp; Verification Toolchain Status</span></div>
                <div className="card-body">
                  <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6 }}>
                    <span className={`pill ${tools?.bwrap ? 'ok' : 'warn'}`}>bwrap: {tools?.bwrap ? 'ready' : 'WSL2 required'}</span>
                    <span className={`pill ${tools?.['clang++_configured'] || tools?.clangxx_configured || tools?.['clang++'] ? 'ok' : 'warn'}`}>clang++: {tools?.['clang++_configured'] || tools?.clangxx_configured || tools?.['clang++'] ? 'ready' : 'WSL2/not on PATH'}</span>
                    <span className={`pill ${tools?.['g++'] || tools?.cpp_compiler ? 'ok' : 'warn'}`}>g++: {tools?.['g++'] || tools?.cpp_compiler ? 'ready' : 'not on host PATH'}</span>
                    <span className={`pill ${tools?.z3 ? 'ok' : 'bad'}`}>Z3: {tools?.z3 ? `v${tools.z3}` : 'missing'}</span>
                    <span className={`pill ${tools?.cmake ? 'ok' : 'warn'}`}>CMake: {tools?.cmake ? 'ready' : 'not on PATH'}</span>
                  </div>
                </div>
              </div>
            </>
          )}
        </div>
      </div>
    </div>
  );
}
